#!/usr/bin/env python3
"""console-terminal-broker — the terminals the console shows, on the host they run on.

An interactive terminal in the console ("tmux in the browser"), on the console host, that
survives a lost connection. Each terminal is a tmux session named with the broker's prefix
followed by the terminal's own name; tmux keeps it running whether anybody is looking or not,
and ttyd (the neighbouring unit) attaches a browser to it. This small program is everything
else the console needs from the host:

    GET    /sessions                 the terminals: name, what started it, attached?, last activity
    POST   /sessions                 {"name", "start": "shell" | "claude" | "codex"} -> a new one
    DELETE /sessions/<name>          end one (its programs are killed with it)
    POST   /sessions/<name>/keys     {"keys": ["Escape", "C-c", ...]} -> the keys a phone lacks
    POST   /sessions/<name>/image    an image's bytes -> saved here, its path typed into the terminal
    GET    /health

It is also the door in front of the web terminal: it listens on the port the console relays a
browser to (7681), checks the same secret on the request that opens each connection, and only
then joins the connection to ttyd, which listens on this machine alone.

It runs as the operator's account and speaks to tmux only. A terminal lasts until the operator
ends it: in the console, or by leaving its shell. Restarting this broker, ttyd or the console
does not touch it, because tmux's own server holds it. A restart of the machine does end tmux,
so the broker keeps a small record of each terminal (name, what started it, the folder it was
in, its last screen) under its state directory and starts them again when it finds the record
but no tmux server: a shell comes back in the same folder with its last screen printed above
the prompt, and Claude Code and Codex come back in the conversation the record names for that
terminal, never in whichever conversation the folder used last (that one may be another
terminal's).
What was running inside is not brought back; no program can do that across a restart.

Who may use it: the firewall unit beside it lets the container host and this machine in and
nobody else, and every request except `/health` must also carry the secret this host shares with
the console (`X-Console-Terminal-Token`, read from LO_CONSOLE_TERMINAL_TOKEN_FILE). The firewall
alone would let any container on the container host open a shell here, because they all arrive
from that host's address. The broker does not start without the secret.

Standard library only.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIND = os.environ.get("LO_CONSOLE_TERMINAL_BIND", "0.0.0.0")
PORT = int(os.environ.get("LO_CONSOLE_TERMINAL_BROKER_PORT", "7682"))
#: The secret shared with the console: one line, at least 32 characters, in a file only the
#: operator's account and root can read. TOKEN is what a request must carry; None until main()
#: has read the file, and a request is refused while it is None.
TOKEN_FILE = os.environ.get("LO_CONSOLE_TERMINAL_TOKEN_FILE", "/etc/console-terminal/token")
TOKEN_HEADER = "X-Console-Terminal-Token"
TOKEN_MIN = 32
TOKEN: str | None = None
#: The door in front of ttyd: where it listens, and where ttyd itself is (this machine only).
GATE_PORT = int(os.environ.get("LO_CONSOLE_TERMINAL_GATE_PORT", "7681"))
TTYD = ("127.0.0.1", int(os.environ.get("LO_CONSOLE_TERMINAL_TTYD_PORT", "7683")))
GATE_HEAD_MAX = 16384
GATE_HEAD_S = 10
GATE_IDLE_S = 300
PREFIX = os.environ.get("LO_CONSOLE_TERMINAL_PREFIX", "console-")
#: Always used with fullmatch: `$` alone also matches before a final line break, and the
#: inventory reads tmux's answer line by line.
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")
MAX_SESSIONS = int(os.environ.get("LO_CONSOLE_TERMINAL_MAX", "12"))
MAX_BODY = 4096
#: What a new terminal may start with. A shell is a login shell in the operator's home; the two
#: agents are the interactive programs themselves, started in the same folder, and the
#: terminal becomes a shell when they exit rather than vanishing with what was on screen.
HOME = os.path.expanduser("~")
# Every terminal starts in the folder that holds the repositories (~/git), not inside one of
# them, for a shell, Claude Code and Codex alike.
WORKDIR = os.environ.get("LO_CONSOLE_TERMINAL_WORKDIR", os.path.join(HOME, "git"))
STARTS = ("shell", "claude", "codex")
#: The keys the console's key bar may send: the ones a phone keyboard does not have. tmux's
#: own names, checked against this list, so nothing typed into the console becomes a tmux
#: argument.
KEYS = frozenset({"Escape", "Tab", "BTab", "Enter", "Up", "Down", "Left", "Right", "Home", "End",
                  "PPage", "NPage", "BSpace", "DC", "C-c", "C-d", "C-z", "C-l", "C-r", "C-a",
                  "C-e", "C-b", "C-o", "C-u", "C-k", "C-w", "y", "n", "1", "2", "3", "Space"})
#: Scrolling back is tmux's own copy mode, asked for by name: half a page up or down, or back to
#: the live screen. A web terminal has no scrollback of its own while tmux draws the screen.
SCROLLS = {"ScrollUp": "halfpage-up", "ScrollDown": "halfpage-down", "ScrollEnd": "cancel"}
#: A pasted image: the browser's clipboard is not this machine's, so the image is sent here,
#: saved, and its path typed into the terminal, which is how Claude Code and Codex take an image
#: when there is no clipboard to read.
PASTE_DIR = os.path.join(HOME, ".cache", "console-terminal", "pastes")
PASTE_MAX = 10 * 1024 * 1024
PASTE_KEEP = 40
IMAGE_KINDS = ((b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpg"), (b"GIF8", "gif"))
TMUX_TIMEOUT_S = 10
#: Where the record of the terminals lives (systemd's StateDirectory, kept across a restart).
STATE_DIR = os.environ.get("STATE_DIRECTORY") or os.path.join(HOME, ".local", "state", "console-terminal")
#: Where each agent keeps its own record of a conversation. Claude Code files one JSONL per
#: conversation under a folder named after the working directory, and takes a session id it is
#: given (`--session-id`) and resumes that same id (`--resume <id>`). Codex files one rollout per
#: conversation by date, records its id in the file itself, and can only be resumed by id
#: (`codex resume <id>`). Both are read, never written, and only to tell one terminal's
#: conversation from its neighbour's.
CLAUDE_PROJECTS = os.environ.get("LO_CONSOLE_TERMINAL_CLAUDE_PROJECTS") \
    or os.path.join(HOME, ".claude", "projects")
CODEX_SESSIONS = os.environ.get("LO_CONSOLE_TERMINAL_CODEX_SESSIONS") \
    or os.path.join(HOME, ".codex", "sessions")
#: How long a new Codex terminal waits for its own rollout file under the creation lock, so its
#: id is recorded before another Codex terminal in the same folder can start. Bounded: a slow
#: start is a terminal whose id is not recorded, and the restart then says so instead of guessing.
#: Codex writes its own start time into a conversation's record about a second after its
#: process starts; a conversation that began within this many seconds after the terminal's
#: Codex process did is a candidate for that terminal.
CONVERSATION_MATCH_S = 30
#: A provider's own recorded start time is compared with the broker's clock with a few seconds
#: of slack, so the boundary second is not decided by clock drift.
CONVERSATION_SLACK_S = 5
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
#: A session of the broker's own that is never listed. While it exists, tmux's server has been
#: up the whole time, so a recorded terminal that is missing was ended by the operator; when it
#: is gone too, the server was lost (the machine restarted) and the recorded terminals come back.
KEEPER = "_console-keeper"
SWEEP_S = int(os.environ.get("LO_CONSOLE_TERMINAL_SWEEP_S", "30"))
#: Only for proving the restart case beside the real terminals: another tmux server by name.
SOCKET = (["-L", os.environ["LO_CONSOLE_TERMINAL_TMUX_SOCKET"]]
          if os.environ.get("LO_CONSOLE_TERMINAL_TMUX_SOCKET") else [])
SCREEN_LINES = 400
_records_lock = threading.RLock()
#: The names a creation in progress already holds a slot for, so two devices asking at the same
#: moment cannot both take the last one. Guarded by ``_records_lock``.
_pending: set[str] = set()


class Refused(Exception):
    def __init__(self, status: int, error: str, detail: str = "") -> None:
        super().__init__(detail or error)
        self.status, self.error, self.detail = status, error, detail


def tmux(*args: str) -> subprocess.CompletedProcess:
    binary = shutil.which("tmux")
    if not binary:
        raise Refused(503, "tmux_missing", "tmux is not installed on this host")
    try:
        return subprocess.run([binary, *SOCKET, *args], capture_output=True, text=True,
                              timeout=TMUX_TIMEOUT_S, stdin=subprocess.DEVNULL,
                              encoding="utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Refused(503, "tmux_unavailable", type(exc).__name__) from None


def program(name: str) -> str | None:
    """Where an agent's own program is, as the operator's login shell would find it."""
    found = shutil.which(name)
    if found:
        return found
    for candidate in (os.path.join(HOME, ".local", "bin", name),
                      os.path.join(HOME, ".npm-global", "bin", name),
                      os.path.join(HOME, "bin", name)):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def load_records() -> dict:
    try:
        with open(os.path.join(STATE_DIR, "terminals.json"), encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    return {name: item for name, item in data.items()
            if isinstance(data, dict) and NAME.fullmatch(name) and isinstance(item, dict)} \
        if isinstance(data, dict) else {}


def save_records(records: dict) -> None:
    try:
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        path = os.path.join(STATE_DIR, "terminals.json")
        with open(path + ".new", "w", encoding="utf-8") as handle:
            json.dump(records, handle, indent=1, sort_keys=True)
        os.replace(path + ".new", path)
    except OSError as exc:
        print(f"the record of the terminals could not be written: {type(exc).__name__}",
              flush=True)


def screen_path(name: str) -> str:
    return os.path.join(STATE_DIR, name + ".screen")


def forget(name: str) -> None:
    with _records_lock:
        records = load_records()
        if records.pop(name, None) is not None:
            save_records(records)
    try:
        os.unlink(screen_path(name))
    except OSError:
        pass


def keeper_alive() -> bool:
    return tmux("has-session", "-t", "=" + KEEPER).returncode == 0


def claude_folder(workdir: str) -> str:
    """The folder Claude Code files a working directory's conversations in.

    It names them after the directory itself, with everything that is not a letter or a digit
    written as a hyphen (``/home/operator/git`` -> ``-home-operator-git``).
    """
    return os.path.join(CLAUDE_PROJECTS, re.sub(r"[^A-Za-z0-9]", "-", os.path.realpath(workdir)))


def _codex_meta(path: str) -> dict:
    """The session metadata Codex writes on the first line of a rollout file."""
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            first = handle.readline(65536)
        data = json.loads(first)
    except (OSError, ValueError):
        return {}
    payload = data.get("payload") if isinstance(data, dict) else None
    return payload if isinstance(payload, dict) else {}


def _codex_rollouts(days: int = 2) -> list[str]:
    """Codex's rollout files from the last few days, newest first: it files them by date."""
    found = []
    for offset in range(days):
        day = time.gmtime(time.time() - offset * 86400)
        folder = os.path.join(CODEX_SESSIONS, f"{day.tm_year:04d}", f"{day.tm_mon:02d}",
                              f"{day.tm_mday:02d}")
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for item in names:
            if item.startswith("rollout-") and item.endswith(".jsonl"):
                path = os.path.join(folder, item)
                try:
                    found.append((os.path.getmtime(path), path))
                except OSError:
                    continue
    found.sort(reverse=True)
    return [path for _when, path in found]


def _codex_began(meta: dict) -> float:
    """When Codex started the conversation its rollout belongs to, from the record itself.

    The file's modification time is not that: an older conversation still being appended to is
    the newest file in the folder, which is exactly how one terminal's id would end up in
    another's record.
    """
    raw = str(meta.get("timestamp") or "")
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except (ValueError, TypeError, OverflowError):
        return 0.0


def _codex_started_here() -> list[tuple[float, str, str]]:
    """Codex's recent conversations as (when it began, the folder it began in, its id)."""
    found = []
    for path in _codex_rollouts():
        meta = _codex_meta(path)
        began = _codex_began(meta)
        conversation = str(meta.get("session_id") or meta.get("id") or "")
        if began and UUID.match(conversation):
            found.append((began, os.path.realpath(str(meta.get("cwd") or "")), conversation))
    return found


def _process_tree(root: int) -> list[int]:
    """A process and everything under it, from /proc."""
    children: dict[int, list[int]] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/stat", encoding="ascii", errors="replace") as handle:
                parent = int(handle.read().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        children.setdefault(parent, []).append(int(entry))
    seen, todo = [], [root]
    while todo:
        pid = todo.pop()
        seen.append(pid)
        todo.extend(children.get(pid, []))
    return seen


#: The agents a terminal can be running, by the name the kernel knows the process by.
AGENTS = ("claude", "codex")


def running_kind(pane_pid: int, start: str) -> str:
    """What kind of terminal this is NOW, for the colour of its row.

    ``start`` is only what created it. An agent terminal is the agent under a shell that takes
    over when the agent exits, so tmux reports ``bash`` for it either way, and a shell where
    the operator typed ``claude`` by hand was started as a shell. The processes under the pane
    are what is true: an agent among them makes it that agent's terminal, none makes it a
    shell. A start this broker does not know keeps its own name when no known agent runs.
    """
    for pid in _process_tree(pane_pid):
        try:
            with open(f"/proc/{pid:d}/comm", encoding="utf-8", errors="replace") as handle:
                name = handle.read().strip()
        except OSError:
            continue
        if name in AGENTS:
            return name
    return "shell" if start in STARTS else start


def _process_began(pid: int) -> float:
    """When a process started, on the wall clock, or 0 when it cannot be read."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as handle:
            ticks = int(handle.read().rsplit(")", 1)[1].split()[19])
        with open("/proc/stat", encoding="ascii") as handle:
            boot = next(int(line.split()[1]) for line in handle if line.startswith("btime "))
        return boot + ticks / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError, StopIteration):
        return 0.0


def codex_process(name: str) -> tuple[float, str] | None:
    """When the Codex running in one terminal started and the folder it started in, if one is.

    This is the terminal's own process, found under its tmux pane, so what it says cannot be
    another terminal's.
    """
    where = tmux("display-message", "-p", "-t", "=" + PREFIX + name + ":", "#{pane_pid}")
    if where.returncode != 0 or not where.stdout.strip().isdigit():
        return None
    running = []
    for pid in _process_tree(int(where.stdout.strip())):
        try:
            with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace") as handle:
                if handle.read().strip() != "codex":
                    continue
            folder = os.path.realpath(os.readlink(f"/proc/{pid}/cwd"))
        except OSError:
            continue
        began = _process_began(pid)
        if began:
            running.append((began, folder))
    return min(running) if running else None


def bind_codex(records: dict) -> bool:
    """Give each Codex terminal that has no conversation id its own, where that is certain.

    Codex cannot be told which id to use and writes its record only when the first message is
    sent, which can be long after the terminal was created. So the id is found afterwards,
    from two facts that belong to one terminal only: when the Codex process in that terminal
    started, and the start time and folder Codex itself wrote in the conversation's record
    (they are about a second apart). A conversation is bound only when it is the single one
    that fits this terminal and it fits no other waiting terminal, and never when another
    terminal already holds it. Anything less certain stays unbound, and a restart then keeps
    the last screen and asks, as it does for any terminal without an id.
    """
    waiting = {}
    for name, record in records.items():
        if record.get("start") == "codex" and not record.get("conversation"):
            process = codex_process(name)
            if process:
                waiting[name] = process
    if not waiting:
        return False
    taken = {str(record.get("conversation")) for record in records.values()
             if record.get("conversation")}
    began_here = [item for item in _codex_started_here() if item[2] not in taken]

    def fits(process: tuple[float, str]) -> list[str]:
        started, folder = process
        return [conversation for began, where, conversation in began_here
                if where == folder and -CONVERSATION_SLACK_S <= began - started <= CONVERSATION_MATCH_S]

    fitting = {name: fits(process) for name, process in waiting.items()}
    changed = False
    for name, conversations in fitting.items():
        if len(conversations) != 1:
            continue
        if any(conversations[0] in others for other, others in fitting.items() if other != name):
            continue
        records[name]["conversation"] = conversations[0]
        changed = True
    return changed


def conversation_exists(start: str, workdir: str, conversation: str) -> bool:
    """Whether that exact provider conversation is still on this machine for this folder.

    An id that is gone is not something to resume: the restart then starts a shell and leaves
    the choice to the operator, exactly as it does for a record that holds no id.
    """
    if not isinstance(conversation, str) or not UUID.match(conversation):
        return False
    if start == "claude":
        return os.path.isfile(os.path.join(claude_folder(workdir), conversation + ".jsonl"))
    if start == "codex":
        for _root, _folders, names in os.walk(CODEX_SESSIONS):
            for item in names:
                if conversation in item and item.startswith("rollout-") \
                        and item.endswith(".jsonl"):
                    return True
    return False


def recovery_said(start: str, said: str) -> str:
    """What a terminal whose own conversation cannot be identified tells the operator.

    Naming this folder's most recent conversation would attach whichever one was used last,
    which is another terminal's work. So nothing is resumed, the last screen stays readable,
    and the operator picks the conversation in the shell it is given.
    """
    command = "claude --resume" if start == "claude" else "codex resume --last"
    return (f"{said}\nThis terminal's own conversation could not be identified, so none was resumed. "
            f"The last screen is above. Run {command} here to choose it by hand.")


def launch(name: str, start: str, workdir: str, restored: bool = False,
           conversation: str = "") -> None:
    """Start one terminal in tmux. ``restored`` is the start after the machine came back.

    ``conversation`` is the provider conversation this terminal owns: a new Claude Code terminal
    is given the id it will use, and a restored agent resumes exactly the id in its record. A
    restored agent without a verified id is not given a folder-level guess: the last screen
    stays above a shell and names the provider's own command to pick the conversation.
    """
    workdir = workdir if os.path.isdir(workdir) else (WORKDIR if os.path.isdir(WORKDIR) else HOME)
    shell = os.environ.get("SHELL") or "/bin/bash"
    said = ("The host restarted at "
            f"{time.strftime('%H:%M UTC on %d %B', time.gmtime())}; this terminal was started "
            "again in the same folder.")
    if start == "shell":
        command = [shell, "-l"]
        if restored:
            command = [shell, "-lc",
                       f'cat "{screen_path(name)}" 2>/dev/null; printf "\\n[%s]\\n" "{said}"; '
                       f'exec "{shell}" -l']
    elif restored and not conversation:
        command = [shell, "-lc",
                   f'cat "{screen_path(name)}" 2>/dev/null; printf "\\n[%s]\\n" '
                   f'"{recovery_said(start, said)}"; exec "{shell}" -l']
    else:
        binary = program(start)
        if not binary:
            raise Refused(409, "program_missing", f"{start} is not installed on this host")
        if not conversation:
            again = ""
        elif start == "claude":
            again = (" --resume " if restored else " --session-id ") + conversation
        else:
            again = (" resume " + conversation) if restored else ""
        # The agent, then a shell in the same place: what was on screen stays readable.
        command = [shell, "-lc",
                   f'printf "%s\\n" "{said if restored else ""}"; "{binary}"{again}; '
                   f'exec "{shell}" -l']
    done = tmux("new-session", "-d", "-s", PREFIX + name, "-x", "200", "-y", "50",
                "-c", workdir, *command)
    if done.returncode != 0:
        raise Refused(500, "not_started", (done.stderr.strip().splitlines() or ["tmux refused"])[0][:200])
    tmux("set-option", "-t", PREFIX + name, "@console_start", start)
    if restored:
        tmux("set-option", "-t", PREFIX + name, "@console_restored", str(int(time.time())))
    # A phone and a desk screen may both be attached: follow the one that was used last.
    tmux("set-option", "-t", PREFIX + name, "window-size", "latest")
    # The wheel (and a swipe, which the page turns into one) scrolls back through tmux.
    tmux("set-option", "-t", PREFIX + name, "mouse", "on")


def reconcile() -> None:
    """Make the record and tmux agree. Run at start and every sweep; never raises."""
    try:
        with _records_lock:
            records = load_records()
            alive = keeper_alive()
            listed = tmux("list-sessions", "-F", "#{session_name}")
            if alive and listed.returncode != 0:
                return                      # tmux did not answer: decide nothing on no evidence
            live = {line[len(PREFIX):] for line in listed.stdout.splitlines()
                    if line.startswith(PREFIX)} if listed.returncode == 0 else set()
            changed = False
            if alive:
                for name in [n for n in records if n not in live]:
                    records.pop(name)       # ended by the operator from inside the terminal
                    changed = True
                    try:
                        os.unlink(screen_path(name))
                    except OSError:
                        pass
            else:
                tmux("new-session", "-d", "-s", KEEPER, "-x", "80", "-y", "24")
                for name, item in sorted(records.items()):
                    if name in live:
                        continue
                    start = item.get("start") if item.get("start") in STARTS else "shell"
                    folder = str(item.get("cwd") or WORKDIR)
                    conversation = str(item.get("conversation") or "")
                    if conversation and not conversation_exists(start, folder, conversation):
                        conversation = ""       # the conversation is gone: not a reason to guess
                    try:
                        launch(name, start, folder, restored=True, conversation=conversation)
                        item["restored"] = int(time.time())
                        changed = True
                        print(f"started again after a restart: {name}", flush=True)
                    except Refused as refused:
                        print(f"not started again: {name} ({refused.error})", flush=True)
            for item in sessions():         # a terminal from before the record existed
                tmux("set-option", "-t", PREFIX + item["name"], "mouse", "on")
                if item["name"] not in records:
                    records[item["name"]] = {"start": item["start"], "created": item["created"],
                                             "cwd": WORKDIR}
                    changed = True
            if changed:
                save_records(records)
    except Refused:
        return


def sweep() -> None:
    """Note each terminal's folder and keep its last screen, for the start after a restart."""
    try:
        with _records_lock:
            records = load_records()
            changed = False
            for name in list(records):
                target = "=" + PREFIX + name + ":"
                where = tmux("display-message", "-p", "-t", target, "#{pane_current_path}")
                folder = where.stdout.strip() if where.returncode == 0 else ""
                if folder and folder != records[name].get("cwd"):
                    records[name]["cwd"] = folder
                    changed = True
                shot = tmux("capture-pane", "-p", "-e", "-J", "-S", f"-{SCREEN_LINES}",
                            "-t", target)
                if shot.returncode == 0:
                    try:
                        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
                        with open(screen_path(name) + ".new", "w", encoding="utf-8") as handle:
                            handle.write(shot.stdout.rstrip("\n") + "\n")
                        os.replace(screen_path(name) + ".new", screen_path(name))
                    except OSError:
                        pass
            if bind_codex(records):
                changed = True
            if changed:
                save_records(records)
    except Refused:
        return


def keep_watch() -> None:
    while True:
        time.sleep(SWEEP_S)
        reconcile()
        sweep()


def sessions() -> list[dict]:
    """The terminals, newest activity first. No tmux server yet is simply none."""
    done = tmux("list-sessions", "-F",
                "#{session_name}\t#{session_created}\t#{session_activity}\t#{session_attached}"
                "\t#{@console_start}\t#{pane_current_command}\t#{window_width}x#{window_height}"
                "\t#{@console_restored}\t#{pane_pid}")
    if done.returncode != 0:
        return []
    out = []
    for line in done.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 7 or not parts[0].startswith(PREFIX):
            continue                       # the operator's own tmux sessions are not the console's
        name = parts[0][len(PREFIX):]
        if not NAME.fullmatch(name):
            continue
        item = {"name": name, "created": _whole(parts[1]), "activity": _whole(parts[2]),
                "attached": _whole(parts[3]) > 0, "start": parts[4] or "shell",
                "running": parts[5], "size": parts[6],
                "restored": _whole(parts[7]) if len(parts) > 7 else 0}
        if len(parts) > 8 and parts[8].isdigit():
            item["kind"] = running_kind(int(parts[8]), item["start"])
        out.append(item)
    out.sort(key=lambda item: item["activity"], reverse=True)
    return out


def _whole(value: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def create(body) -> dict:
    if not isinstance(body, dict) or not set(body) <= {"name", "start"}:
        raise Refused(400, "invalid_fields", "send name and start")
    name = body.get("name")
    start = body.get("start", "shell")
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise Refused(400, "invalid_name",
                      "a name is 1 to 31 of a-z 0-9 and -, starting with a letter or digit")
    if start not in STARTS:
        raise Refused(400, "invalid_start", "start is shell, claude or codex")
    # One critical section for the whole creation: the duplicate check, the capacity check, the
    # slot this creation takes while it runs, the start and the record. The slot is held here
    # because a count taken outside the lock can let two devices both take the last one.
    with _records_lock:
        held = sessions()
        if any(item["name"] == name for item in held):
            raise Refused(409, "name_taken", "a terminal with this name is already running")
        if len(held) + len(_pending) >= MAX_SESSIONS:
            raise Refused(409, "too_many", f"at most {MAX_SESSIONS} terminals; end one first")
        _pending.add(name)
        try:
            if not keeper_alive():
                tmux("new-session", "-d", "-s", KEEPER, "-x", "80", "-y", "24")
            started = int(time.time())
            conversation = str(uuid.uuid4()) if start == "claude" else ""
            # Codex names its own conversation, and only once the first message is sent:
            # the sweep binds it to this terminal afterwards (``bind_codex``).
            launch(name, start, WORKDIR, conversation=conversation)
            records = load_records()
            records[name] = {"start": start, "created": started, "cwd": WORKDIR,
                             "conversation": conversation}
            save_records(records)
        except BaseException:
            # A creation that failed keeps nothing: no slot, no record, and no session left
            # running that nothing knows about.
            try:
                if any(item["name"] == name for item in sessions()):
                    tmux("kill-session", "-t", "=" + PREFIX + name)
            except Refused:
                pass
            raise
        finally:
            _pending.discard(name)
    return {"created": True, "session": next(
        (item for item in sessions() if item["name"] == name), {"name": name, "start": start})}


def existing(name: str) -> str:
    if not NAME.fullmatch(name or ""):
        raise Refused(404, "no_such_terminal")
    if not any(item["name"] == name for item in sessions()):
        raise Refused(404, "no_such_terminal")
    return PREFIX + name


def end(name: str) -> dict:
    target = existing(name)
    with _records_lock:
        done = tmux("kill-session", "-t", "=" + target)
        if done.returncode != 0:
            raise Refused(500, "not_ended", (done.stderr.strip().splitlines() or ["tmux refused"])[0][:200])
        forget(name)                        # ended by the operator: it does not come back
    return {"ended": True, "name": name}


def _tmux_said(done: subprocess.CompletedProcess) -> str:
    return (done.stderr.strip().splitlines() or ["tmux refused"])[0][:200]


def keys(name: str, body) -> dict:
    target = existing(name)
    wanted = body.get("keys") if isinstance(body, dict) and set(body) == {"keys"} else None
    if isinstance(wanted, list) and len(wanted) == 1 and wanted[0] in SCROLLS:
        pane = "=" + target + ":"
        if wanted[0] == "ScrollUp":
            entered = tmux("copy-mode", "-e", "-t", pane)
            if entered.returncode != 0:
                raise Refused(500, "not_scrolled", _tmux_said(entered))
        else:
            # Down or End outside copy mode is simply already at the live screen: nothing to
            # do, and not a failure. tmux is asked, because sending the command anyway makes
            # it answer with an error that would be indistinguishable from a real one.
            mode = tmux("display-message", "-p", "-t", pane, "#{pane_in_mode}")
            if mode.returncode != 0:
                raise Refused(500, "not_scrolled", _tmux_said(mode))
            if mode.stdout.strip() == "0":
                return {"sent": 0, "live": True}
        done = tmux("send-keys", "-X", "-t", pane, SCROLLS[wanted[0]])
        if done.returncode != 0:
            raise Refused(500, "not_scrolled", _tmux_said(done))
        return {"sent": 1}
    if not isinstance(wanted, list) or not 1 <= len(wanted) <= 16 \
            or any(key not in KEYS for key in wanted):
        raise Refused(400, "invalid_keys", "keys is 1 to 16 of the key bar's own keys")
    done = tmux("send-keys", "-t", "=" + target + ":", *wanted)
    if done.returncode != 0:
        raise Refused(500, "not_sent", (done.stderr.strip().splitlines() or ["tmux refused"])[0][:200])
    return {"sent": len(wanted)}


def image(name: str, data: bytes) -> dict:
    """Save a pasted image and type its path into the terminal. What it is comes from its bytes.

    Every paste is a file of its own: the name carries the terminal, the second it was pasted in
    and the first free number after that, and the file is created exclusively, so two pastes in
    the same second cannot overwrite each other. The path reaches the terminal only after its
    bytes are on disk; a write that failed leaves nothing behind to be typed. The newest
    PASTE_KEEP files are kept and the rest are removed.
    """
    target = existing(name)
    kind = next((ext for magic, ext in IMAGE_KINDS if data.startswith(magic)), None)
    if kind is None and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        kind = "webp"
    if kind is None:
        raise Refused(415, "not_an_image", "a pasted image is PNG, JPEG, GIF or WebP")
    os.makedirs(PASTE_DIR, mode=0o700, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    for number in range(PASTE_KEEP):
        path = os.path.join(PASTE_DIR, f"{name}-{stamp}-{number}.{kind}")
        try:
            handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        except OSError as exc:
            raise Refused(500, "not_saved", type(exc).__name__) from None
        try:
            with os.fdopen(handle, "wb") as out:
                out.write(data)
        except OSError as exc:
            try:
                os.unlink(path)             # a half-written file is not a paste
            except OSError:
                pass
            raise Refused(500, "not_saved", type(exc).__name__) from None
        break
    else:
        raise Refused(500, "not_saved", "too many pastes in one second")
    # Several pastes can arrive at once, each tidying the same directory: a file another
    # paste has just removed is simply no longer held, never a failed paste.
    aged = []
    for item in os.listdir(PASTE_DIR):
        other = os.path.join(PASTE_DIR, item)
        if other == path:
            continue
        try:
            aged.append((os.stat(other).st_mtime_ns, other))
        except OSError:
            continue
    held = [other for _age, other in sorted(aged)]
    keep = max(0, PASTE_KEEP - 1)           # this paste is one of the PASTE_KEEP kept
    for old in held[:len(held) - keep] if len(held) > keep else []:
        try:
            os.unlink(old)
        except OSError:
            pass
    done = tmux("send-keys", "-l", "-t", "=" + target + ":", path + " ")
    if done.returncode != 0:
        raise Refused(500, "not_sent", (done.stderr.strip().splitlines() or ["tmux refused"])[0][:200])
    return {"saved": path, "bytes": len(data)}


def read_token(path: str | None = None) -> str:
    """The shared secret from its file, or a refusal that says what is wrong with it."""
    path = TOKEN_FILE if path is None else path
    try:
        with open(path, encoding="utf-8") as handle:
            value = handle.read(4096).strip()
    except OSError as exc:
        raise Refused(500, "token_unreadable", f"{path}: {type(exc).__name__}") from None
    if len(value) < TOKEN_MIN or any(ch.isspace() for ch in value):
        raise Refused(500, "token_unusable",
                      f"{path} must hold one line of at least {TOKEN_MIN} characters")
    return value


def token_ok(offered) -> bool:
    """Whether a request carried the shared secret. No secret loaded means nobody is let in."""
    if not TOKEN or not isinstance(offered, str):
        return False
    return hmac.compare_digest(offered.strip().encode("utf-8"), TOKEN.encode("utf-8"))


def gate_head(conn: socket.socket) -> tuple[bytes, bytes] | None:
    """The first request's head and whatever arrived after it, or None when none came."""
    conn.settimeout(GATE_HEAD_S)
    data = b""
    try:
        while b"\r\n\r\n" not in data:
            if len(data) > GATE_HEAD_MAX:
                return None
            more = conn.recv(4096)
            if not more:
                return None
            data += more
    except OSError:
        return None
    head, _, rest = data.partition(b"\r\n\r\n")
    return head, rest


def gate_one(conn: socket.socket, upstream_address=None) -> str:
    """Join one connection to ttyd if the request that opens it carries the secret.

    The check is made once, on the first request: the console opens a connection per request
    and a websocket is one request. The secret's own header is not passed on. Returns what
    happened, for the log line.
    """
    upstream = None
    try:
        found = gate_head(conn)
        if found is None:
            return "no request"
        head, rest = found
        lines = head.split(b"\r\n")
        offered, kept = None, [lines[0]]
        for line in lines[1:]:
            name, _, value = line.partition(b":")
            if name.strip().lower() == TOKEN_HEADER.lower().encode():
                offered = value.decode("latin-1")
                continue
            kept.append(line)
        if not token_ok(offered):
            conn.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n"
                         b"Connection: close\r\n\r\n")
            return "refused"
        try:
            upstream = socket.create_connection(upstream_address or TTYD, timeout=GATE_HEAD_S)
        except OSError:
            conn.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n"
                         b"Connection: close\r\n\r\n")
            return "ttyd did not answer"
        upstream.sendall(b"\r\n".join(kept) + b"\r\n\r\n" + rest)
        conn.settimeout(None)
        upstream.settimeout(None)
        pair = {conn: upstream, upstream: conn}
        while True:
            ready, _, broken = select.select(list(pair), [], list(pair), GATE_IDLE_S)
            if broken or not ready:
                return "joined"
            for source in ready:
                data = source.recv(65536)
                if not data:
                    return "joined"
                pair[source].sendall(data)
    except OSError:
        return "broken"
    finally:
        for sock in (conn, upstream):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


def gate_forever(listener: socket.socket) -> None:
    """Accept on the web terminal's port and hand each connection to gate_one."""
    def serve(conn, peer):
        what = gate_one(conn)
        if what != "joined":
            sys.stdout.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} "
                             f"TTY {peer[0]} -> {what}\n")
            sys.stdout.flush()

    while True:
        try:
            conn, peer = listener.accept()
        except OSError:
            return
        threading.Thread(target=serve, args=(conn, peer), daemon=True).start()


class Handler(BaseHTTPRequestHandler):
    server_version = "console-terminal-broker/1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: D401 - one line per request, below
        return

    def _answer(self, status: int, body: dict) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")     # tell the client, not only hang up
        self.end_headers()
        self.wfile.write(data)
        shape = re.sub(r"/sessions/[^/]+", "/sessions/*", self.path.split("?")[0])
        sys.stdout.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} "
                         f"{self.command} {shape} -> {status}\n")
        sys.stdout.flush()

    def _body(self):
        # The length is judged before a byte is read. A body that is refused unread would be
        # taken for the next request on a kept-alive connection, so the connection is closed.
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            self.close_connection = True
            raise Refused(411, "length_required") from None
        if length < 0:
            self.close_connection = True
            raise Refused(400, "invalid_length")
        if length > MAX_BODY:
            self.close_connection = True
            raise Refused(413, "body_too_large")
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length))
        except ValueError:
            raise Refused(400, "invalid_json") from None

    def _route(self, method: str) -> dict:
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        if method == "GET" and path == "/health":
            return {"broker": "ok", "tmux": bool(shutil.which("tmux")),
                    "starts": [s for s in STARTS if s == "shell" or program(s)]}
        if not token_ok(self.headers.get(TOKEN_HEADER)):
            # Nothing of the request is read: the connection carries an unread body.
            self.close_connection = True
            raise Refused(401, "token_required", "this broker answers the console only")
        if method == "GET" and path == "/sessions":
            return {"sessions": sessions(), "max": MAX_SESSIONS,
                    "starts": [s for s in STARTS if s == "shell" or program(s)],
                    "checked_at": int(time.time())}
        if method == "POST" and path == "/sessions":
            return create(self._body())
        one = re.fullmatch(r"/sessions/([^/]+)", path)
        if method == "DELETE" and one:
            return end(one.group(1))
        picture = re.fullmatch(r"/sessions/([^/]+)/image", path)
        if method == "POST" and picture:
            try:
                length = int(self.headers.get("Content-Length", "0") or 0)
            except ValueError:
                raise Refused(411, "length_required") from None
            if not 0 < length <= PASTE_MAX:
                self.close_connection = True
                raise Refused(413, "image_too_large", "a pasted image is limited to 10 MB")
            return image(picture.group(1), self.rfile.read(length))
        press = re.fullmatch(r"/sessions/([^/]+)/keys", path)
        if method == "POST" and press:
            return keys(press.group(1), self._body())
        raise Refused(404, "not_found")

    def _handle(self, method: str) -> None:
        try:
            self._answer(200, self._route(method))
        except Refused as refused:
            self._answer(refused.status, {"error": refused.error, "detail": refused.detail})

    def do_GET(self):  # noqa: N802
        self._handle("GET")

    def do_POST(self):  # noqa: N802
        self._handle("POST")

    def do_DELETE(self):  # noqa: N802
        self._handle("DELETE")


def main() -> int:
    global TOKEN
    try:
        TOKEN = read_token()
    except Refused as refused:
        # No secret, no service: without it any container on the container host could open a
        # shell here.
        print(f"console-terminal-broker: not starting, {refused.error} ({refused.detail})",
              file=sys.stderr, flush=True)
        return 1
    reconcile()                             # after a restart of the machine: bring them back
    threading.Thread(target=keep_watch, daemon=True).start()
    server = ThreadingHTTPServer((BIND, PORT), Handler)
    server.daemon_threads = True
    gate = socket.create_server((BIND, GATE_PORT), reuse_port=False)
    threading.Thread(target=gate_forever, args=(gate,), daemon=True).start()
    print(f"console-terminal-broker listening on {BIND}:{PORT}, web terminal door on "
          f"{GATE_PORT} -> {TTYD[0]}:{TTYD[1]}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
