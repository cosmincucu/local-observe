"""console-trace — what a tool returned and what the model thought, for the console's Chat.

Why this exists. The assistant's run API (hermes-agent 0.23.1) publishes a `tool.completed` event with a
`preview` of the result, but on the path Chat uses the result is not handed to the function that
builds it, so the preview is always empty; and a model that streams its thinking natively has
that thinking sent nowhere a client of the run API can read. Both are how that release behaves
(`gateway/platforms/api_server_runs.py`, `agent/turn_response_intake.py`).
Hermes offers observer hooks for exactly these two things, so this plugin uses them and Hermes
itself is not patched.

What it does. For sessions that a Chat run started (surface `api_server`):

* `post_tool_call` writes one small file per tool call, named by the call's id, holding the
  first and last part of the result and how much was left out between them;
* `on_stream_delta` (kind `reasoning`; needs `plugins.stream_reasoning_deltas: true` in the assistant's
  config) gathers the thinking of one model response, and `on_stream_end` appends it as one
  line to that session's file. While a response is still streaming, the part so far is kept in
  a `live` file so the app can show it.

The chat relay (`local_observe/console/relay.py`, `RELAY_TRACE_DIR`) reads these
files and adds them to the page of events the app asks for. Nothing else reads them.

Secrets. Every text is passed through the assistant's own redactor with `force=True` BEFORE it is cut
and before it is written, so the spool is never the first place a secret lands in the clear and a
cut can never leave half a secret. The relay masks again with its own patterns when it reads.

Bounds. A tool result keeps HEAD + TAIL characters; a thinking block keeps THINK_HEAD +
THINK_TAIL. Files older than KEEP_S are removed, and a session's thinking file is cut back when
it passes SESSION_MAX bytes. A failure here is swallowed: this observes a turn, it must never
break one.

Standard library only.
"""
from __future__ import annotations

import json
import os
import re
import stat
import threading
import time
from pathlib import Path

HEAD = 3000
TAIL = 2000
THINK_HEAD = 4000
THINK_TAIL = 2000
KEEP_S = 24 * 3600
SESSION_MAX = 512_000
PRUNE_EVERY_S = 600
LIVE_EVERY_S = 1.5
BLOCK_RAW_MAX = 400_000        # a runaway thinking stream stops being gathered here
#: Readable by others ON PURPOSE. The one reader is the chat relay, which runs as root with
#: every capability dropped, so it can read only what the file mode lets anyone read. On the
#: host the spool sits inside the assistant's data directory, which is 0700 and its alone, so no other
#: account on that host can reach these files; in the relay it is one read-only mount.
DIR_MODE = 0o755
FILE_MODE = 0o644
SESSIONS_MAX = 400
SURFACES = frozenset(
    s.strip() for s in os.environ.get("CONSOLE_TRACE_SURFACES", "api_server").split(",") if s.strip())
_SAFE = re.compile(r"[^A-Za-z0-9_.-]")

_lock = threading.Lock()
_sessions: dict[str, float] = {}           # sessions a Chat run started -> last seen
_blocks: dict[str, dict] = {}              # session -> the thinking block being gathered
_last_prune = 0.0


def spool() -> Path:
    home = os.environ.get("CONSOLE_TRACE_DIR")
    if home:
        return Path(home)
    try:
        from hermes_constants import get_hermes_home
        return Path(get_hermes_home()) / "console-trace"
    except Exception:  # noqa: BLE001
        return Path(os.environ.get("HERMES_HOME", "/opt/data")) / "console-trace"


def safe_name(value: str) -> str:
    """A call or session id as a file name: the same rule the relay applies when it reads."""
    return _SAFE.sub("_", str(value))[:128]


def _mask(text: str) -> str:
    """The assistant's redactor, forced. Text that cannot be masked is not kept."""
    try:
        from agent.redact import redact_sensitive_text
        return str(redact_sensitive_text(text, force=True))
    except Exception:  # noqa: BLE001
        return "[not kept: this text could not be masked]"


def excerpt(text: str, head: int, tail: int) -> dict:
    """The masked text when it fits, otherwise its first and last part and what is missing."""
    masked = _mask(text)
    if len(masked) <= head + tail:
        return {"text": masked, "len": len(masked), "omitted": 0}
    return {"text": masked[:head], "tail": masked[-tail:], "len": len(masked),
            "omitted": len(masked) - head - tail}


def _trace_file(path: Path, *, append: bool = False) -> int:
    """Apply relay modes to new entries only inside the private assistant home."""
    root = path.parent.parent
    root.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    home = root.parent.lstat()
    if not stat.S_ISDIR(home.st_mode):
        raise NotADirectoryError(root.parent)
    private = home.st_uid == os.geteuid() and stat.S_IMODE(home.st_mode) == 0o700
    for directory in (root, path.parent):
        try:
            directory.mkdir(mode=DIR_MODE)
        except FileExistsError:
            if not stat.S_ISDIR(directory.lstat().st_mode):
                raise
        else:
            if private:
                directory.chmod(DIR_MODE)
    flags = os.O_WRONLY | os.O_NOFOLLOW | (os.O_APPEND if append else os.O_TRUNC)
    try:
        fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, FILE_MODE)
    except FileExistsError:
        return os.open(path, flags)
    try:
        if private:
            os.fchmod(fd, FILE_MODE)
        return fd
    except OSError:
        os.close(fd)
        raise


def _write(path: Path, data: dict) -> None:
    fresh = path.with_name(path.name + ".new")
    with open(_trace_file(fresh), "w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False)
    os.replace(fresh, path)


def _prune(now: float) -> None:
    global _last_prune
    if now - _last_prune < PRUNE_EVERY_S:
        return
    _last_prune = now
    root = spool()
    for sub in ("tool", "think"):
        try:
            for entry in os.scandir(root / sub):
                try:
                    if now - entry.stat().st_mtime > KEEP_S:
                        os.unlink(entry.path)
                except OSError:
                    pass
        except OSError:
            pass
    with _lock:
        for session in [s for s, seen in _sessions.items() if now - seen > KEEP_S]:
            _sessions.pop(session, None)
            _blocks.pop(session, None)


def _watched(session_id: str, surface: str = "") -> bool:
    """Whether this session belongs to a Chat run. A stream event names its surface; a tool
    call does not, so a tool call counts only for a session a stream event already named."""
    if not session_id:
        return False
    now = time.time()
    with _lock:
        if surface:
            if surface not in SURFACES:
                return False
            if len(_sessions) >= SESSIONS_MAX and session_id not in _sessions:
                _sessions.pop(min(_sessions, key=_sessions.get), None)
            _sessions[session_id] = now
            return True
        if session_id in _sessions:
            _sessions[session_id] = now
            return True
    return False


# -- hooks ----------------------------------------------------------------------------------
def _on_stream_start(session_id: str = "", surface: str = "", turn_id: str = "",
                     iteration: int = 0, **_) -> None:
    try:
        if not _watched(session_id, surface):
            return
        with _lock:
            _blocks[session_id] = {"id": f"{turn_id or 'turn'}:{int(iteration or 0)}",
                                   "at": time.time(), "parts": [], "size": 0, "live": 0.0}
        _prune(time.time())
    except Exception:  # noqa: BLE001
        pass


def _on_stream_delta(delta: str = "", kind: str = "", session_id: str = "", surface: str = "",
                     turn_id: str = "", iteration: int = 0, **_) -> None:
    try:
        if kind != "reasoning" or not delta or not _watched(session_id, surface):
            return
        now = time.time()
        with _lock:
            block = _blocks.get(session_id)
            if block is None:
                block = _blocks[session_id] = {
                    "id": f"{turn_id or 'turn'}:{int(iteration or 0)}", "at": now,
                    "parts": [], "size": 0, "live": 0.0}
            if block["size"] < BLOCK_RAW_MAX:
                block["parts"].append(str(delta))
                block["size"] += len(delta)
            due = now - block["live"] >= LIVE_EVERY_S
            if due:
                block["live"] = now
                snapshot = {"id": block["id"], "at": block["at"], "raw": "".join(block["parts"])}
        if due:
            kept = excerpt(snapshot["raw"], THINK_HEAD, THINK_TAIL)
            _write(spool() / "think" / (safe_name(session_id) + ".live.json"),
                   {"id": snapshot["id"], "at": round(snapshot["at"], 3), "live": True, **kept})
    except Exception:  # noqa: BLE001
        pass


def _on_stream_end(session_id: str = "", surface: str = "", **_) -> None:
    try:
        if not _watched(session_id, surface):
            return
        with _lock:
            block = _blocks.pop(session_id, None)
        root = spool() / "think"
        live = root / (safe_name(session_id) + ".live.json")
        if block is None or not block["parts"]:
            try:
                os.unlink(live)
            except OSError:
                pass
            return
        raw = "".join(block["parts"])
        if not raw.strip():
            return
        line = json.dumps({"id": block["id"], "at": round(block["at"], 3),
                           "end": round(time.time(), 3), **excerpt(raw, THINK_HEAD, THINK_TAIL)},
                          ensure_ascii=False)
        path = root / (safe_name(session_id) + ".jsonl")
        try:
            if path.stat().st_size > SESSION_MAX:
                # Keep the newer half: a long session must not grow one file without end.
                kept = path.read_text(encoding="utf-8", errors="replace").splitlines()
                kept = kept[len(kept) // 2:]
                with open(_trace_file(path.with_name(path.name + ".new")), "w", encoding="utf-8") as handle:
                    handle.write("\n".join(kept) + "\n")
                os.replace(str(path) + ".new", path)
        except OSError:
            pass
        with open(_trace_file(path, append=True), "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
        try:
            os.unlink(live)
        except OSError:
            pass
    except Exception:  # noqa: BLE001
        pass


def _on_post_tool_call(tool_name: str = "", result=None, session_id: str = "",
                       tool_call_id: str = "", **_) -> None:
    try:
        if not tool_call_id or not _watched(session_id):
            return
        if result is None:
            text = ""
        elif isinstance(result, str):
            text = result
        else:
            text = json.dumps(result, ensure_ascii=False, default=str)
        _write(spool() / "tool" / (safe_name(tool_call_id) + ".json"),
               {"at": round(time.time(), 3), "tool": str(tool_name)[:80],
                **excerpt(text, HEAD, TAIL)})
    except Exception:  # noqa: BLE001
        pass


def register(ctx) -> None:
    ctx.register_hook("on_stream_start", _on_stream_start)
    ctx.register_hook("on_stream_delta", _on_stream_delta)
    ctx.register_hook("on_stream_end", _on_stream_end)
    ctx.register_hook("post_tool_call", _on_post_tool_call)
