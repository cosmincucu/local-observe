#!/usr/bin/env python3
"""console-launcher — starts ONE capped headless coding-agent session on the console host.

The console's assistant, running in the agent harness, may start a headless
Claude Code or Codex session when the operator asks it in Chat for work that needs one. The
operator's message is the approval; the assistant never starts one on its own initiative. Limits
per session: 5 US dollars and 60 minutes, one session at a time, and the assistant cannot raise
them. The session may work in its own copy of a repository on the console host, push a branch and
open ONE pull request as its own agent identity; it never merges, and every rule in the
repository's ``AGENTS.md`` binds it.

This is the one program the assistant runs, as root on the console host through
``sudo -n /usr/local/bin/console-launcher``:

    console-launcher start --agent claude --title "Fix the drift row" \\
        --prompt-file /tmp/task.md --repo project [--budget-usd N] [--minutes N] \\
        [--model NAME] [--effort low|medium|high|xhigh] [--request-id ID [--retry-request]] \\
        [--dry-run]
    console-launcher status [--id ID | --request-id ID] [--json]
    console-launcher stop --id ID
    console-launcher list [--json]
    console-launcher reconcile [--json]

``start`` validates everything BEFORE anything is started, prints one JSON line and returns at
once; a detached watcher (its own child) records the exit, publishes a terminal event to the
console inbox, and releases the single-session lock. ``stop`` ends a running session and publishes
``cancelled``; the worktree is left alone. ``reconcile`` delivers a terminal outcome an earlier
attempt could not reach the app; ``start``, ``status``, ``list`` and ``stop`` run it first,
quietly.

WHAT THE OPERATOR SEES WHILE IT RUNS (the shared live-view contract): the watcher follows the
session's own log, turns each event into one plain line (a command it ran, a file it edited, a file
it read, another tool call, what it said, a failed result, the launcher's own notes), masks every
line with the same rule ``status`` uses, and POSTs it to ``POST /api/inbox/runs/<run_id>/activity``
with the job's run token FILE as a bearer credential, at most every 5 seconds, at most 50 lines per
request. An app that refuses those posts changes nothing about the session: the lines stay queued,
the failure is written to ``watcher.log`` once per streak, and the supervision, the lock and the
terminal event behave exactly as they do without any activity at all. ``--effort`` selects the
reasoning effort the assistant passes; the default is ``high`` and the limits do not depend on it.

WHAT IT REFUSES, and where the number comes from: a budget above 5 US dollars or below 0.05, a
wall clock above 60 minutes or below 5, a repository name that is not in the root-owned
``repos.json``, a prompt over 32 000 characters or empty, a title carrying a control character,
and a second session while one is running (an exclusive ``flock`` on
``/run/console-launcher.lock``, whose refusal names the running session). A Codex session has
no spending cap of its own, so its record says ``budget_enforced: false``: the 5 US dollars is the
installation's policy, and the 60 minute wall clock is what Codex actually runs under.

PATHS (each has an environment override so ``--dry-run`` and the tests can run anywhere; the
installed defaults are the ones listed here):

    /etc/local-ai/console-launcher/repos.json          LO_CONSOLE_LAUNCHER_CONFIG_DIR
    /etc/local-ai/console-launcher/inbox-admin.token
    ~/.claude/claude-agent.pat (Claude Code)             LO_CONSOLE_LAUNCHER_GIT_TOKEN_FILE
    ~/.codex/codex-agent.pat   (Codex)
    /var/lib/console-launcher/<id>/                    LO_CONSOLE_LAUNCHER_STATE_DIR
    /var/lib/console-launcher/<id>-session/
    /var/lib/console-launcher/requests/<request id>.json
    /run/console-launcher.lock                         LO_CONSOLE_LAUNCHER_LOCK
    <script dir>/launcher_preamble.md          LO_CONSOLE_LAUNCHER_PREAMBLE
    <script dir>/worker_client.py                    LO_CONSOLE_LAUNCHER_INBOX_CLIENT
    ~/git/work/<id>                                      LO_CONSOLE_LAUNCHER_HOME
    https://console.example                              LO_CONSOLE_LAUNCHER_BASE

TWO DIRECTORIES PER SESSION, AND WHY. This launcher runs as root and starts the session as the
operator's unix account, so nothing the session can write may be an instruction to root:

    <state>/<id>/            root 0700: command.json, session.json, run.token, watcher.log,
                             outbox.json, the record lock. The watcher reads its command only
                             from here.
    <state>/<id>-session/    the session's user 0700: prompt.txt, mcp-config.json, inbox.json
                             (the adapter's own state), run.token (the adapter's copy),
                             git-credentials, the log it writes, last-message.txt.

They are siblings, not parent and child, because a 0700 root directory cannot be traversed by the
session's user at all. The watcher treats the session directory as data only: every file it reads
there (the log, the prompt) is opened with ``O_NOFOLLOW``, must be a regular file owned by the
session's user, and is bounded per read. Nothing the session writes is executed, used as a path to
write to, or used as a PID to signal.

No secret is ever printed, logged or put on a command line: the inbox admin token and the job's
run token are FILES, and only their paths appear in a command, a log or the state. A session works
on Gitea as the identity its harness has (Claude Code ``claude-agent``, Codex ``codex-agent``),
with the token file that harness already has in the operator's home; when that file exists, the
launcher copies it into the session's state directory (0600, owned by the session's user) and
hands the session a git credential helper that prints it. When the copy is absent nothing is
invented: the session gets ``GIT_TERMINAL_PROMPT=0`` and a refused push, and the record says
``git_credential: "absent"``.

ONE REQUEST, ONE SESSION. The assistant passes the id of the Chat message that asked for the
session with ``--request-id``. Under the single-session lock, and before anything billable starts,
the launcher writes ``<state root>/requests/<request id>.json`` naming the session it started, so
a retry of the same request (a lost ssh answer, a model that re-issues the command) finds that
session instead of starting a second paid one. A start whose request id is already recorded starts
nothing and answers with the existing session, exit 0, the same JSON line plus ``reused``: whether
that session is running, finished, failed, stopped or never got as far as its process (then
``state`` is ``failed to start``). A new launch for such a request needs a new request id, or
``--retry-request``, which is allowed only when the recorded session ended without ever starting
its process. A start with no ``--request-id`` starts a session of its own.

Every start answer carries a ``view`` link, ``<base>/?watch=<run id>``, once the app has a run id
for the session: that is what the app opens as the pane beside Chat. The launcher prints the link;
the app's side of it belongs to the app.

A TERMINAL OUTCOME IS WRITTEN DOWN BEFORE IT IS SENT: the terminal event and the two outcomes
(what the process did, what the session itself reported) go into ``outbox.json`` in the supervisor
directory before the first attempt. The watcher retries with backoff for a few seconds; whatever is
still owed is delivered by ``reconcile``, which runs first in ``start``, ``status``, ``list`` and
``stop`` and is a subcommand of its own. A run registered with the app whose watcher never started
is published as ``failed`` ("failed to start") the same way. The app refuses a duplicate terminal
event with ``run_finished``, which counts as delivered, so exactly one outcome reaches it.

EXIT CODES. 0 success, 2 a refusal (usage, limits, configuration), 3 a session is already running,
4 an external step failed, 5 no such session. Standard library only, Linux.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

# ── the fixed limits ───────────────────────────────────────────────────────────────────────
MAX_BUDGET_USD = 5.0
MIN_BUDGET_USD = 0.05
MAX_MINUTES = 60
MIN_MINUTES = 5

#: Pi on the installation's local models: no tokens are spent,
#: so the wall clock is the limit that matters and it starts lower. The assistant may ask for more, up
#: to the same 60 minutes as every session.
PI_DEFAULT_MINUTES = 30

#: Early stops for an agent on a weaker model. A local model wastes time in a few
#: recognisable ways, and the watcher already reads the session's log line by line, so it ends
#: such a session itself instead of letting the wall clock run out:
#:   silence_s    nothing new in the log for this long while no step is in progress (a hung model)
#:   tool_s       one step has been running this long (a command waiting for input nobody gives)
#:   repeat       this many identical steps in a row (the same command, the same edit)
#:   steps        this many steps in total
#:   no_change_s  this long at work without one changed file or commit in the worktree
#: None of them counts time in which the session waits for the operator's answer to a question.
#: Only the agents named here are guarded: Claude Code and Codex keep exactly the limits they had.
GUARDS = {
    "pi": {"silence_s": 300, "tool_s": 900, "repeat": 5, "steps": 150, "no_change_s": 900},
}
#: The exit code the watcher records when one of those stops ended the session.
GUARD_EXIT = 125
#: Pi tool names that are a question to the operator: while one is open, no early stop applies.
PI_ASK_TOOLS = ("ask_owner",)

MAX_PROMPT_CHARS = 32000
MAX_TITLE_CHARS = 120
MAX_MODEL_CHARS = 64

#: The reasoning effort a session may ask for. `high` is the default, and no limit depends on
#: it: the 5 US dollars and the 60 minutes hold at every level.
EFFORTS = ("low", "medium", "high", "xhigh")
DEFAULT_EFFORT = "high"

#: A request id: the id of the operator's Chat message, or a stable id the assistant derives
#: when its harness does not show it one. It names the launcher's own file for the request, so it
#: is checked in one place before any path is built from it.
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{8,80}$")

#: The launcher's durable index of request ids, in the state root beside the sessions.
REQUESTS_SUBDIR = "requests"

#: How long the loser of two simultaneous starts for one request waits for the winner's entry.
REQUEST_WAIT_S = 3.0

#: The installation's own details live in a root-owned file in the configuration directory,
#: beside ``repos.json``. See ``read_installation``.
INSTALLATION_FILE = "launcher.json"
DEFAULT_STATE_ROOT = "/var/lib/console-launcher"
DEFAULT_LOCK = "/run/console-launcher.lock"
DEFAULT_CONFIG_DIR = "/etc/local-ai/console-launcher"
WORK_SUBDIR = os.path.join("git", "work")

#: The session's own directory sits BESIDE the supervisor's, not inside it: the supervisor
#: directory is root-owned 0700, so anything nested in it would be unreachable to the session's
#: user.
SESSION_DIR_SUFFIX = "-session"

#: Seconds a writer waits for a session's record lock before giving up.
RECORD_LOCK_TIMEOUT_S = 30.0

#: How many suffixed session ids are tried before a start gives up: every one of them is taken.
MAX_ID_SUFFIX = 50

#: The durable terminal outbox: its name in the supervisor directory, the watcher's own retries
#: (in order, one attempt each), and one publish attempt's time limit (reconcile uses the same).
OUTBOX_NAME = "outbox.json"
OUTBOX_BACKOFF_S = (1.0, 2.0, 4.0)
PUBLISH_TIMEOUT_S = 30
#: How long `git fetch origin main` may take before the start is refused with a sentence, and
#: how long git itself tolerates a transfer slower than 1000 bytes a second.
FETCH_TIMEOUT_S = 90.0
FETCH_STALL_S = 30
#: One start-stage line to the app's live view may take this long and no longer.
STAGE_TIMEOUT_S = 5.0

AGENTS = ("claude", "codex", "pi")
CLAUDE_TOOLS = ("Bash", "Edit", "Write", "Read", "Glob", "Grep",
                "mcp__console-inbox__ask_owner", "mcp__console-inbox__report_progress")

#: Milliseconds a headless Claude Code waits for one MCP tool call: one day, because a question
#: waits for a person.
CLAUDE_MCP_TOOL_TIMEOUT_MS = 86400000
#: Seconds a headless Codex waits for one MCP tool call: the same day.
CODEX_TOOL_TIMEOUT_S = 86400

#: How long the watcher waits past the wall clock before it kills the group itself. `timeout`
#: should end it first; this is the belt for a `timeout` that never fires.
WATCHER_GRACE_S = 120

#: The last lines of a log `status` prints.
LOG_TAIL_LINES = 20

#: Bytes of a log `claude_result` reads back from the end: the result object is the last line.
CLAUDE_RESULT_BYTES = 256 * 1024

# ── the live activity feed (the shared live-view contract) ─────────────────────────────────
#: How often the watcher reads the log and posts what is new.
ACTIVITY_INTERVAL_S = 5.0
#: At most this many lines in one request: the app refuses more with 413.
ACTIVITY_MAX_PER_REQUEST = 50
#: Lines kept while the app refuses them: the newest survive, the oldest are dropped.
ACTIVITY_MAX_QUEUED = 1000
#: One request's timeout, and the answer's size limit.
ACTIVITY_TIMEOUT_S = 10.0
ACTIVITY_ANSWER_BYTES = 64 * 1024
#: At most this many characters of one line, and the kinds the app knows.
MAX_ACTIVITY_TEXT = 400
ACTIVITY_KINDS = ("say", "command", "edit", "read", "tool", "result", "note")
ACTIVITY_PATH = "/api/inbox/runs/{run_id}/activity"
#: The hosts `urllib` may send a run token to over plain http: this machine only, as in the client.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "::ffff:127.0.0.1"})

PREAMBLE_PLACEHOLDERS = ("agent", "budget_usd", "minutes", "worktree", "branch", "repo",
                         "session_id")

CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
REPO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")

#: Anything that could be a credential. Deliberately conservative: a 40-character commit sha is
#: masked too, because a Gitea access token is also 40 hex characters and guessing between them
#: is the failure this exists to prevent. A run has to be 32 characters without a space, a hyphen
#: or a slash, so a path and an ordinary hyphenated phrase survive and a token does not.
MASK_PATTERNS = (
    re.compile(r"\b(sk-ant-|sk-|ghp_|gho_|ghs_|ghu_|glpat-|github_pat_|xox[abpsr]-)[A-Za-z0-9_-]+"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+"),
    re.compile(r"\beyJ[A-Za-z0-9._-]{10,}"),
    re.compile(r"\bAKIA[A-Z0-9]{12,}"),
    re.compile(r"(?<![A-Za-z0-9_+=])[A-Za-z0-9_+=]{32,}(?![A-Za-z0-9_+=])"),
)
MASKED = "[masked]"


class Refused(Exception):
    """A refusal that ends the command with a code, before (or instead of) doing the work."""

    def __init__(self, message: str, code: int = 2) -> None:
        super().__init__(message)
        self.code = code


class Failed(Exception):
    """An external step failed after the work had started."""


# ── paths ───────────────────────────────────────────────────────────────────────────────────

def _env(name: str, default: str) -> str:
    value = os.environ.get(name)
    return value if value else default


def read_installation(config_dir: str) -> dict:
    """The installation's details from ``launcher.json``, or an empty object.

    The file is a root-owned JSON object::

        {"run_as": "operator",                    the unix account sessions run as
         "home": "/home/operator",                its home (default: that account's home)
         "console_url": "https://console.example",  where the console is reached
         "host_label": "build-host",              what the console shows as this host
         "identities": {                          who a session of each agent is on the forge
           "claude": {"login": "...", "email": "...", "token_file": ".config/forge/claude.token"},
           "codex":  {"login": "...", "email": "...", "token_file": ".config/forge/codex.token"}}}

    ``token_file`` is relative to ``home``. A session works as its agent's own forge identity,
    never as the assistant's, and no new copy of a token is made. A missing or malformed file
    is an empty object: ``start`` then refuses with a sentence naming what is not configured.
    """
    try:
        with open(os.path.join(config_dir, INSTALLATION_FILE), encoding="utf-8") as handle:
            loaded = json.load(handle)
    except (OSError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _account_home(account: str) -> str:
    """The home directory of a unix account, or empty where that cannot be known."""
    if not account or os.name != "posix":
        return ""
    try:
        import pwd

        return pwd.getpwnam(account).pw_dir
    except (ImportError, KeyError, OSError):
        return ""


class Paths:
    """Every absolute path this program reads or writes, resolved once."""

    def __init__(self) -> None:
        here = os.path.dirname(os.path.realpath(__file__))
        self.release = _env("LO_CONSOLE_LAUNCHER_RELEASE_DIR", here)
        self.config = _env("LO_CONSOLE_LAUNCHER_CONFIG_DIR", DEFAULT_CONFIG_DIR)
        self.state_root = _env("LO_CONSOLE_LAUNCHER_STATE_DIR", DEFAULT_STATE_ROOT)
        self.lock = _env("LO_CONSOLE_LAUNCHER_LOCK", DEFAULT_LOCK)
        settings = read_installation(self.config)

        def setting(key: str) -> str:
            value = settings.get(key)
            return value.strip() if isinstance(value, str) else ""

        self.base = _env("LO_CONSOLE_LAUNCHER_BASE", setting("console_url")).rstrip("/")
        self.owner = _env("LO_CONSOLE_LAUNCHER_OWNER", setting("run_as"))
        self.home = _env("LO_CONSOLE_LAUNCHER_HOME", setting("home") or _account_home(self.owner))
        self.host_label = setting("host_label") or socket.gethostname()
        identities = settings.get("identities")
        self.identities = identities if isinstance(identities, dict) else {}
        self.work_root = os.path.join(self.home, WORK_SUBDIR)
        self.repos_file = os.path.join(self.config, "repos.json")
        self.admin_token_file = os.path.join(self.config, "inbox-admin.token")
        self.git_token_override = _env("LO_CONSOLE_LAUNCHER_GIT_TOKEN_FILE", "")
        self.preamble_file = _env("LO_CONSOLE_LAUNCHER_PREAMBLE",
                                  os.path.join(self.release, "launcher_preamble.md"))
        self.inbox_client = _env("LO_CONSOLE_LAUNCHER_INBOX_CLIENT",
                                 os.path.join(self.release, "worker_client.py"))
        self.inbox_mcp = _env("LO_CONSOLE_LAUNCHER_INBOX_MCP",
                              os.path.join(self.release, "worker_mcp.py"))
        #: The Pi extension that gives a Pi session `ask_owner` (local_observe/console/pi_extension/).
        self.pi_extension = _env("LO_CONSOLE_LAUNCHER_PI_EXTENSION",
                                 os.path.join(self.release, "ask-owner.ts"))
        #: The installation's model gateway contract (`ai/model-gateway.json`): which gateway, which
        #: models. Installed beside the launcher; a checkout run finds the repository's own.
        self.gateway_contract = _env(
            "LO_CONSOLE_LAUNCHER_GATEWAY",
            next((path for path in (os.path.join(self.release, "model-gateway.json"),
                                    os.path.join(os.path.dirname(self.release), "ai",
                                                 "model-gateway.json"))
                  if os.path.isfile(path)), os.path.join(self.release, "model-gateway.json")))
        #: Pi's own provider table on this host, which must name that gateway under PI_PROVIDER.
        self.pi_models = _env("LO_CONSOLE_LAUNCHER_PI_MODELS",
                              os.path.join(self.home, ".pi", "agent", "models.json"))
        self.python = _env("LO_CONSOLE_LAUNCHER_PYTHON", sys.executable or "python3")

    def git_token_file(self, agent: str) -> str:
        """The Gitea token file of the identity a session of this agent works as."""
        return self.git_token_override or os.path.join(self.home, self.identity(agent)[2])

    def identity(self, agent: str) -> tuple[str, str, str]:
        """(login, email, token file relative to home) of the forge identity one agent's
        sessions work as, from ``launcher.json``. Refused when it is not configured."""
        entry = self.identities.get(agent)
        fields = [entry.get(key) if isinstance(entry, dict) else None
                  for key in ("login", "email", "token_file")]
        if not all(isinstance(value, str) and value.strip() and not CONTROL_RE.search(value)
                   for value in fields):
            raise Refused(f"{INSTALLATION_FILE} in {self.config} names no forge identity for "
                          f"{agent} sessions (identities.{agent}: login, email, token_file). "
                          "Nothing was started.")
        login, email, token_file = (value.strip() for value in fields)
        if os.path.isabs(token_file) or ".." in token_file.split("/"):
            raise Refused(f"identities.{agent}.token_file in {INSTALLATION_FILE} must be a path "
                          "inside the session account's home. Nothing was started.")
        return login, email, token_file

    def require_installation(self) -> None:
        """Refuse a start on a host that has not been told who it runs as or where the console is."""
        missing = [name for name, value in (("run_as", self.owner), ("console_url", self.base),
                                            ("home", self.home)) if not value]
        if missing:
            raise Refused(f"{INSTALLATION_FILE} in {self.config} does not set "
                          f"{', '.join(missing)}. Nothing was started.")

    def supervisor_dir(self, session_id: str) -> str:
        """What root owns for one session, and the only place the watcher reads a command."""
        return os.path.join(self.state_root, session_id)

    def session_dir(self, session_id: str) -> str:
        """What the session's own user owns: its prompt, log, adapter state and token copy."""
        return os.path.join(self.state_root, session_id + SESSION_DIR_SUFFIX)

    def record_file(self, session_id: str, name: str) -> str:
        """One of the supervisor's own files: the record, its command, the outbox, the log."""
        return os.path.join(self.supervisor_dir(session_id), name)

    def request_dir(self) -> str:
        """Root's index of request ids, beside the session directories."""
        return os.path.join(self.state_root, REQUESTS_SUBDIR)

    def request_file(self, request_id: str) -> str:
        """Which session one request id started. The id is checked before this is called."""
        return os.path.join(self.request_dir(), request_id + ".json")


# ── small helpers ───────────────────────────────────────────────────────────────────────────

def mask(text: str) -> str:
    """Replace anything token-shaped. Used on every line this program prints from a log."""
    out = text
    for pattern in MASK_PATTERNS:
        out = pattern.sub(MASKED, out)
    return out


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def stamp(when: datetime) -> str:
    return when.strftime("%Y%m%dT%H%M%SZ")


def read_json(path: str, default=None):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as exc:
        raise Refused(f"{path} could not be read as JSON: {exc}") from exc


def write_json(path: str, payload: dict, mode: int = 0o600) -> None:
    """Write a JSON file atomically, readable only by the user that created it.

    The temporary name is unique per writer, so two processes writing the same file cannot publish
    each other's half-written copy.
    """
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    descriptor, temp = tempfile.mkstemp(prefix=os.path.basename(path) + ".tmp.", dir=directory)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp, mode)
        except OSError:
            pass
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


class RecordLock:
    """An exclusive lock on one session's record, held while it is read and rewritten.

    Every update to `session.json` and `outbox.json` is a read-modify-write under this lock. Without
    it, two writers that each read the whole record, change one field and replace the file lose one
    another's fields whenever their writes interleave.
    """

    def __init__(self, path: str) -> None:
        self.path = path
        self.handle = None

    def __enter__(self) -> RecordLock:
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self.handle = open(self.path, "a+", encoding="utf-8")
        deadline = time.monotonic() + RECORD_LOCK_TIMEOUT_S
        while True:
            try:
                if os.name == "posix":
                    import fcntl

                    fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                else:
                    import msvcrt

                    self.handle.seek(0, os.SEEK_END)
                    if self.handle.tell() == 0:
                        self.handle.write("\n")
                        self.handle.flush()
                    self.handle.seek(0)
                    msvcrt.locking(self.handle.fileno(), msvcrt.LK_NBLCK, 1)
                return self
            except OSError:
                if time.monotonic() >= deadline:
                    try:
                        self.handle.close()
                    except OSError:
                        pass
                    self.handle = None
                    raise Failed(f"the record lock {self.path} could not be taken within "
                                 f"{RECORD_LOCK_TIMEOUT_S:.0f} s") from None
                time.sleep(0.05)

    def __exit__(self, *exc) -> None:
        if self.handle is None:
            return
        try:
            if os.name == "posix":
                import fcntl

                fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
            else:
                import msvcrt

                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        try:
            self.handle.close()
        except OSError:
            pass
        self.handle = None


def merge_record(path: str, **fields) -> dict:
    """Read one JSON record, merge the given fields and write it back, under its own lock."""
    with RecordLock(path + ".lock"):
        record = read_json(path, default={}) or {}
        if not isinstance(record, dict):
            record = {}
        record.update(fields)
        write_json(path, record)
    return record


# ── the request index: one request, one session ────────────────────────────────────────────

def checked_request_id(raw) -> str:
    """The request id as the launcher accepts it, or "" when none was given.

    One place checks it: the id becomes a file name and a value written into a record, so anything
    else (a slash, a dot-dot, a pasted paragraph, a stray newline) is refused rather than repaired.
    """
    text = str(raw or "")
    if not text:
        return ""
    if not REQUEST_ID_RE.fullmatch(text):
        raise Refused(
            f"--request-id {text!r} must be 8 to 80 characters of letters, digits and "
            "_ . : - (the id of the operator's Chat message, such as msg_0123456789abcdef, is fine). "
            "Nothing was started.")
    return text


def read_request(paths: Paths, request_id: str) -> dict:
    """What the launcher recorded for a request id, or {} when it has never seen it."""
    if not request_id:
        return {}
    record = read_json(paths.request_file(request_id), default=None)
    return record if isinstance(record, dict) else {}


def write_request(paths: Paths, request_id: str, entry: dict) -> dict:
    """Record which session a request id started, atomically and under its own lock.

    This is the durable half of "one request, one session". It is written while the
    single-session lock is held and before anything billable is started, so two starts for one
    request cannot both proceed even when they arrive in the same instant. The file is root's,
    0600 in a 0700 directory: the session it names cannot rewrite its own request mapping.
    """
    path = paths.request_file(request_id)
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    payload = dict(entry, request_id=request_id)
    with RecordLock(path + ".lock"):
        write_json(path, payload)
    return payload


def recorded_session(paths: Paths, entry: dict) -> dict:
    """The record of the session a request entry names, or {} when there is none to read."""
    session_id = str(entry.get("session_id") or "")
    if not session_id:
        return {}
    record = read_json(paths.record_file(session_id, "session.json"), default=None)
    return record if isinstance(record, dict) else {}


def request_answer(paths: Paths, request_id: str, entry: dict) -> dict:
    """The answer a duplicate start gets: the session the request already started."""
    record = recorded_session(paths, entry)
    if not record:
        # The index is written after the record, so this is a damaged state directory rather than
        # a session that ran: say that, and do not invent an outcome for it.
        return start_answer(paths, {
            "id": str(entry.get("session_id") or ""),
            "agent": entry.get("agent"),
            "request_id": request_id,
            "start_error": "this request is recorded, but the session it names has no record, "
                           "so no session started",
        }, reused=True, state="failed to start")
    return start_answer(paths, record, reused=True)


def request_may_retry(paths: Paths, request_id: str, entry: dict) -> tuple[bool, str]:
    """Whether a new launch may be made for a request that already has a session, and why not.

    `--retry-request` exists for the start that never got as far as a process: a refused worktree
    add, an inbox that refused the registration, a watcher that could not be spawned. Once an
    agent process has run, a second launch for the same request is a second billable session and
    the launcher will not make it.
    """
    session_id = str(entry.get("session_id") or "")
    record = recorded_session(paths, entry)
    if not record:
        return True, ""
    # A watcher is recorded before it tries to start the agent, so a watcher PID alone proves
    # nothing ran. The proof that nothing ran is the watcher's own terminal record: "failed to
    # start", finished, and no agent PID. Anything short of that is an unknown outcome.
    never_ran = (not record.get("pid") and record.get("state") == "failed to start"
                 and record.get("process_outcome") == "failed to start"
                 and bool(record.get("finished_at")))
    if (record.get("pid") or record.get("watcher_pid")) and not never_ran:
        unfinished = record.get("finished_at") is None and record.get("exit_code") is None
        return False, (
            f"request {request_id} already started session {session_id}"
            + (", which has not finished: it is running, or its outcome is not known"
               if unfinished else "")
            + ". A second launch for the same request would be a second billable session: use a "
            "new request id if the operator really asked for another session. Nothing was started.")
    ended = bool(record.get("finished_at") or record.get("exit_code") is not None
                 or record.get("state") == "failed to start")
    if not ended:
        return False, (
            f"the start recorded for request {request_id} (session {session_id}) has not ended, "
            "so a second launch cannot be told apart from a duplicate. Read it with "
            f"`console-launcher status --id {session_id}`. Nothing was started.")
    return True, ""


def await_request(paths: Paths, request_id: str, seconds: float) -> dict:
    """Wait, briefly, for another start to record this request.

    Two starts for one request can arrive in the same instant. One holds the single-session lock
    and writes the index; the other is refused by that lock and waits here for the write instead
    of answering "another session is already running".
    """
    deadline = time.monotonic() + seconds
    while True:
        entry = read_request(paths, request_id)
        if entry:
            return entry
        if time.monotonic() >= deadline:
            return {}
        time.sleep(0.05)


def owner_uid(paths: Paths) -> int | None:
    """The unix uid of the account a session runs as, or None where that cannot be known."""
    if os.name != "posix":
        return None
    try:
        import pwd

        return pwd.getpwnam(paths.owner).pw_uid
    except (ImportError, KeyError, OSError):
        return None


def open_untrusted(paths: Paths, path: str, *, mode: str = "rb",
                   flags: int = os.O_RDONLY, create_mode: int | None = None):
    """Open a file the session's own user owns, as data, never as an instruction.

    The session owns the directory these files live in, so whatever is in them is its own data.
    `O_NOFOLLOW` refuses a symlink (which could point at a file root must not write), the target
    must be a regular file (never a fifo or a device), and it must belong to the session's user.
    Anything else is refused rather than read or written.
    """
    extra = getattr(os, "O_NOFOLLOW", 0)
    if create_mode is not None:
        extra |= os.O_CREAT
    try:
        descriptor = os.open(path, flags | extra,
                             0o600 if create_mode is None else create_mode)
    except OSError as exc:
        raise Refused(f"{path} could not be opened: {exc.strerror or exc}. Nothing was read "
                      "or written.", 4) from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise Refused(f"{path} is not a regular file, so the launcher will not use it.", 4)
        wanted = owner_uid(paths)
        if wanted is not None and info.st_uid != wanted:
            raise Refused(
                f"{path} is not owned by the session's user ({paths.owner}), so the launcher "
                "will not use it.", 4)
        return os.fdopen(descriptor, mode)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


def process_start_time(pid) -> str | None:
    """Field 22 of /proc/<pid>/stat (the start time), or None where it cannot be read.

    A PID on its own is not a process: the number is reused, and `stop` must never signal a
    process it did not start. The start time is what makes the recorded identity checkable.
    """
    if os.name != "posix" or not os.path.isdir("/proc"):
        return None
    try:
        with open(f"/proc/{int(pid)}/stat", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except (OSError, TypeError, ValueError):
        return None
    cut = text.rfind(")")
    if cut < 0:
        return None
    fields = text[cut + 2:].split()
    if len(fields) < 20:
        return None
    return fields[19]


def program(name: str, *, extra: tuple[str, ...] = (), required: bool = True) -> str:
    """Resolve an external program: a known home-relative location first, then PATH.

    A dry run resolves leniently (a missing program prints its bare name instead of refusing),
    because it exists to show the command without running anything.
    """
    for candidate in extra:
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which(name)
    if found:
        return found
    if required:
        raise Refused(
            f"{name} was not found: neither the expected location nor PATH has it. Nothing was "
            "started. Install it on this host or point the launcher at it.")
    return name


def agent_program(paths: Paths, agent: str, *, required: bool) -> str:
    home_located = {
        "claude": (os.path.join(paths.home, ".local", "bin", "claude"),),
        "codex": (os.path.join(paths.home, ".npm-global", "bin", "codex"),),
        "pi": (os.path.join(paths.home, ".npm-global", "bin", "pi"),),
    }
    return program(agent, extra=home_located[agent], required=required)


def running_as_root() -> bool:
    return os.name == "posix" and os.geteuid() == 0


def elevation_argv(paths: Paths, argv: list[str]) -> list[str] | None:
    """The command that re-runs this launcher as root, or None when it must not re-run.

    The installed launcher needs root (the mint token is root-only and the session is started as
    the operator's account). The assistant's harness holds any command line containing
    `sudo -n ... --flag` for an approval click that the Chat tab cannot deliver, so the launcher
    raises itself instead and the assistant's command names only the launcher. This grants nothing
    new: the caller already needs passwordless sudo for it to work, and every limit is checked
    after the re-run exactly as before. It happens only for the installed configuration directory,
    never under a test's or an operator's override.
    """
    if os.name != "posix" or running_as_root() or paths.config != DEFAULT_CONFIG_DIR:
        return None
    return [program("sudo", required=True), "-n", "--", sys.executable, "-X", "utf8",
            os.path.realpath(__file__), *argv]


def as_owner(argv: list[str], *, paths: Paths) -> list[str]:
    """Run a command as the operator's unix account: the launcher itself runs as root on the
    console host."""
    if running_as_root():
        return [program("sudo", required=True), "-u", paths.owner, "-H", "--", *argv]
    return list(argv)


def chown_to_owner(path: str, owner: str) -> None:
    """Give the state tree to the operator's unix account. A no-op unless the launcher really is
    root."""
    if not running_as_root():
        return
    import pwd

    record = pwd.getpwnam(owner)
    for dirpath, dirnames, filenames in os.walk(path):
        for name in dirnames + filenames:
            try:
                os.chown(os.path.join(dirpath, name), record.pw_uid, record.pw_gid)
            except OSError:
                pass
    try:
        os.chown(path, record.pw_uid, record.pw_gid)
    except OSError:
        pass


def run(argv: list[str], *, cwd: str | None = None, timeout: float = 600,
        ) -> subprocess.CompletedProcess:
    """One external command, captured. Its failure is the caller's to explain."""
    try:
        return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                              stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace")
    except FileNotFoundError as exc:
        raise Failed(f"{argv[0]} could not be started: {exc}") from exc
    except subprocess.TimeoutExpired:
        raise Failed(f"{shlex.join(argv[:2])} did not finish in {timeout:.0f} s") from None
    except OSError as exc:
        raise Failed(f"{argv[0]} could not be started: {exc}") from exc


def detail(done: subprocess.CompletedProcess) -> str:
    text = (done.stderr or "").strip() or (done.stdout or "").strip()
    return mask(text.splitlines()[-1]) if text else f"exit {done.returncode}"


# ── the single-session lock ─────────────────────────────────────────────────────────────────

class Lock:
    """An exclusive lock on one file, held for as long as the handle is open.

    `flock` on POSIX and `msvcrt.locking` on Windows, so the refusal is the same statement
    everywhere a test can run it; the production host is Linux.
    """

    def __init__(self, path: str) -> None:
        self.path = path
        self.handle = None

    def acquire(self) -> Lock:
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        handle = open(self.path, "a+", encoding="utf-8")
        try:
            if os.name == "posix":
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                import msvcrt

                handle.seek(0, os.SEEK_END)
                if handle.tell() == 0:
                    handle.write("\n")
                    handle.flush()
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            who = ""
            try:
                handle.seek(0)
                holder = handle.read().strip()
            except OSError:
                holder = ""
            handle.close()
            try:
                record = json.loads(holder) if holder else {}
            except ValueError:
                record = {}
            if isinstance(record, dict) and record.get("id"):
                who = (f" ({record['id']}, started {record.get('started_at', 'unknown')}, "
                       f"agent {record.get('agent', 'unknown')})")
            elif holder:
                who = f" ({mask(holder)})"
            raise Refused(
                f"another session is already running{who}: one session at a time, and this "
                "launcher will not start a second. Stop it with "
                "`console-launcher stop --id <id>` or wait for it to finish.", 3) from None
        self.handle = handle
        return self

    def announce(self, record: dict) -> None:
        if self.handle is None:
            return
        self.handle.seek(0)
        self.handle.truncate()
        self.handle.write(json.dumps(record, sort_keys=True))
        self.handle.flush()

    def clear(self) -> None:
        if self.handle is None:
            return
        try:
            self.handle.seek(0)
            self.handle.truncate()
            self.handle.write("")
            self.handle.flush()
        except OSError:
            pass

    def hand_over(self) -> None:
        """Close this process's handle WITHOUT unlocking, after a child inherited the descriptor.

        A `flock` belongs to the open file description, which the child shares: an explicit
        unlock here would release the child's lock too, and a second session could start while
        the first one is still running. Closing one of the two descriptors leaves the lock held
        by the other.
        """
        if self.handle is not None:
            try:
                self.handle.close()
            except OSError:
                pass
            self.handle = None

    def release(self) -> None:
        if self.handle is None:
            return
        try:
            if os.name == "posix":
                import fcntl

                fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
            else:
                import msvcrt

                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        try:
            self.handle.close()
        except OSError:
            pass
        self.handle = None


def lock_holder(path: str) -> dict:
    """What the lock file says the running session is, or {}."""
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read().strip()
    except OSError:
        return {}
    if not text:
        return {}
    try:
        record = json.loads(text)
    except ValueError:
        return {"id": mask(text)}
    return record if isinstance(record, dict) else {}


# ── validation and the plan ─────────────────────────────────────────────────────────────────

def load_repos(paths: Paths) -> dict:
    """{name: absolute path of a canonical clone} from the root-owned repos.json."""
    if not os.path.isfile(paths.repos_file):
        raise Refused(
            f"{paths.repos_file} does not exist: no repository may be worked in until it does. "
            'It is a root-owned JSON object of name -> path, for example {"project": '
            '"/home/operator/git/project"}.')
    document = read_json(paths.repos_file, default=None)
    if not isinstance(document, dict) or not document:
        raise Refused(f"{paths.repos_file} must be a JSON object of repository name -> path.")
    repos: dict[str, str] = {}
    for name, path in document.items():
        if not REPO_NAME_RE.match(str(name)) or not isinstance(path, str):
            raise Refused(f"{paths.repos_file}: {name!r} must name a repository and a path.")
        repos[str(name)] = path
    return repos


def resolve_repo(paths: Paths, name: str) -> str:
    repos = load_repos(paths)
    if name not in repos:
        raise Refused(
            f"{name!r} is not an allowed repository. {paths.repos_file} allows: "
            + ", ".join(sorted(repos)) + ". Nothing was started.")
    path = repos[name]
    if not os.path.isabs(path):
        raise Refused(f"{paths.repos_file}: {name!r} must be an absolute path, not {path!r}.")
    if not os.path.isdir(path):
        raise Refused(f"{paths.repos_file}: {name!r} points at {path}, which is not a directory.")
    if not os.path.exists(os.path.join(path, ".git")):
        raise Refused(f"{paths.repos_file}: {name!r} points at {path}, which is not a git clone.")
    return path


def read_prompt(path: str) -> str:
    if not path:
        raise Refused("--prompt-file is required: the session's prompt is a file, never an "
                      "argument.")
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except FileNotFoundError:
        raise Refused(f"the prompt file {path} does not exist. Nothing was started.") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise Refused(f"the prompt file {path} could not be read as UTF-8: {exc}") from exc
    text = text.strip()
    if not text:
        raise Refused("the prompt file is empty: say what the session has to do. Nothing was "
                      "started.")
    if len(text) > MAX_PROMPT_CHARS:
        raise Refused(
            f"the prompt is {len(text)} characters; the limit is {MAX_PROMPT_CHARS}. Write the "
            "goal and the constraints, and let the session read the repository for the rest.")
    return text


def read_preamble(paths: Paths, plan: dict) -> str:
    try:
        with open(paths.preamble_file, encoding="utf-8") as handle:
            template = handle.read()
    except OSError as exc:
        raise Refused(f"the preamble {paths.preamble_file} could not be read: {exc}") from exc
    if not template.strip():
        raise Refused(f"the preamble {paths.preamble_file} is empty; every session needs it.")
    values = {
        "agent": plan["agent"],
        "budget_usd": f"{plan['budget_usd']:.2f}",
        "minutes": str(plan["minutes"]),
        "worktree": plan["worktree"],
        "branch": plan["branch"],
        "repo": plan["repo"],
        "session_id": plan["id"],
    }
    text = template
    for name in PREAMBLE_PLACEHOLDERS:
        text = text.replace("{{" + name + "}}", values[name])
    leftover = re.findall(r"\{\{([A-Za-z0-9_]+)\}\}", text)
    if leftover:
        raise Refused(f"the preamble {paths.preamble_file} carries unknown placeholders: "
                      + ", ".join(sorted(set(leftover))))
    return text.rstrip() + "\n"


def _number(name: str, raw, *, low: float, high: float, unit: str) -> float:
    try:
        value = float(raw)
    except (TypeError, ValueError):
        raise Refused(f"{name} must be a number, not {raw!r}.") from None
    if value != value or value in (float("inf"), float("-inf")):
        raise Refused(f"{name} must be a finite number.")
    if value > high:
        raise Refused(f"{name} {value:g} is above the limit of {high:g} {unit}. The limits are "
                      "fixed: this launcher cannot raise them.")
    if value < low:
        raise Refused(f"{name} {value:g} is below the minimum of {low:g} {unit}.")
    return value


def branch_exists(paths: Paths, repo_path: str, branch: str) -> bool:
    """Whether the repository already has this local branch.

    `git branch --list <name>` prints nothing for a branch that does not exist, so a real git and
    a stub that exits 0 agree on the answer. The printed names are compared exactly, so nothing
    else on stdout can be mistaken for a branch. The check is read-only and runs as the
    operator's account.
    """
    git = program("git", required=False)
    try:
        done = run(as_owner([git, "-C", repo_path, "branch", "--list", branch], paths=paths),
                   timeout=60)
    except Failed:
        return False
    if done.returncode != 0:
        return False
    names = [line.strip().lstrip("* ").strip() for line in (done.stdout or "").splitlines()
             if line.strip()]
    return branch in names


def validate(paths: Paths, args) -> dict:
    """Everything that must be true before anything is started, as one plan or one refusal."""
    if args.agent not in AGENTS:
        raise Refused(f"--agent must be one of {', '.join(AGENTS)}, not {args.agent!r}.")

    title = (args.title or "").strip()
    if not title:
        raise Refused("--title is required: it is what the operator sees under Running.")
    if CONTROL_RE.search(title):
        raise Refused("--title carries a control character; use plain words on one line.")
    if len(title) > MAX_TITLE_CHARS:
        raise Refused(f"--title is {len(title)} characters; the limit is {MAX_TITLE_CHARS}.")

    model = (args.model or "").strip()
    if model and (len(model) > MAX_MODEL_CHARS or not MODEL_RE.match(model)):
        raise Refused(f"--model {model!r} is not a model name this launcher will pass on.")
    if args.agent == "pi":
        # A Pi session is recorded as spending nothing because it runs on the installation's own
        # models. That is only true if the launcher itself says which gateway and which model:
        # the name is resolved against the gateway contract here, before anything is created.
        model = pi_local_model(paths, model)

    budget = _number("--budget-usd", args.budget_usd, low=MIN_BUDGET_USD, high=MAX_BUDGET_USD,
                     unit="US dollars per session")
    asked_minutes = getattr(args, "minutes", None)
    if asked_minutes in (None, ""):
        asked_minutes = PI_DEFAULT_MINUTES if args.agent == "pi" else MAX_MINUTES
    minutes = _number("--minutes", asked_minutes, low=MIN_MINUTES, high=MAX_MINUTES,
                      unit="minutes per session")
    if minutes != int(minutes):
        raise Refused("--minutes must be a whole number of minutes.")
    minutes = int(minutes)

    effort = str(getattr(args, "effort", DEFAULT_EFFORT) or DEFAULT_EFFORT).strip()
    if effort not in EFFORTS:
        raise Refused(
            f"--effort must be one of {', '.join(EFFORTS)}, not {effort!r}. The default is "
            f"{DEFAULT_EFFORT}, and the budget and the wall clock do not depend on it.")

    request_id = checked_request_id(getattr(args, "request_id", ""))

    prompt = read_prompt(args.prompt_file)
    repo_path = resolve_repo(paths, args.repo)

    now = utc_now()
    # The id names the worktree, the supervisor directory, the session directory and the branch,
    # so it must not name any of them already. A second start in the same second would otherwise
    # write over a session that has just finished, which is the one way a finish record could be
    # replaced by a start record. A branch that already exists is skipped the same way, because a
    # failed start must never delete a branch this attempt did not create.
    # A dry run reads no repository: it prints what would be made and runs nothing.
    dry_run = bool(getattr(args, "dry_run", False))
    paths.require_installation()
    base_id = f"session-{args.agent}-{stamp(now)}"
    git_login, git_email, _token_file = paths.identity(args.agent)
    session_id = base_id
    suffix = 2
    while (os.path.exists(paths.supervisor_dir(session_id))
           or os.path.exists(paths.session_dir(session_id))
           or os.path.exists(os.path.join(paths.work_root, session_id))
           or (not dry_run
               and branch_exists(paths, repo_path, f"{git_login}/{session_id}"))):
        session_id = f"{base_id}-{suffix}"
        suffix += 1
        if suffix > MAX_ID_SUFFIX:
            raise Refused(
                f"every session id from {base_id} to {base_id}-{MAX_ID_SUFFIX} is already taken "
                "by a directory, a worktree or a branch. Nothing was started; wait a second and "
                "start again.")
    state_dir = paths.supervisor_dir(session_id)
    session_dir = paths.session_dir(session_id)
    plan = {
        "id": session_id,
        "agent": args.agent,
        "title": title,
        "run_title": f"Session: {title}",
        "repo": args.repo,
        "repo_path": repo_path,
        "branch": f"{git_login}/{session_id}",
        "git_login": git_login,
        "git_email": git_email,
        "worktree": os.path.join(paths.work_root, session_id),
        "state_dir": state_dir,
        "session_dir": session_dir,
        "prompt_text": prompt,
        "budget_usd": budget,
        "budget_enforced": args.agent == "claude",
        "minutes": minutes,
        "effort": effort,
        "request_id": request_id,
        "model": model,
        "started_at": iso(now),
        "deadline": iso(now + timedelta(minutes=minutes)),
        # The session's own files, in the directory the session's user owns.
        "log": os.path.join(session_dir, "session.log"),
        "last_message": os.path.join(session_dir, "last-message.txt"),
        "prompt_file": os.path.join(session_dir, "prompt.txt"),
        "mcp_config": os.path.join(session_dir, "mcp-config.json"),
        "session_inbox_state": os.path.join(session_dir, "inbox.json"),
        "session_token_file": os.path.join(session_dir, "run.token"),
        "git_credentials": os.path.join(session_dir, "git-credentials"),
        # Root's own copy of the same two values: the watcher's client calls and the terminal
        # publication read these, and the session can neither read nor write them.
        "inbox_state": os.path.join(state_dir, "inbox.json"),
        "token_file": os.path.join(state_dir, "run.token"),
        "git_token_file": paths.git_token_file(args.agent),
        "git_credential": "present" if os.path.isfile(paths.git_token_file(args.agent)) else "absent",
        "command_file": os.path.join(state_dir, "command.json"),
        "state_file": os.path.join(state_dir, "session.json"),
        "outbox_file": os.path.join(state_dir, OUTBOX_NAME),
    }
    plan["prompt"] = read_preamble(paths, plan) + "\n" + prompt + "\n"
    return plan


# ── the two agent commands ──────────────────────────────────────────────────────────────────

def inbox_env(paths: Paths, plan: dict) -> dict:
    """What the adapter needs. Token FILE paths only; the value is never read here.

    These are the session's own copy of the run token and its own state file: the adapter runs as
    the operator's unix account, so root's copies in the supervisor directory are deliberately not
    named here.
    """
    return {
        "LO_CONSOLE_WORKER_BASE": paths.base,
        "LO_CONSOLE_WORKER_TOKEN_FILE": plan["session_token_file"],
        "LO_CONSOLE_WORKER_STATE_FILE": plan["session_inbox_state"],
        "LO_CONSOLE_WORKER_AGENT_KIND": plan["agent"],
        "LO_CONSOLE_WORKER_LAUNCH_MODE": "local",
        "LO_CONSOLE_WORKER_RUN_TITLE": plan["run_title"],
        "LO_CONSOLE_WORKER_CLIENT": paths.inbox_client,
    }


def git_credential_helper(path: str, login: str) -> str:
    """The git credential helper that answers with the session's login and the copied token file.

    The same shape the harness uses for its own credentials (`GIT_CONFIG_VALUE_0`): a `get`
    prints the username and the password read from a file, so the value never reaches an argument
    or a log.
    """
    return ('!f() { test "$1" = get && echo username=' + login
            + ' && echo "password=$(cat ' + shlex.quote(path) + ')"; }; f')


def session_env(plan: dict) -> dict:
    """The environment the session process itself needs, none of it a secret value."""
    env = {
        "GIT_AUTHOR_NAME": plan["git_login"],
        "GIT_AUTHOR_EMAIL": plan["git_email"],
        "GIT_COMMITTER_NAME": plan["git_login"],
        "GIT_COMMITTER_EMAIL": plan["git_email"],
        # A headless session must fail a push it cannot authenticate instead of waiting for a
        # password prompt nobody will answer.
        "GIT_TERMINAL_PROMPT": "0",
    }
    if plan.get("git_credential") == "present":
        env.update({
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "credential.helper",
            "GIT_CONFIG_VALUE_0": git_credential_helper(plan["git_credentials"], plan["git_login"]),
        })
    if plan["agent"] == "claude":
        env["MCP_TOOL_TIMEOUT"] = str(CLAUDE_MCP_TOOL_TIMEOUT_MS)
    return env


def claude_effort_flag(paths: Paths) -> str:
    """The flag the installed Claude Code documents for reasoning effort, or "".

    Read from `claude --help` on the installed version rather than assumed: a guessed flag name
    would stop a session before it started. An empty answer means this version documents none. The
    probe runs as the operator's account, like the session itself, so no config is written under
    root's home.
    """
    try:
        done = run(as_owner([agent_program(paths, "claude", required=False), "--help"],
                            paths=paths), timeout=60)
    except Failed:
        return ""
    for line in ((done.stdout or "") + "\n" + (done.stderr or "")).splitlines():
        if line.strip().startswith("--effort"):
            return "--effort"
    return ""


def claude_argv(paths: Paths, plan: dict) -> tuple[list[str], dict]:
    """The Claude Code command, its MCP configuration file beside it.

    `--setting-sources` and `--bare` are deliberately absent: the operator's own settings and hooks
    stay in force. The prompt arrives on stdin, so nothing long is put on a command line. The
    output is a stream of JSON events rather than one object at the end, so the watcher can follow
    the session while it runs; print mode requires `--verbose` with that format.
    """
    config = {"mcpServers": {"console-inbox": {
        "command": paths.python,
        "args": [paths.inbox_mcp],
        "env": inbox_env(paths, plan),
    }}}
    if not plan.get("dry_run"):
        write_json(plan["mcp_config"], config)
    argv = [agent_program(paths, "claude", required=not plan.get("dry_run")),
            "-p",
            "--output-format", "stream-json",
            "--verbose",
            "--max-budget-usd", f"{plan['budget_usd']:.2f}"]
    effort = plan.get("effort") or DEFAULT_EFFORT
    effort_flag = claude_effort_flag(paths)
    if effort_flag:
        argv += [effort_flag, effort]
    elif effort != DEFAULT_EFFORT:
        raise Refused(
            f"--effort {effort} was asked for, but the installed Claude Code documents no "
            "reasoning-effort flag, so this launcher cannot pass it. A Claude Code session "
            "runs at the agent's own default; start it with --effort high, or use --agent codex.")
    if plan["model"]:
        argv += ["--model", plan["model"]]
    argv += ["--mcp-config", plan["mcp_config"],
             "--permission-mode", "acceptEdits",
             "--allowedTools", *CLAUDE_TOOLS]
    return argv, session_env(plan)


def git_write_roots(plan: dict) -> list[str]:
    """The directories outside the worktree that a commit and a push in it have to write."""
    common = os.path.join(plan["repo_path"], ".git")
    return [os.path.join(common, "worktrees", os.path.basename(plan["worktree"])),
            os.path.join(common, "objects"),
            os.path.join(common, "refs"),
            os.path.join(common, "logs")]


def codex_argv(paths: Paths, plan: dict) -> tuple[list[str], dict]:
    """The Codex command: the requested effort, approvals never, network for the inbox.

    `default_tools_approval_mode="approve"` is what stops a headless Codex asking its own
    approval prompt and refusing the tools.
    """
    settings = {
        "mcp_servers.console_inbox.command": json.dumps(paths.python),
        "mcp_servers.console_inbox.args": json.dumps([paths.inbox_mcp]),
        # A TOML inline table, not JSON: the installed Codex CLI reads the JSON form of this
        # environment as a string and refuses to start ("invalid type: string").
        "mcp_servers.console_inbox.env": "{" + ", ".join(
            f"{key} = {json.dumps(value)}" for key, value in sorted(inbox_env(paths, plan).items())) + "}",
        "mcp_servers.console_inbox.tool_timeout_sec": str(CODEX_TOOL_TIMEOUT_S),
        "mcp_servers.console_inbox.default_tools_approval_mode": '"approve"',
        "model_reasoning_effort": json.dumps(plan.get("effort") or DEFAULT_EFFORT),
        "approval_policy": '"never"',
        "sandbox_workspace_write.network_access": "true",
        # A linked worktree keeps its index and HEAD in the canonical repository's
        # `.git/worktrees/<name>/`, and a commit writes objects, refs and their logs in the
        # shared `.git`. All of that is outside the worktree, so without these writable roots
        # Codex's sandbox refuses it ("Read-only file system") and a session can write files but
        # never commit or push. These four directories are what a commit and a push write;
        # `.git/config` and `.git/hooks` stay read-only on purpose, because a hook is code the
        # operator's own git would run later.
        "sandbox_workspace_write.writable_roots": json.dumps(git_write_roots(plan)),
    }
    # Codex hands its commands only the environment its own policy allows, and the installed
    # policy is `inherit = "core"`: the git identity and the credential helper set for this
    # process would never reach `git` ("Author identity unknown"), so they are given through
    # Codex's own table instead. None of them is a secret value: the helper names a file, it
    # does not hold the token.
    for key, value in sorted(session_env(plan).items()):
        if key.startswith("GIT_"):
            settings[f"shell_environment_policy.set.{key}"] = json.dumps(str(value))
    argv = [agent_program(paths, "codex", required=not plan.get("dry_run")),
            "exec",
            "--skip-git-repo-check",
            "-C", plan["worktree"],
            "--json",
            "-o", plan["last_message"],
            "--sandbox", "workspace-write"]
    if plan["model"]:
        argv += ["-m", plan["model"]]
    for key, value in settings.items():
        argv += ["-c", f"{key}={value}"]
    argv.append("-")                        # the prompt is read from stdin
    return argv, session_env(plan)


#: The name Pi's provider table on the session host gives the installation's model gateway.
PI_PROVIDER = _env("LO_CONSOLE_LAUNCHER_PI_PROVIDER", "local")


def gateway_contract(paths: Paths) -> dict:
    """The installation's gateway contract, or a refusal: no contract, no local session."""
    contract = read_json(paths.gateway_contract, default=None)
    models = contract.get("chat_models") if isinstance(contract, dict) else None
    if not isinstance(contract, dict) or not isinstance(contract.get("base_url"), str) \
            or not isinstance(models, list) or not all(isinstance(m, str) and m for m in models) \
            or contract.get("model") not in models:
        raise Refused(
            f"the gateway contract {paths.gateway_contract} is missing or unreadable, so this "
            "launcher cannot say which models are the installation's own. Nothing was started; "
            "install model-gateway.json beside the launcher.")
    return contract


def pi_local_model(paths: Paths, asked: str) -> str:
    """The model a Pi session runs on: one the gateway contract lists, or a refusal.

    With no name asked for it is the contract's default. A name the contract does not list is
    refused here, before a worktree or a job exists: it would either fail after the session had
    started or, worse, resolve to some other provider Pi happens to know.
    """
    contract = gateway_contract(paths)
    model = asked or contract["model"]
    if model not in contract["chat_models"]:
        raise Refused(
            f"--model {model!r} is not one of the installation's local models "
            f"({', '.join(contract['chat_models'])}). A Pi session runs only on those. "
            "Nothing was started.")
    return model


def pi_gateway_check(paths: Paths) -> None:
    """Refuse a host whose Pi does not send PI_PROVIDER to the contract's gateway.

    `--provider` names the provider on the command line, so Pi's default provider cannot
    redirect a session. What that name POINTS at is Pi's own table, so it is read too: the same
    name aimed at another address would be a paid session recorded as a free one.
    """
    contract = gateway_contract(paths)
    table = read_json(paths.pi_models, default=None)
    provider = (table.get("providers") or {}).get(PI_PROVIDER) if isinstance(table, dict) else None
    address = str((provider or {}).get("baseUrl") or "").rstrip("/")
    if not isinstance(provider, dict) or address != contract["base_url"].rstrip("/"):
        raise Refused(
            f"Pi on this host does not send provider {PI_PROVIDER!r} to the model gateway "
            f"({contract['base_url']}): {paths.pi_models} says "
            f"{address or 'nothing for it'}. Nothing was started.")


def pi_argv(paths: Paths, plan: dict) -> tuple[list[str], dict]:
    """The Pi command: print mode, one JSON event per line, the installation's local model.

    The provider and the model are both on the command line, resolved by `validate` against the
    gateway contract: Pi's own default provider and model play no part. `ask_owner` is Pi's own
    extension (`local_observe/console/pi_extension/ask-owner.ts`, installed beside this launcher), which reads
    the same inbox variables the adapter of the other two agents is given, so they go into the
    process environment here. No session file is kept: the launcher's log is the record. A
    spending limit means nothing on a local model, so none is passed and the record says so.
    """
    env = session_env(plan)
    env.update(inbox_env(paths, plan))
    env["LO_CONSOLE_INBOX_PYTHON"] = paths.python
    if not plan.get("dry_run") and not os.path.isfile(paths.pi_extension):
        raise Refused(
            f"the Pi extension {paths.pi_extension} is not installed, so a Pi session could not "
            "ask the operator anything. Nothing was started; install it with the launcher.")
    if not plan.get("dry_run") or os.path.isfile(paths.pi_models):
        pi_gateway_check(paths)
    argv = [agent_program(paths, "pi", required=not plan.get("dry_run")),
            "-p",
            "--mode", "json",
            "--no-session",
            "--extension", paths.pi_extension,
            "--thinking", plan.get("effort") or DEFAULT_EFFORT,
            "--provider", PI_PROVIDER,
            "--model", plan["model"]]
    return argv, env


def build_command(paths: Paths, plan: dict) -> dict:
    """The exact argv, environment and working directory the session runs with."""
    if plan["agent"] == "claude":
        agent_argv, env = claude_argv(paths, plan)
    elif plan["agent"] == "pi":
        agent_argv, env = pi_argv(paths, plan)
    else:
        agent_argv, env = codex_argv(paths, plan)
    timeout_binary = program("timeout", required=not plan.get("dry_run"))
    env_binary = program("env", required=False)
    assignments = [f"{key}={value}" for key, value in sorted(env.items())]
    command = as_owner([env_binary, *assignments, timeout_binary, f"{plan['minutes']}m",
                        *agent_argv], paths=paths)
    return {"argv": command, "env": env, "cwd": plan["worktree"],
            "prompt_file": plan["prompt_file"], "minutes": plan["minutes"],
            "log": plan["log"], "shell": shlex.join(command)}


# ── the state of one session ───────────────────────────────────────────────────────────────

def read_session(paths: Paths, session_id: str) -> dict:
    record = read_json(paths.record_file(session_id, "session.json"), default=None)
    if record is None:
        raise Refused(f"no session {session_id!r} exists under {paths.state_root}.", 5)
    return record


def merge_session(paths: Paths, session_id: str, **fields) -> dict:
    """Merge fields into one session's record under its own lock.

    The record stays in the supervisor's directory and belongs to root: the session it describes
    cannot rewrite what the launcher says about it.
    """
    return merge_record(paths.record_file(session_id, "session.json"), **fields)


def session_ids(paths: Paths) -> list[str]:
    """The sessions under the state root, newest name first.

    A session's own directory carries the `-session` suffix and is not a session, and the index of
    request ids is not one either: both are listed in the same root and are skipped here.
    """
    try:
        names = [name for name in os.listdir(paths.state_root)
                 if name != REQUESTS_SUBDIR
                 and not name.endswith(SESSION_DIR_SUFFIX)
                 and os.path.isdir(os.path.join(paths.state_root, name))]
    except OSError:
        return []
    return sorted(names, reverse=True)


def pid_alive(pid) -> bool:
    if not pid:
        return False
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except (OSError, ValueError):
        return False
    return True


def minutes_between(started_at: str, other: str | None) -> float:
    def parse(value):
        try:
            return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            return None

    start = parse(started_at) if started_at else None
    end = parse(other) if other else utc_now()
    if start is None or end is None:
        return float("nan")
    return max(0.0, (end - start).total_seconds() / 60.0)


def seconds_between(started_at: str, other: str | None = None) -> int | None:
    """Whole seconds from a session's start, or None when the stamp cannot be read."""
    def parse(value):
        try:
            return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            return None

    start = parse(started_at) if started_at else None
    if start is None:
        return None
    end = parse(other) if other else utc_now()
    if end is None:
        return None
    return max(0, int((end - start).total_seconds()))


def claude_result(paths: Paths, log_path: str) -> dict:
    """Cost and turns from Claude Code's own JSON result, which is the log's last JSON line.

    Two log forms are read: `--output-format json` prints ONE object at the end, and
    `--output-format stream-json` prints one event per line whose last line is the same object
    (`type: result`). Only the tail of the file is read, because a stream-json log grows large.
    The log belongs to the session, so it is opened as untrusted data.
    """
    try:
        with open_untrusted(paths, log_path, mode="rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - CLAUDE_RESULT_BYTES))
            lines = handle.read().decode("utf-8", "replace").splitlines()
    except (OSError, Refused):
        return {}
    for line in reversed(lines[-40:]):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and ("total_cost_usd" in record or "num_turns" in record):
            return {key: record[key] for key in
                    ("total_cost_usd", "num_turns", "duration_ms", "is_error", "subtype")
                    if key in record}
    return {}


def agent_reported_outcome(paths: Paths, agent: str, log_path: str) -> dict:
    """What the session itself said about its own outcome, where its log says it.

    Claude Code's result object carries `is_error` and `subtype`; a Codex log has no outcome of
    its own, so nothing is invented. This is kept BESIDE the process outcome, because a session
    that reports an error while exiting 0 (or the reverse) must not be flattened into one word.
    """
    if agent != "claude" or not log_path:
        return {}
    result = claude_result(paths, log_path)
    outcome = {}
    if "is_error" in result:
        outcome["is_error"] = bool(result["is_error"])
    if result.get("subtype"):
        outcome["subtype"] = str(result["subtype"])
    if outcome:
        outcome["source"] = "the session's own result line"
    return outcome


def outcomes_differ(process_outcome, agent_outcome: dict) -> bool:
    """Whether what the process did and what the session reported disagree."""
    if not process_outcome or not isinstance(agent_outcome, dict) or not agent_outcome:
        return False
    if agent_outcome.get("refused_by_the_app"):
        return True
    if "is_error" not in agent_outcome:
        return bool(agent_outcome.get("subtype")) and process_outcome == "completed" \
            and agent_outcome.get("subtype") != "success"
    return bool(agent_outcome.get("is_error")) != (process_outcome == "failed")


def describe_agent_outcome(agent_outcome: dict) -> str:
    """One plain sentence about what the session itself reported."""
    if agent_outcome.get("refused_by_the_app"):
        return ("the app already held this run's own terminal outcome, so the launcher's was "
                "not published")
    parts = []
    if "is_error" in agent_outcome:
        parts.append("an error" if agent_outcome["is_error"] else "no error")
    if agent_outcome.get("subtype"):
        parts.append(f"subtype {agent_outcome['subtype']}")
    if agent_outcome.get("source"):
        parts.append(f"from {agent_outcome['source']}")
    return ", ".join(parts) if parts else "nothing recorded"


def log_tail(paths: Paths, log_path: str, lines: int = LOG_TAIL_LINES) -> list[str]:
    try:
        with open_untrusted(paths, log_path, mode="r") as handle:
            tail = handle.read().splitlines()[-lines:]
    except (OSError, Refused, UnicodeDecodeError):
        return []
    return [mask(line) for line in tail]


def view_link(paths: Paths, run_id) -> str | None:
    """The console's live view of one run, or None before the app has a run id for it.

    The app opens `?watch=<run id>` as the pane beside Chat. The launcher only prints the link: a
    link is never made up from a session id, because only the app knows which runs it holds.
    """
    if not run_id:
        return None
    return f"{paths.base.rstrip('/')}/?watch={urllib.parse.quote(str(run_id), safe='')}"


def start_answer(paths: Paths, record: dict, *, reused: bool, state: str | None = None) -> dict:
    """One start answer, the same shape whether this call started the session or found it.

    `state` is passed only where the caller already knows it: a fresh start has just spawned its
    watcher, and a duplicate start reads the record. Liveness is read from a PID only through
    `session_view`, because `os.kill(pid, 0)` terminates the process on Windows.
    """
    answer = {
        "id": record.get("id"),
        "agent": record.get("agent"),
        "state": state or session_view(paths, record)["state"],
        "worktree": record.get("worktree"),
        "branch": record.get("branch"),
        "log": record.get("log"),
        "session_dir": record.get("session_dir"),
        "state_dir": record.get("state_dir"),
        "inbox_job_id": record.get("job_id"),
        "inbox_run_id": record.get("run_id"),
        "budget_usd": record.get("budget_usd"),
        "budget_enforced": record.get("budget_enforced"),
        "minutes": record.get("minutes"),
        "started_at": record.get("started_at"),
        "effort": record.get("effort"),
        "git_credential": record.get("git_credential"),
        "deadline": record.get("deadline"),
        "request_id": record.get("request_id") or "",
        "view": view_link(paths, record.get("run_id")),
        "status": f"console-launcher status --id {record.get('id')}",
    }
    if reused:
        answer["reused"] = True
    if record.get("exit_code") is not None:
        answer["exit_code"] = record.get("exit_code")
    if answer["state"] == "failed to start":
        answer["detail"] = (record.get("start_error")
                            or "the session never started its process")
    return answer


def session_view(paths: Paths, record: dict) -> dict:
    """One honest description of a session's state, whether it is running or finished."""
    session_id = str(record.get("id") or "")
    if not session_id:
        return {"state": "unknown", "detail": "the state file carries no session id"}
    log = str(record.get("log") or paths.record_file(session_id, "session.log"))
    exit_code = record.get("exit_code", None)
    finished_at = record.get("finished_at") or None
    if record.get("state") == "failed to start" \
            or record.get("process_outcome") == "failed to start":
        # A start that never got as far as its own process: "finished" would claim it ran.
        state = "failed to start"
    elif exit_code is not None or finished_at:
        state = "finished"
    elif pid_alive(record.get("watcher_pid")) or pid_alive(record.get("pid")):
        state = "running"
    elif record.get("started_at"):
        # Started, no exit recorded, nothing alive: the outcome is not known, never "fine".
        state = "unknown"
    else:
        state = "starting"
    view = {
        "id": session_id,
        "agent": record.get("agent"),
        "title": mask(str(record.get("title") or "")),
        "state": state,
        "exit_code": exit_code,
        "started_at": record.get("started_at"),
        "finished_at": finished_at,
        "minutes_used": round(minutes_between(record.get("started_at"), finished_at), 1),
        "minutes_limit": record.get("minutes"),
        "budget_usd": record.get("budget_usd"),
        "budget_enforced": record.get("budget_enforced"),
        "effort": record.get("effort"),
        "request_id": record.get("request_id") or "",
        "view": view_link(paths, record.get("run_id")),
        "start_error": record.get("start_error"),
        "guard_stop": record.get("guard_stop") or "",
        "git_credential": record.get("git_credential"),
        "worktree": record.get("worktree"),
        "branch": record.get("branch"),
        "repo": record.get("repo"),
        "state_dir": record.get("state_dir"),
        "session_dir": record.get("session_dir"),
        "log": log,
        "job_id": record.get("job_id"),
        "run_id": record.get("run_id"),
        "stop_requested": bool(record.get("stop_requested")),
        "terminal_event": record.get("terminal_event"),
        "terminal_error": record.get("terminal_error"),
        "terminal_delivered_at": record.get("terminal_delivered_at"),
        "process_outcome": record.get("process_outcome"),
        "agent_outcome": record.get("agent_outcome") or {},
    }
    outbox = read_outbox(paths, session_id)
    view["terminal_pending"] = bool(outbox) and not outbox.get("delivered")
    if outbox:
        view["terminal_attempts"] = outbox.get("attempts")
        view["terminal_last_error"] = outbox.get("last_error")
    if record.get("agent") == "claude":
        view.update(claude_result(paths, log))
    view["log_tail"] = log_tail(paths, log)
    return view


# ── publishing to the inbox ────────────────────────────────────────────────────────────────

def inbox_answer(done: subprocess.CompletedProcess) -> dict:
    answer = {}
    for line in (done.stdout or "").splitlines():
        try:
            parsed = json.loads(line)
        except ValueError:
            continue
        if isinstance(parsed, dict) and parsed:
            answer = parsed
    return answer


def publish(paths: Paths, plan: dict, event: str, text: str,
            timeout: float = PUBLISH_TIMEOUT_S) -> dict:
    """Publish one event with the job's run token FILE. Returns what happened, never raises."""
    token_file = plan.get("token_file") or ""
    state_file = plan.get("inbox_state") or ""
    if not token_file:
        return {"event": event, "published": False,
                "detail": "this session recorded no run token, so nothing can be published"}
    argv = [paths.python, "-X", "utf8", paths.inbox_client,
            "--base", paths.base, "--json",
            "progress", "--event", event, "--text", text[:500],
            "--token-file", token_file, "--state-file", state_file]
    try:
        done = run(argv, timeout=timeout)
    except Failed as exc:
        return {"event": event, "published": False, "detail": str(exc)}
    if done.returncode == 0:
        answer = inbox_answer(done)
        return {"event": event, "published": True,
                "state": (answer.get("run") or {}).get("state")}
    message = detail(done)
    if "run_finished" in message:
        # The session published its own terminal event (or somebody stopped it). The app refuses
        # a second one, so that state stands and this records it rather than overriding it.
        return {"event": event, "published": False, "already": True, "detail": message}
    return {"event": event, "published": False, "detail": message}


# ── the durable terminal outbox ───────────────────────────────────────────────────────────

def outbox_path(paths: Paths, session_id: str) -> str:
    return paths.record_file(session_id, OUTBOX_NAME)


def read_outbox(paths: Paths, session_id: str) -> dict:
    """What this session still owes the app, or {} when it owes nothing."""
    record = read_json(outbox_path(paths, session_id), default=None)
    return record if isinstance(record, dict) else {}


def merge_outbox(paths: Paths, session_id: str, **fields) -> dict:
    return merge_record(outbox_path(paths, session_id), **fields)


def terminal_fields(paths: Paths, session_id: str, plan: dict, event: str, text: str,
                    **extra) -> dict:
    """The terminal outcome as the outbox holds it, written down before anything is sent."""
    fields = {
        "run_id": str(plan.get("run_id") or ""),
        "event": event,
        "text": mask(text)[:500],
        "token_file": plan.get("token_file")
        or paths.record_file(session_id, "run.token"),
        "inbox_state": plan.get("inbox_state")
        or paths.record_file(session_id, "inbox.json"),
        "recorded_at": iso(utc_now()),
        "attempts": 0,
        "delivered": False,
    }
    fields.update(extra)
    return fields


def attempt_publish(paths: Paths, session_id: str, outbox: dict | None = None) -> dict:
    """One publish attempt for the outcome the outbox holds; updates the outbox and the record.

    `run_finished` from the app (a duplicate terminal event) counts as delivered: exactly one
    outcome has reached it, and nothing more can be sent for that run.
    """
    outbox = outbox if outbox is not None else read_outbox(paths, session_id)
    if not outbox:
        return {"event": None, "delivered": False, "detail": "nothing is owed for this session"}
    if outbox.get("delivered"):
        return {"event": outbox.get("event"), "delivered": True,
                "detail": f"already delivered at {outbox.get('delivered_at') or 'unknown'}"}
    answer = publish(paths, outbox, str(outbox.get("event") or "failed"),
                     str(outbox.get("text") or ""))
    delivered = bool(answer.get("published") or answer.get("already"))
    fields = {"attempts": int(outbox.get("attempts") or 0) + 1,
              "last_attempt_at": iso(utc_now()),
              "last_error": None if delivered else answer.get("detail")}
    record_fields: dict = {}
    if delivered:
        fields.update({"delivered": True, "delivered_at": iso(utc_now()),
                       "delivery": ("the app accepted it" if answer.get("published") else
                                    "the app already held a terminal event (run_finished)")})
        record_fields = {"terminal_event": outbox.get("event"),
                         "terminal_delivered_at": fields["delivered_at"]}
        record_fields["terminal_error"] = (None if answer.get("published")
                                           else answer.get("detail"))
        if not answer.get("published"):
            agent = outbox.get("agent_outcome") or {}
            fields["agent_outcome"] = dict(agent, refused_by_the_app=True)
            record_fields["agent_outcome"] = fields["agent_outcome"]
    else:
        record_fields = {"terminal_error": answer.get("detail")}
    merge_outbox(paths, session_id, **fields)
    merge_session(paths, session_id, **record_fields)
    return {"event": outbox.get("event"), "delivered": delivered,
            "detail": answer.get("detail")}


def record_and_publish(paths: Paths, session_id: str, fields: dict) -> dict:
    """Write the terminal outcome down, then attempt to send it once.

    The write comes first: a watcher that dies between the two leaves the outcome where the next
    invocation finds it, and an outcome that has already reached the app is never re-sent.
    """
    existing = read_outbox(paths, session_id)
    if existing.get("delivered"):
        merge_outbox(paths, session_id,
                     process_outcome=fields.get("process_outcome"),
                     exit_code=fields.get("exit_code"),
                     agent_outcome=fields.get("agent_outcome") or existing.get("agent_outcome"))
        return {"event": existing.get("event"), "delivered": True,
                "detail": "an outcome had already been delivered for this run"}
    merge_outbox(paths, session_id, **fields)
    return attempt_publish(paths, session_id)


def retry_terminal(paths: Paths, session_id: str) -> dict:
    """The watcher's own bounded retries with backoff, before it releases the session."""
    for delay in OUTBOX_BACKOFF_S:
        outbox = read_outbox(paths, session_id)
        if not outbox or outbox.get("delivered"):
            break
        time.sleep(delay)
        attempt_publish(paths, session_id)
    return read_outbox(paths, session_id)


def reconcile(paths: Paths, *, quiet: bool = True) -> list[dict]:
    """Deliver what an earlier attempt could not: one attempt per session that still owes one."""
    results: list[dict] = []
    for session_id in session_ids(paths):
        outbox = read_outbox(paths, session_id)
        if not outbox or outbox.get("delivered"):
            continue
        answer = attempt_publish(paths, session_id, outbox)
        results.append({"id": session_id, **answer})
        if not quiet:
            state = "delivered" if answer.get("delivered") else "still unpublished"
            print(f"{session_id}: {answer.get('event')} {state}"
                  + ("" if answer.get("delivered") else
                     f" ({answer.get('detail') or 'no detail'})"))
    return results


# ── live activity: what the session is doing, line by line ─────────────────────────────────

def _first_line(text: str) -> str:
    lines = str(text or "").splitlines()
    return lines[0].strip() if lines else ""


def activity_text(value) -> str:
    """One line of activity: masked first, then single-line, then at most 400 characters.

    Masking runs before the text is cut, so a token cannot survive as a fragment of itself.
    """
    raw = "" if value is None else str(value)
    if not raw.strip():
        return ""
    line = _first_line(mask(raw.replace("\r", "\n")))
    if len(line) > MAX_ACTIVITY_TEXT:
        line = line[:MAX_ACTIVITY_TEXT - 1].rstrip() + "…"
    return line


#: The argument keys that say what a tool call is about, most useful first.
SUMMARY_KEYS = ("command", "file_path", "path", "notebook_path", "pattern", "query",
                "description", "url", "prompt", "name", "text")


def argument_summary(value) -> str:
    """A short plain summary of a tool call's arguments: one useful value, else the scalars."""
    if isinstance(value, dict):
        for key in SUMMARY_KEYS:
            item = value.get(key)
            if isinstance(item, (str, int, float)) and str(item).strip():
                return str(item).strip()
        return ", ".join(f"{key}={item}" for key, item in sorted(value.items())
                          if isinstance(item, (str, int, float, bool)))
    if isinstance(value, list):
        return ", ".join(str(item) for item in value
                          if isinstance(item, (str, int, float)))
    return "" if value is None else str(value)


CLAUDE_EDIT_TOOLS = ("Edit", "Write", "MultiEdit", "NotebookEdit")
CLAUDE_READ_TOOLS = ("Read", "NotebookRead", "Glob", "Grep", "LS")


def _tool_result_text(block: dict) -> str:
    content = block.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(str(item.get("text") or "") for item in content
                         if isinstance(item, dict))
    return "" if content is None else str(content)


def _claude_activity(event: dict) -> list[tuple[str, str]]:
    """One Claude Code stream-json event as zero or more (kind, text) pairs."""
    kind = str(event.get("type") or "")
    payload = event.get("message") if isinstance(event.get("message"), dict) else event
    blocks = payload.get("content")
    pairs: list[tuple[str, str]] = []
    if isinstance(blocks, str):
        if kind == "assistant":
            text = activity_text(blocks)
            if text:
                pairs.append(("say", text))
        return pairs
    if not isinstance(blocks, list):
        return pairs
    for block in blocks:
        if not isinstance(block, dict):
            continue
        block_type = block.get("type")
        if block_type == "text" and kind == "assistant":
            text = activity_text(block.get("text"))
            if text:
                pairs.append(("say", text))
        elif block_type == "tool_use":
            name = str(block.get("name") or "").strip()
            summary = activity_text(argument_summary(block.get("input")))
            if name == "Bash":
                if summary:
                    pairs.append(("command", summary))
            elif name in CLAUDE_EDIT_TOOLS:
                if summary:
                    pairs.append(("edit", summary))
            elif name in CLAUDE_READ_TOOLS:
                if summary:
                    pairs.append(("read", summary))
            elif name:
                text = activity_text(f"{name} {summary}".strip())
                if text:
                    pairs.append(("tool", text))
        elif block_type == "tool_result" and block.get("is_error"):
            text = activity_text(_first_line(_tool_result_text(block)))
            if text:
                pairs.append(("result", activity_text("failed: " + text)))
    return pairs


def _codex_change_paths(item: dict) -> list[str]:
    """The paths a file change names, whichever shape the event carries."""
    changes = item.get("changes")
    paths: list[str] = []
    if isinstance(changes, dict):
        paths = [str(path) for path in changes]
    elif isinstance(changes, list):
        for change in changes:
            if isinstance(change, dict) and change.get("path"):
                paths.append(str(change["path"]))
            elif isinstance(change, str):
                paths.append(change)
    return paths


_SHELL_WRAPPER = re.compile(r"""^(?:/usr)?/bin/(?:ba|z|da)?sh -l?c (?P<q>['"])(?P<body>.*)(?P=q)\s*$""", re.S)


def unwrap_shell(command):
    """Codex reports a command as `/bin/bash -lc '<what it ran>'`; show what it ran.

    Only the plain wrapper is removed (one quoted argument with no quote of the same kind inside);
    anything else is returned exactly as reported.
    """
    if not isinstance(command, str):
        return command
    match = _SHELL_WRAPPER.match(command.strip())
    if not match or match.group("q") in match.group("body"):
        return command
    return match.group("body")


def _codex_item_activity(phase: str, item: dict) -> list[tuple[str, str]]:
    """One Codex item at one phase as zero or more (kind, text) pairs."""
    item_type = str(item.get("type") or "")
    pairs: list[tuple[str, str]] = []
    if item_type == "command_execution":
        if phase == "item.started":
            text = activity_text(unwrap_shell(item.get("command")))
            if text:
                pairs.append(("command", text))
        elif phase == "item.completed":
            exit_code = item.get("exit_code")
            if isinstance(exit_code, int) and exit_code != 0:
                pairs.append(("result", f"exit {exit_code}"))
    elif item_type == "agent_message" and phase == "item.completed":
        text = activity_text(item.get("text"))
        if text:
            pairs.append(("say", text))
    elif item_type == "mcp_tool_call" and phase == "item.started":
        name = str(item.get("name") or "").strip()
        if not name:
            name = ".".join(str(part) for part in (item.get("server"), item.get("tool")) if part)
        summary = activity_text(argument_summary(item.get("arguments")))
        text = activity_text(f"{name} {summary}".strip())
        if text:
            pairs.append(("tool", text))
    elif item_type in ("file_change", "patch_apply") and phase == "item.completed":
        for path in _codex_change_paths(item):
            text = activity_text(path)
            if text:
                pairs.append(("edit", text))
    elif item_type == "error":
        text = activity_text(_first_line(str(item.get("message") or "")))
        if text:
            pairs.append(("result", activity_text("failed: " + text)))
    return pairs


def _codex_activity(event: dict) -> list[tuple[str, str]]:
    kind = str(event.get("type") or "")
    if kind in ("item.started", "item.updated", "item.completed"):
        item = event.get("item")
        return _codex_item_activity(kind, item) if isinstance(item, dict) else []
    if kind == "error":
        text = activity_text(_first_line(str(event.get("message") or event.get("error") or "")))
        return [("result", activity_text("failed: " + text))] if text else []
    return []


PI_EDIT_TOOLS = ("edit", "write")
PI_READ_TOOLS = ("read", "grep", "find", "ls")


def _pi_result_text(result) -> str:
    if isinstance(result, dict):
        content = result.get("content")
        if isinstance(content, list):
            return " ".join(str(item.get("text") or "") for item in content
                             if isinstance(item, dict))
        if isinstance(content, str):
            return content
    return "" if result is None else str(result)


def _pi_activity(event: dict) -> list[tuple[str, str]]:
    """One Pi `--mode json` event as zero or more (kind, text) pairs.

    A step is shown when it starts (`tool_execution_start`), a failed one when it ends, and what
    the model said when a message of its own is complete. The streamed fragments
    (`message_update`, `tool_execution_update`) and the echo of the system prompt are not shown.
    """
    kind = str(event.get("type") or "")
    pairs: list[tuple[str, str]] = []
    if kind == "tool_execution_start":
        name = str(event.get("toolName") or "").strip()
        summary = activity_text(argument_summary(event.get("args")))
        if name == "bash":
            if summary:
                pairs.append(("command", summary))
        elif name in PI_EDIT_TOOLS:
            if summary:
                pairs.append(("edit", summary))
        elif name in PI_READ_TOOLS:
            if summary:
                pairs.append(("read", summary))
        elif name:
            text = activity_text(f"{name} {summary}".strip())
            if text:
                pairs.append(("tool", text))
    elif kind == "tool_execution_end" and event.get("isError"):
        text = activity_text(_first_line(_pi_result_text(event.get("result"))))
        if text:
            pairs.append(("result", activity_text("failed: " + text)))
    elif kind == "message_end":
        message = event.get("message")
        if isinstance(message, dict) and message.get("role") == "assistant":
            content = message.get("content")
            blocks = content if isinstance(content, list) else [{"type": "text", "text": content}]
            for block in blocks:
                if isinstance(block, dict) and block.get("type") == "text":
                    text = activity_text(block.get("text"))
                    if text:
                        pairs.append(("say", text))
    return pairs


def activity_from_event(agent: str, event: dict) -> list[tuple[str, str]]:
    """One parsed log event as zero or more (kind, text) pairs; an unknown shape is nothing."""
    if agent == "claude":
        return _claude_activity(event)
    if agent == "codex":
        return _codex_activity(event)
    if agent == "pi":
        return _pi_activity(event)
    return []


# ── early stops ────────────────────────────────────────────────────────────────

def worktree_changed(paths: Paths, worktree: str) -> bool:
    """Whether the session has changed a file or made a commit in its worktree.

    Asked as the session's own user. A check that cannot be made answers True: a session is
    never stopped because git could not be read.
    """
    if not worktree or not os.path.isdir(worktree):
        return True
    try:
        status = run(as_owner(["git", "-C", worktree, "status", "--porcelain"], paths=paths),
                     timeout=60)
        if status.returncode != 0:
            return True
        if (status.stdout or "").strip():
            return True
        ahead = run(as_owner(["git", "-C", worktree, "rev-list", "--count",
                              "origin/main..HEAD"], paths=paths), timeout=60)
        if ahead.returncode != 0:
            return True
        return (ahead.stdout or "").strip() not in ("", "0")
    except (Failed, OSError):
        return True


class SessionGuard:
    """Notices a session that is wasting its time, from the log the watcher already reads.

    Fed every line of the session's log (`see_line`) and asked on every tick (`check`), which
    answers "" or one plain sentence saying why the session should end now. The limits are
    `GUARDS[agent]`; an agent that is not named there has no guard at all. Time in which the
    session waits for the operator's answer to a question is never counted against it.
    """

    def __init__(self, limits: dict, *, clock=None, changed=None) -> None:
        self.limits = dict(limits)
        self.clock = clock or time.monotonic
        self.changed = changed or (lambda: True)
        now = self.clock()
        self.started = now
        self.last_event = now
        self.open: dict[str, tuple[str, float]] = {}     # tool call id -> (name, started)
        self.steps = 0
        self.last_step = ""
        self.repeats = 0
        self.asked_s = 0.0                               # time spent waiting for the operator
        self.change_seen = False
        self.tripped = ""

    @staticmethod
    def for_agent(agent: str, **kwargs):
        limits = GUARDS.get(agent)
        return SessionGuard(limits, **kwargs) if limits else None

    def asking(self) -> bool:
        return any(name in PI_ASK_TOOLS for name, _ in self.open.values())

    def see_line(self, line: str) -> None:
        text = line.strip()
        if not text:
            return
        now = self.clock()
        self.last_event = now
        if not text.startswith("{"):
            return
        try:
            event = json.loads(text)
        except ValueError:
            return
        if not isinstance(event, dict):
            return
        kind = event.get("type")
        call = str(event.get("toolCallId") or "")
        if kind == "tool_execution_start":
            name = str(event.get("toolName") or "")
            self.open[call or f"step-{self.steps}"] = (name, now)
            if name in PI_ASK_TOOLS:
                return                                   # a question is not a step of work
            self.steps += 1
            try:
                key = name + " " + json.dumps(event.get("args"), sort_keys=True, default=str)
            except (TypeError, ValueError):
                key = name
            if key == self.last_step:
                self.repeats += 1
            else:
                self.last_step, self.repeats = key, 1
        elif kind == "tool_execution_end":
            name, began = self.open.pop(call, ("", now))
            if name in PI_ASK_TOOLS:
                self.asked_s += max(0.0, now - began)
                # The answer has just arrived: the clocks that measure idleness start again.
                self.last_event = now

    def check(self) -> str:
        if self.tripped:
            return self.tripped
        reason = self._reason()
        if reason:
            self.tripped = reason
        return reason

    def _reason(self) -> str:
        limits = self.limits
        if self.asking():
            return ""
        now = self.clock()
        if self.steps > int(limits.get("steps") or 0) > 0:
            return f"it took more than {limits['steps']} steps"
        if self.repeats >= int(limits.get("repeat") or 0) > 0:
            return f"it repeated the same step {self.repeats} times in a row"
        if self.open:
            oldest = min(began for _, began in self.open.values())
            limit = float(limits.get("tool_s") or 0)
            if limit and now - oldest > limit:
                return f"one step ran for more than {int(limit // 60)} minutes"
        else:
            limit = float(limits.get("silence_s") or 0)
            if limit and now - self.last_event > limit:
                return f"it did nothing for {int(limit // 60)} minutes"
        limit = float(limits.get("no_change_s") or 0)
        if limit and not self.change_seen and now - self.started - self.asked_s > limit:
            if self.changed():
                self.change_seen = True
            else:
                return (f"it worked for {int(limit // 60)} minutes without changing a file")
        return ""


def activity_from_line(agent: str, line: str) -> list[tuple[str, str]]:
    """One line of an agent's log as zero or more (kind, text) pairs.

    A line that is not a JSON object produces nothing: the log also carries whatever the agent
    wrote to stderr, and a raw dump has never been something to show the operator.
    """
    text = line.strip()
    if not text.startswith("{"):
        return []
    try:
        event = json.loads(text)
    except ValueError:
        return []
    if not isinstance(event, dict):
        return []
    return activity_from_event(agent, event)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Follow nothing: the run token must not be re-sent to whatever a Location names."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _activity_opener() -> urllib.request.OpenerDirector:
    """Explicit handlers only, so file:// and ftp:// are not even installed."""
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(_NoRedirect())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    return opener


ACTIVITY_OPENER = _activity_opener()


def activity_url(base: str, run_id: str) -> str:
    return (base.rstrip("/")
            + ACTIVITY_PATH.format(run_id=urllib.parse.quote(str(run_id), safe="")))


def post_activity(base: str, run_id: str, token_file: str, payload: dict,
                  timeout: float = ACTIVITY_TIMEOUT_S) -> dict:
    """POST one batch of activity with the run token FILE. Returns a result, never raises.

    The token is read from its file and put in the header only: it never reaches a command line, a
    log or a return value. Redirects are refused, and plain http is refused except to this machine.
    """
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {"ok": False, "detail": "the base is not an http or https address"}
    if parsed.scheme == "http" and parsed.hostname not in LOOPBACK_HOSTS:
        return {"ok": False, "detail": "a run token is not sent over plain http to another host"}
    try:
        with open(token_file, encoding="utf-8") as handle:
            token = handle.read().strip()
    except OSError as exc:
        return {"ok": False, "detail": mask(
            f"the run token file {token_file} could not be read: {exc.strerror or exc}")}
    if not token:
        return {"ok": False, "detail": f"the run token file {token_file} is empty"}
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    request = urllib.request.Request(
        activity_url(base, run_id), data=body, method="POST",
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with ACTIVITY_OPENER.open(request, timeout=timeout) as response:
            answer = response.read(ACTIVITY_ANSWER_BYTES)
    except urllib.error.HTTPError as err:
        try:
            detail = err.read(1024).decode("utf-8", "replace").strip()
        except (OSError, ValueError):
            detail = ""
        return {"ok": False, "detail": mask(f"HTTP {err.code}" + (f": {detail}" if detail else ""))}
    except (urllib.error.URLError, OSError, ValueError) as err:
        reason = getattr(err, "reason", None) or err
        return {"ok": False, "detail": mask(str(reason))}
    try:
        parsed_answer = json.loads(answer.decode("utf-8", "replace"))
    except ValueError:
        parsed_answer = None
    receipt = parsed_answer if isinstance(parsed_answer, dict) else None
    # Only a whole number the app actually sent is a receipt. A body this program cannot
    # read is not a success it may act on, so nothing is removed on its word.
    accepted = receipt.get("accepted") if receipt else None
    if not isinstance(accepted, int) or isinstance(accepted, bool):
        accepted = None
    detail = (f"accepted {accepted}" if accepted is not None
              else "the app's answer was not a receipt")
    return {"ok": True, "accepted": accepted, "receipt": receipt, "detail": detail}


class LogFollower:
    """The new complete lines of a log that only ever grows, and never a line twice.

    The log belongs to the session, so it is opened as untrusted data on every read: no symlink,
    a regular file only, owned by the session's user, and at most `READ_BYTES` per read so a log
    that suddenly grows cannot fill memory.
    """

    #: At most this much of one read: activity is a display, not an archive.
    READ_BYTES = 256 * 1024

    def __init__(self, paths: Paths, path: str) -> None:
        self.paths = paths
        self.path = path
        self.offset = 0
        self.partial = ""

    def read(self) -> list[str]:
        try:
            with open_untrusted(self.paths, self.path, mode="rb") as handle:
                handle.seek(self.offset)
                chunk = handle.read(self.READ_BYTES)
                self.offset += len(chunk)
        except (OSError, Refused):
            return []
        if not chunk:
            return []
        text = self.partial + chunk.decode("utf-8", "replace")
        lines = text.split("\n")
        self.partial = lines.pop()           # the last line may still be being written
        return lines


class ActivityFeed:
    """The live activity of one run: the lines to send, when, and what a refusal costs.

    Nothing here may disturb the session. A refused post keeps its lines for the next tick,
    writes one line per failure streak to the watcher's log, and leaves supervision, the lock and
    the terminal event exactly as they are without any activity at all.
    """

    def __init__(self, paths: Paths, session_id: str, record: dict, *,
                 post=None, clock=None) -> None:
        self.paths = paths
        self.session_id = session_id
        self.base = paths.base
        self.run_id = str(record.get("run_id") or "")
        self.agent = str(record.get("agent") or "")
        # The watcher's copy of the run token, in the root-owned directory: the session's own copy
        # is the adapter's, and the two are never confused.
        self.token_file = str(record.get("token_file")
                             or paths.record_file(session_id, "run.token"))
        self.log = str(record.get("log") or paths.record_file(session_id, "session.log"))
        self.started_at = record.get("started_at")
        self.stats = {key: record.get(key) for key in
                      ("agent", "model", "effort", "budget_usd", "minutes", "deadline")}
        self.follower = LogFollower(paths, self.log)
        #: The early stops, for the agents GUARDS names; None for the others.
        self.guard = SessionGuard.for_agent(
            self.agent, changed=lambda: worktree_changed(paths, str(record.get("worktree") or "")))
        self.post = post or post_activity
        self.clock = clock or time.monotonic
        # The launcher's start stages took the first numbers (`stage`); carry on after them.
        try:
            self.seq = max(0, int(record.get("activity_seq") or 0))
        except (TypeError, ValueError):
            self.seq = 0
        self.queued: list[dict] = []
        self.sent = 0
        self.dropped = 0
        self.failing = False
        self.last_posted: float | None = None

    # ── the lines ─────────────────────────────────────────────────────────────────────────
    def add(self, kind: str, text: str) -> None:
        if kind not in ACTIVITY_KINDS:
            kind = "note"
        line = activity_text(text)
        if not line:
            return
        self.seq += 1
        self.queued.append({"seq": self.seq, "at": iso(utc_now()), "kind": kind, "text": line})
        if len(self.queued) > ACTIVITY_MAX_QUEUED:
            overflow = len(self.queued) - ACTIVITY_MAX_QUEUED
            del self.queued[:overflow]
            self.dropped += overflow

    def read_new(self) -> int:
        """Read what the log has grown by and queue it; returns how many lines were queued."""
        added = 0
        for line in self.follower.read():
            if self.guard is not None:
                self.guard.see_line(line)
            for kind, text in activity_from_line(self.agent, line):
                self.add(kind, text)
                added += 1
        return added

    def stats_payload(self) -> dict:
        payload = dict(self.stats)
        elapsed = seconds_between(self.started_at)
        if elapsed is not None:
            payload["elapsed_s"] = elapsed
        if self.agent == "claude":
            result = claude_result(self.paths, self.log)
            if result.get("total_cost_usd") is not None:
                payload["cost_usd"] = result["total_cost_usd"]
            if result.get("num_turns") is not None:
                payload["turns"] = result["num_turns"]
        return {key: value for key, value in payload.items() if value not in (None, "")}

    # ── what leaves the host ───────────────────────────────────────────────────────────────
    @staticmethod
    def confirmed(batch: list[dict], answer: dict) -> list[int] | None:
        """The seq numbers a reply confirms the app durably holds, or ``None``.

        The reply is another program's data, so it confirms lines only when it names them
        in one of the two shapes the app answers with. ``held`` is exact, duplicates
        included. An older app answers with ``accepted`` (the lines this request inserted)
        and ``last_seq`` (the newest it holds), and its store is one contiguous run of
        sequence numbers, so everything at or below that newest is either held or has been
        dropped by that app's own cap: nothing at or below it is still worth retrying. With
        only a count, the first ``accepted`` lines of the batch were the ones taken. A reply
        that is missing, malformed or contradicts itself confirms nothing, and the batch is
        kept and retried rather than dropped from the operator's view.
        """
        if not isinstance(answer, dict) or answer.get("ok") is not True:
            return None
        seqs = [int(line["seq"]) for line in batch]
        receipt = answer.get("receipt")
        if receipt is None:
            receipt = answer
        if not isinstance(receipt, dict):
            return None
        held = receipt.get("held")
        if held is not None:
            if not isinstance(held, list):
                return None
            for item in held:
                if not isinstance(item, int) or isinstance(item, bool) or item not in seqs:
                    return None
            return sorted(set(held))
        accepted = receipt.get("accepted")
        last_seq = receipt.get("last_seq")
        if not isinstance(accepted, int) or isinstance(accepted, bool):
            return None
        if accepted < 0 or accepted > len(seqs):
            return None
        if last_seq is None:
            return seqs[:accepted]
        if not isinstance(last_seq, int) or isinstance(last_seq, bool) or last_seq < 0:
            return None
        if accepted and last_seq < seqs[accepted - 1]:
            return None
        return [seq for seq in seqs if seq <= last_seq]

    def send(self, *, force: bool = False) -> dict:
        """Post one batch when it is due. Never raises."""
        if not self.run_id:
            return {"posted": False, "detail": "no run registered for this session"}
        if not self.queued:
            return {"posted": False, "detail": "nothing new"}
        now = self.clock()
        if not force and self.last_posted is not None \
                and now - self.last_posted < ACTIVITY_INTERVAL_S:
            return {"posted": False, "detail": "not due yet"}
        batch = self.queued[:ACTIVITY_MAX_PER_REQUEST]
        payload = {"lines": batch, "stats": self.stats_payload()}
        try:
            answer = self.post(self.base, self.run_id, self.token_file, payload)
        except Exception as exc:            # a poster must never take the session with it
            answer = {"ok": False, "detail": mask(str(exc))}
        confirmed = self.confirmed(batch, answer) if isinstance(answer, dict) else None
        if confirmed is None and isinstance(answer, dict) and answer.get("ok"):
            # A success whose receipt cannot be read proves nothing about the lines.
            if not self.failing:
                self._log(f"the app's answer for run {self.run_id} could not be read as a "
                          f"receipt; the lines are kept and retried")
            self.failing = True
            return {"posted": False, "accepted": 0,
                    "detail": "the app's answer was not a receipt"}
        if confirmed is not None:
            held = set(confirmed)
            # A line older than the oldest one the app still keeps fell off the app's own cap:
            # it can never be shown, so it leaves the queue as dropped, never as sent.
            receipt = answer.get("receipt")
            oldest = receipt.get("oldest_seq") if isinstance(receipt, dict) else None
            if not isinstance(oldest, int) or isinstance(oldest, bool) or "held" not in receipt:
                oldest = 0
            past_cap = {int(line["seq"]) for line in batch
                        if int(line["seq"]) < oldest and int(line["seq"]) not in held}
            gone = held | past_cap
            self.queued = [line for line in self.queued if int(line["seq"]) not in gone]
            self.sent += len(held)
            self.dropped += len(past_cap)
            self.last_posted = now
            self.failing = False
            return {"posted": True, "accepted": len(held), "dropped": len(past_cap),
                    "detail": answer.get("detail", "")}
        if not self.failing:
            self._log(f"the app did not accept activity for run {self.run_id}: "
                      f"{_first_line(str(answer.get('detail') or 'no detail'))[:160]}; the lines are kept and retried")
        self.failing = True
        return {"posted": False, "detail": answer.get("detail", "")}

    def drain(self) -> int:
        """Post everything queued, in batches of at most ACTIVITY_MAX_PER_REQUEST lines."""
        total = 0
        for _ in range(ACTIVITY_MAX_QUEUED // ACTIVITY_MAX_PER_REQUEST + 1):
            if not self.queued:
                break
            result = self.send(force=True)
            if not result.get("posted") or not (result.get("accepted") or result.get("dropped")):
                break
            total += int(result.get("accepted") or 0)
        return total

    def tick(self, *, force: bool = False) -> dict:
        """One pass: read the log, then post what is due. Never raises."""
        try:
            self.read_new()
            return self.send(force=force)
        except Exception as exc:            # the session must not be affected by anything here
            if not self.failing:
                self._log(f"the activity feed failed: {exc}")
            self.failing = True
            return {"posted": False, "detail": mask(str(exc))}

    def finish(self, note: str) -> None:
        """Flush the last lines and the outcome note. Never raises."""
        try:
            self.read_new()
        except Exception as exc:
            self._log(f"the activity feed could not read the log: {exc}")
        self.add("note", note)
        self.drain()

    @staticmethod
    def _log(message: str) -> None:
        """One line to the watcher's log, which is this process's stderr."""
        print(f"console-launcher: {mask(message)}", file=sys.stderr, flush=True)


def unenforced_budget_note(agent) -> str:
    """Why the spending number is not a limit the agent enforces, in the words of that agent."""
    if agent == "pi":
        return " (not a limit here: Pi runs on the local models and spends nothing)"
    return " (policy only: Codex has no spending cap)"


def outcome_note(exit_code: int, stop_requested: bool, timed_out: bool = False,
                 guard_stop: str = "") -> str:
    """The launcher's own last activity line: what ended the session, in plain words."""
    if stop_requested:
        return "stopped"
    if guard_stop:
        return f"stopped early by the launcher: {guard_stop}"
    if timed_out:
        return "time limit reached"
    return "finished" if exit_code == 0 else f"failed (exit {exit_code})"


# ── start ───────────────────────────────────────────────────────────────────────────────────

def create_worktree(paths: Paths, plan: dict, created: dict | None = None) -> dict:
    """Make the session's worktree and branch, recording what THIS attempt really created.

    A failed `worktree add` must undo nothing: the branch name may already have belonged to
    somebody else, and force-deleting it would destroy work this attempt never made. `created` is
    therefore only set after the command that creates it succeeded.
    """
    created = created if created is not None else {}
    created.setdefault("worktree_created", False)
    created.setdefault("branch_created", False)
    git = program("git", required=True)
    if os.path.exists(plan["worktree"]):
        raise Failed(f"{plan['worktree']} already exists: a session id was reused.")
    # Bounded, and git itself gives up on a transfer that stalls: the fetch is capped at
    # FETCH_TIMEOUT_S and git abandons a transfer slower than 1000 bytes a second, because a stall
    # would otherwise sit for minutes under the default 600 s with nothing reaching the operator.
    try:
        fetched = run(as_owner([git, "-c", "http.lowSpeedLimit=1000",
                                "-c", f"http.lowSpeedTime={FETCH_STALL_S}",
                                "-C", plan["repo_path"], "fetch", "--prune", "origin", "main"],
                               paths=paths), timeout=FETCH_TIMEOUT_S)
    except Failed as exc:
        if "did not finish" not in str(exc):
            raise
        raise Failed(f"git fetch in {plan['repo_path']} did not finish in {FETCH_TIMEOUT_S:.0f} "
                     "seconds: this host could not read from Gitea (check its network before "
                     "trying again). Nothing was started.") from exc
    if fetched.returncode != 0:
        raise Failed(f"git fetch in {plan['repo_path']} failed: {detail(fetched)}")
    added = run(as_owner([git, "-C", plan["repo_path"], "worktree", "add", "-b", plan["branch"],
                          plan["worktree"], "origin/main"], paths=paths))
    if added.returncode != 0:
        raise Failed(f"git worktree add failed: {detail(added)}")
    created["worktree_created"] = True
    created["branch_created"] = True
    return created


def remove_worktree(paths: Paths, plan: dict, created: dict | None = None) -> list[str]:
    """Undo what this attempt created, and only that. Never touches the canonical tree.

    A branch that existed before the attempt, and any other worktree, are left alone: the id
    allocator now skips a name that is already taken, and nothing here deletes a resource the
    launcher did not make.
    """
    created = created or {}
    git = program("git", required=False)
    removed = []
    if created.get("worktree_created") and os.path.isdir(plan["worktree"]):
        run(as_owner([git, "-C", plan["repo_path"], "worktree", "remove", "--force",
                      plan["worktree"]], paths=paths))
        removed.append("worktree")
    if created.get("branch_created"):
        run(as_owner([git, "-C", plan["repo_path"], "branch", "-D", plan["branch"]],
                     paths=paths))
        removed.append("branch")
    return removed


def register_job(paths: Paths, plan: dict) -> dict:
    """Mint the job and its run token with the admin mint token FILE, then register the run."""
    if not os.path.isfile(paths.admin_token_file):
        raise Failed(f"the admin mint token {paths.admin_token_file} does not exist, so no inbox "
                     "job can be registered. Nothing was started.")
    minted = run([paths.python, "-X", "utf8", paths.inbox_client,
                  "--base", paths.base, "--json",
                  "register-job",
                  "--title", plan["run_title"],
                  "--host", paths.host_label,
                  "--session", plan["id"],
                  "--label", plan["agent"],
                  "--admin-token-file", paths.admin_token_file,
                  "--token-out", plan["token_file"],
                  "--state-file", plan["inbox_state"]], timeout=120)
    answer = inbox_answer(minted)
    if minted.returncode != 0 or not answer.get("job_id"):
        raise Failed(f"the inbox job could not be registered: {detail(minted)}")
    started = run([paths.python, "-X", "utf8", paths.inbox_client,
                   "--base", paths.base, "--json",
                   "register-run",
                   "--agent-kind", plan["agent"],
                   "--host", paths.host_label,
                   "--launch-mode", "local",
                   "--title", plan["run_title"],
                   "--token-file", plan["token_file"],
                   "--state-file", plan["inbox_state"]], timeout=120)
    run_answer = inbox_answer(started)
    if started.returncode != 0 or not (run_answer.get("run") or {}).get("run_id"):
        raise Failed(f"the session's run could not be registered: {detail(started)}")
    return {"job_id": str(answer["job_id"]),
            "run_id": str(run_answer["run"]["run_id"])}


def prepare_state(paths: Paths, plan: dict) -> None:
    """Create the two directories of one session and write what each of them owns.

    The supervisor directory is root's, 0700: the record, the command and (later) the run token,
    the watcher's log and the outbox. The session directory is the session user's, 0700: the
    prompt, the log it writes, the adapter's own state and its copy of the run token. Nothing
    written here by root is readable by the session, and nothing written here by the session is
    ever read as an instruction.
    """
    supervisor = plan["state_dir"]
    session = plan["session_dir"]
    os.makedirs(supervisor, mode=0o700, exist_ok=True)
    os.makedirs(session, mode=0o700, exist_ok=True)
    for path in (supervisor, session):
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    write_json(plan["state_file"], {
        "id": plan["id"], "agent": plan["agent"], "title": plan["title"],
        "repo": plan["repo"], "repo_path": plan["repo_path"], "worktree": plan["worktree"],
        "branch": plan["branch"], "started_at": plan["started_at"], "deadline": plan["deadline"],
        "minutes": plan["minutes"], "budget_usd": plan["budget_usd"],
        "budget_enforced": plan["budget_enforced"], "model": plan["model"],
        "effort": plan["effort"],
        "request_id": plan["request_id"],
        "git_credential": plan["git_credential"],
        "state_dir": supervisor, "session_dir": session,
        "log": plan["log"], "prompt_file": plan["prompt_file"], "token_file": plan["token_file"],
        "inbox_state": plan["inbox_state"],
    })
    with open(plan["prompt_file"], "w", encoding="utf-8") as handle:
        handle.write(plan["prompt"])
    # The log is created here, before the session exists, so the watcher opens a regular file it
    # made rather than whatever the session's user chose to leave at that path.
    with open(plan["log"], "ab"):
        pass
    for path in (plan["prompt_file"], plan["log"], plan.get("git_credentials")):
        if not path:
            continue
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    if plan.get("git_credential") == "present":
        # The harness's own Gitea token, read here (root) and written where the session's user can
        # read it: the helper in `session_env` prints it and nothing else ever touches the value.
        try:
            with open(plan["git_token_file"], encoding="utf-8") as source:
                token = source.read().strip()
        except OSError as exc:
            raise Failed(
                f"the Git credential {plan['git_token_file']} could not be read: {exc}") from exc
        if not token:
            raise Failed(f"the Git credential {plan['git_token_file']} is empty.")
        with open(plan["git_credentials"], "w", encoding="utf-8") as handle:
            handle.write(token + "\n")
        try:
            os.chmod(plan["git_credentials"], 0o600)
        except OSError:
            pass
    chown_to_owner(plan["session_dir"], paths.owner)


def prepare_session_inputs(paths: Paths, plan: dict) -> None:
    """Give the session its own copies of the run token and the inbox state.

    Root keeps the originals in the supervisor directory for the watcher's own client calls. The
    session gets copies in its own directory because the adapter runs as the operator's unix
    account and must be able to read and rewrite them; a copy the session edits can only misdirect
    its own run.
    """
    source = plan["token_file"]
    target = plan["session_token_file"]
    try:
        with open(source, encoding="utf-8") as handle:
            token = handle.read().strip()
    except OSError as exc:
        raise Failed(f"the run token {source} could not be read: {exc}") from exc
    if not token:
        raise Failed(f"the run token {source} is empty.")
    with open(target, "w", encoding="utf-8") as handle:
        handle.write(token + "\n")
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    state = read_json(plan["inbox_state"], default={}) or {}
    write_json(plan["session_inbox_state"], state if isinstance(state, dict) else {})
    chown_to_owner(plan["session_dir"], paths.owner)


def spawn_watcher(paths: Paths, plan: dict, lock: Lock) -> int:
    """Start the detached watcher, which holds the lock and supervises the session."""
    argv = [paths.python, "-X", "utf8", os.path.realpath(__file__), "watch", "--id", plan["id"]]
    env = dict(os.environ)
    kwargs = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
              "cwd": plan["state_dir"], "close_fds": True, "env": env}
    if os.name == "posix":
        kwargs["start_new_session"] = True
        if lock.handle is not None:
            env["LO_CONSOLE_LAUNCHER_LOCK_FD"] = str(lock.handle.fileno())
            kwargs["pass_fds"] = (lock.handle.fileno(),)
    else:
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    watcher_log = open(paths.record_file(plan["id"], "watcher.log"), "ab")
    try:
        kwargs["stderr"] = watcher_log
        child = subprocess.Popen(argv, **kwargs)
    except OSError as exc:
        raise Failed(f"the watcher could not be started: {exc}") from exc
    finally:
        watcher_log.close()
    return child.pid


def stage(paths: Paths, plan: dict, run_id: str, text: str, *, progress: bool = True) -> None:
    """Tell the app one start stage: as the run's progress line, and as a line of its live view.

    The live view (the pane beside Chat) lists only runs that have published activity, so
    without this a session is invisible there until its agent produces its first step. The
    line carries the session's details (agent, model, limits), so the pane shows them from
    the start. The watcher's feed continues from `activity_seq`. Never raises: a start does
    not depend on the app taking a line.
    """
    if progress:
        publish(paths, plan, "progress", text)
    seq = int(plan.get("activity_seq") or 0) + 1
    stats = {key: plan.get(key) for key in
             ("agent", "model", "effort", "budget_usd", "minutes", "deadline")
             if plan.get(key) is not None}
    answer = post_activity(paths.base, run_id, plan.get("token_file") or "", {
        "lines": [{"seq": seq, "at": iso(utc_now()), "kind": "note",
                   "text": activity_text(text)}],
        "stats": stats}, timeout=STAGE_TIMEOUT_S)
    if answer.get("ok"):
        plan["activity_seq"] = seq
        try:
            merge_session(paths, plan["id"], activity_seq=seq)
        except (OSError, Failed, Refused):
            pass


def cmd_start(paths: Paths, args) -> int:
    # Anything an earlier attempt still owes the app is delivered before this one starts; it is a
    # quiet step, and a broken inbox changes nothing about the start itself.
    reconcile(paths)
    request_id = checked_request_id(getattr(args, "request_id", ""))
    retry = bool(getattr(args, "retry_request", False))
    if retry and not request_id:
        raise Refused("--retry-request needs --request-id: it re-launches one owner request that "
                      "ended without starting its session, and with no request id there is "
                      "nothing to re-use. Nothing was started.")
    if request_id and not bool(args.dry_run):
        # One request, one session, and this is asked BEFORE the rest of the validation:
        # a retry answered from here must not depend on the prompt file or the title still being
        # the ones the first attempt had.
        entry = read_request(paths, request_id)
        if entry:
            if not retry:
                print(json.dumps(request_answer(paths, request_id, entry), sort_keys=True,
                                 default=str))
                return 0
            allowed, reason = request_may_retry(paths, request_id, entry)
            if not allowed:
                raise Refused(reason)
    plan = validate(paths, args)
    plan["dry_run"] = bool(args.dry_run)
    command = build_command(paths, plan)
    plan["command"] = command

    lock = Lock(paths.lock)
    try:
        lock.acquire()
    except Refused:
        # Two starts for one request in the same instant: the loser answers with the session the
        # winner is recording, rather than "another session is already running".
        if request_id and not retry and not args.dry_run:
            entry = await_request(paths, request_id, REQUEST_WAIT_S)
            if entry:
                print(json.dumps(request_answer(paths, request_id, entry), sort_keys=True,
                                 default=str))
                return 0
        raise
    try:
        if args.dry_run:
            lock.release()
            print("dry run: nothing was created and no session was started")
            print(f"session: {plan['id']}")
            print(f"agent: {plan['agent']}")
            print(f"repo: {plan['repo']} ({plan['repo_path']})")
            print(f"worktree: {plan['worktree']} (new branch {plan['branch']} from origin/main)")
            print(f"directories: {plan['state_dir']} (root, supervisor) and "
                  f"{plan['session_dir']} (the session's own)")
            print(f"inbox job title: {plan['run_title']}")
            print(f"limits: {plan['budget_usd']:.2f} US dollars"
                  + ("" if plan["budget_enforced"] else unenforced_budget_note(plan["agent"]))
                  + f", {plan['minutes']} minutes, one session at a time")
            print(f"effort: {plan['effort']}")
            print(f"request: {plan['request_id'] or 'none'}")
            print("view: none yet (a ?watch= link is printed once the app has a run id)")
            print(f"prompt: {plan['prompt_file']} "
                  f"(preamble + {len(plan['prompt_text'])} characters)")
            print(f"git credential: {plan['git_credential']}"
                  + (f" (a push as {plan['git_login']} will be refused)"
                     if plan["git_credential"] == "absent" else ""))
            print(f"command: {command['shell']}")
            print(json.dumps({
                "dry_run": True, "id": plan["id"], "agent": plan["agent"],
                "worktree": plan["worktree"], "branch": plan["branch"],
                "budget_usd": plan["budget_usd"], "budget_enforced": plan["budget_enforced"],
                "minutes": plan["minutes"], "prompt_chars": len(plan["prompt_text"]),
                "effort": plan["effort"],
                "request_id": plan["request_id"],
                "view": view_link(paths, None),
                "git_credential": plan["git_credential"],
                "command": command["argv"],
            }, sort_keys=True))
            return 0

        # Under the single-session lock, and before anything billable starts, the request id is
        # looked at once more (a start may have recorded it between our first look and this lock)
        # and then written down: one request, one session, even in the same instant.
        if plan["request_id"]:
            entry = read_request(paths, plan["request_id"])
            if entry:
                if not retry:
                    print(json.dumps(request_answer(paths, plan["request_id"], entry),
                                     sort_keys=True, default=str))
                    return 0
                allowed, reason = request_may_retry(paths, plan["request_id"], entry)
                if not allowed:
                    raise Refused(reason)

        # From here on something really starts: a failure undoes what this attempt made for it,
        # and nothing else.
        lock.announce({"id": plan["id"], "started_at": plan["started_at"],
                       "agent": plan["agent"], "state": "starting"})
        prepare_state(paths, plan)
        if plan["request_id"]:
            write_request(paths, plan["request_id"], {"session_id": plan["id"],
                                                     "agent": plan["agent"],
                                                     "recorded_at": iso(utc_now())})
        created: dict = {}
        inbox = {}
        try:
            # The run is registered FIRST: the app then shows the session from the moment the
            # assistant launches it, and a start that fails on the next step is told to the
            # operator there. Otherwise a slow `git fetch` is silent minutes with nothing in the
            # app and nothing in Chat.
            inbox = register_job(paths, plan)
            merge_session(paths, plan["id"], job_id=inbox["job_id"], run_id=inbox["run_id"])
            stage(paths, plan, inbox["run_id"],
                  f"Starting: reading the newest main of {plan['repo']} from Gitea "
                  f"(gives up after {FETCH_TIMEOUT_S:.0f} seconds).")
            create_worktree(paths, plan, created)
            stage(paths, plan, inbox["run_id"],
                  f"Starting: worktree {os.path.basename(plan['worktree'])} is ready; "
                  f"launching {plan['agent']}.")
            prepare_session_inputs(paths, plan)
        except Failed as exc:
            remove_worktree(paths, plan, created)
            # Nothing billable ran, and the record must say so: "unknown" would be a claim that
            # the session may have run.
            record = read_session(paths, plan["id"])
            merge_session(paths, plan["id"], state="failed to start",
                          finished_at=iso(utc_now()), process_outcome="failed to start",
                          start_error=mask(str(exc))[:500])
            if inbox.get("run_id"):
                stage(paths, plan, inbox["run_id"],
                      f"The session could not start: {mask(str(exc))[:400]}", progress=False)
                # The app holds a run for this session: close it with the reason, through the
                # same outbox a finished session uses, so it never stays "running" there.
                record_and_publish(paths, plan["id"], terminal_fields(
                    paths, plan["id"], dict(record, **plan), "failed",
                    f"The session could not start: {mask(str(exc))[:400]}",
                    exit_code=None, process_outcome="failed to start", agent_outcome={}))
            raise
        write_json(plan["command_file"], {"argv": command["argv"], "env": command["env"],
                                          "cwd": command["cwd"], "log": command["log"],
                                          "prompt_file": command["prompt_file"],
                                          "git_credentials": plan.get("git_credentials"),
                                          "minutes": command["minutes"]})
        chown_to_owner(plan["session_dir"], paths.owner)
        try:
            watcher_pid = spawn_watcher(paths, plan, lock)
        except Failed as exc:
            # The run exists in the app and nothing is supervising it. That is a run that failed
            # to start, and it is published as one through the same outbox a finished session
            # uses: silence would leave it running in the console for ever.
            record = read_session(paths, plan["id"])
            merge_session(paths, plan["id"], finished_at=iso(utc_now()),
                          state="failed to start", process_outcome="failed to start",
                          start_error=mask(str(exc))[:500])
            record_and_publish(paths, plan["id"], terminal_fields(
                paths, plan["id"], dict(record, **plan), "failed",
                f"The session could not start: {exc}",
                exit_code=None, process_outcome="failed to start", agent_outcome={}))
            raise
        if os.name == "posix":
            lock.hand_over()          # the watcher holds it now; an unlock here would free it
        merge_session(paths, plan["id"], watcher_pid=watcher_pid, state="running")
    finally:
        lock.release()                # a no-op after the hand-over; the unlock on every failure path

    print(json.dumps(start_answer(paths, read_session(paths, plan["id"]), reused=False,
                                  state="running"), sort_keys=True, default=str))
    return 0


# ── watch: the detached supervisor ─────────────────────────────────────────────────────────

def terminal_event(exit_code: int, stop_requested: bool) -> str:
    """What the watcher publishes. A stop outranks the exit code; 0 means the run completed."""
    if stop_requested:
        return "cancelled"
    return "completed" if exit_code == 0 else "failed"


def kill_group(pgid: int, sig: int) -> None:
    try:
        os.killpg(int(pgid), sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def kill_session(process: subprocess.Popen) -> None:
    """End the session's process group and reap it."""
    if os.name == "posix":
        kill_group(process.pid, signal.SIGKILL)
    else:
        process.kill()
    try:
        process.wait(timeout=30)
    except (subprocess.TimeoutExpired, OSError):
        pass


def supervise(process: subprocess.Popen, seconds: float, feed: ActivityFeed | None,
              interval: float = ACTIVITY_INTERVAL_S) -> tuple[int, bool]:
    """Wait for the session, publishing its activity as it goes.

    Returns the exit code and whether the wall clock ran out. With no feed this is exactly the old
    behaviour: one wait for the whole wall clock plus the grace. With a feed the wait wakes every
    five seconds so a batch can go out, and nothing about the limit changes.
    """
    if feed is None:
        try:
            return process.wait(timeout=seconds), False
        except subprocess.TimeoutExpired:
            kill_session(process)
            return 124, True
    deadline = time.monotonic() + seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            kill_session(process)
            return 124, True
        try:
            return process.wait(timeout=min(interval, remaining)), False
        except subprocess.TimeoutExpired:
            feed.tick()
            guard = getattr(feed, "guard", None)
            if guard is not None:
                try:
                    reason = guard.check()
                except Exception:                # a guard must never take the session with it
                    reason = ""
                if reason:
                    kill_session(process)
                    return GUARD_EXIT, False


def spawn_agent(argv: list[str], **kwargs) -> subprocess.Popen:
    """Start the session process itself. One seam, so a test can stand in for the agent.

    The watcher never starts anything else from a session-controlled value: `plan["argv"]` comes
    from the root-owned command file, not from the session's directory.
    """
    return subprocess.Popen(argv, **kwargs)


def cmd_watch(paths: Paths, args, lock_fd: int | None = None) -> int:
    session_id = args.id
    record = read_session(paths, session_id)
    plan = read_json(paths.record_file(session_id, "command.json"), default=None)
    if plan is None:
        raise Refused(f"the session {session_id} has no recorded command; it never started.", 4)

    lock = Lock(paths.lock)
    if lock_fd is not None:
        os.set_inheritable(lock_fd, False)
        lock.handle = os.fdopen(lock_fd, "r+", encoding="utf-8")
    else:
        for _ in range(25):                      # a platform without fd passing: take it now
            try:
                lock.acquire()
                break
            except Refused:
                time.sleep(0.2)
        else:
            raise Refused("the single-session lock could not be taken by the watcher.", 4)
        lock.announce({"id": session_id, "started_at": record.get("started_at"),
                       "agent": record.get("agent"), "state": "running"})

    process = None
    exit_code = None
    timed_out = False
    feed = None
    if record.get("run_id"):
        # The operator's live view of this run. Nothing here may delay or affect the session: the
        # first batch goes out once the agent is up, never before it is started.
        feed = ActivityFeed(paths, session_id, record)
        feed.add("note", "session started")
    try:
        env = dict(os.environ)
        env.update(plan.get("env") or {})
        # The prompt and the log both live in the directory the session's user owns. Both are
        # opened as data: no symlink, a regular file only, owned by that user.
        with open_untrusted(paths, plan["log"], mode="ab",
                            flags=os.O_WRONLY | getattr(os, "O_APPEND", 0),
                            create_mode=0o600) as out, \
                open_untrusted(paths, plan["prompt_file"], mode="rb") as prompt:
            try:
                process = spawn_agent(plan["argv"], cwd=plan["cwd"], stdin=prompt,
                                      stdout=out, stderr=subprocess.STDOUT, env=env,
                                      start_new_session=(os.name == "posix"))
            except OSError as exc:
                finished_at = iso(utc_now())
                if feed is not None:
                    feed.finish("failed to start")
                merge_session(paths, session_id, finished_at=finished_at,
                              state="failed to start", process_outcome="failed to start",
                              start_error=mask(f"The session could not start: {exc}")[:500])
                record_and_publish(paths, session_id, terminal_fields(
                    paths, session_id, dict(record, **plan), "failed",
                    f"The session could not start: {exc}",
                    exit_code=None, process_outcome="failed to start", agent_outcome={}))
                retry_terminal(paths, session_id)
                return 4
            # The process identity is the PID AND its start time, so `stop` can prove the PID
            # still names the process this session started.
            merge_session(paths, session_id, pid=process.pid, pgid=process.pid,
                          pid_start=process_start_time(process.pid))
            if feed is not None:
                feed.send()                  # so the pane has something in it at once
            limit = float(plan.get("minutes") or record.get("minutes") or MAX_MINUTES) * 60
            exit_code, timed_out = supervise(process, limit + WATCHER_GRACE_S, feed)
        finished_at = iso(utc_now())
        current = read_session(paths, session_id)
        stop_requested = bool(current.get("stop_requested"))
        guard = getattr(feed, "guard", None) if feed is not None else None
        guard_stop = guard.tripped if guard is not None and exit_code == GUARD_EXIT else ""
        event = terminal_event(exit_code, stop_requested)
        agent_outcome = agent_reported_outcome(paths, str(record.get("agent") or ""),
                                              str(plan.get("log") or ""))
        merge_session(paths, session_id, exit_code=exit_code, finished_at=finished_at,
                      process_outcome=event, agent_outcome=agent_outcome,
                      timed_out=bool(timed_out), guard_stop=guard_stop)
        if feed is not None:
            # Everything the session did, and the launcher's own last line, go out BEFORE the
            # terminal event: the app accepts activity for 60 seconds after it, and none of it
            # may be lost when the session ends.
            feed.finish(outcome_note(exit_code, stop_requested, timed_out, guard_stop))
        if event == "cancelled":
            text = "Stopped. The worktree and its branch are left in place."
        elif guard_stop:
            text = (f"The launcher stopped this session early: {guard_stop}. The worktree and "
                    "its branch are left in place, so another session can carry on from them.")
        elif event == "completed":
            text = "The session ended normally (exit 0). Read its log for what it did."
        else:
            text = f"The session ended with exit code {exit_code} and reported no outcome."
        record_and_publish(paths, session_id, terminal_fields(
            paths, session_id, dict(record, **plan), event, text,
            exit_code=exit_code, timed_out=bool(timed_out),
            process_outcome=event, agent_outcome=agent_outcome))
        # The app may be offline right when the session ends. A few bounded retries here, then
        # the outbox keeps what is owed for the next start, status, list, stop or reconcile.
        retry_terminal(paths, session_id)
        return 0
    finally:
        lock.clear()
        lock.release()
        for path in (plan.get("git_credentials"),):
            if path and os.path.exists(path):
                # The session is over; its copy of the harness's Gitea token must not outlive it.
                try:
                    os.unlink(path)
                except OSError:
                    pass
        if process is not None and process.poll() is None:
            kill_session(process)


# ── status / stop / list ───────────────────────────────────────────────────────────────────

def resolve_selector(paths: Paths, wanted: str | None, request_id: str = "") -> str:
    """Which session a command is about: by id, by request id, the running one, or the newest."""
    if wanted and request_id:
        raise Refused("give --id or --request-id, not both: they can name two different sessions. "
                      "Nothing was read.")
    if request_id:
        checked = checked_request_id(request_id)
        entry = read_request(paths, checked)
        if not entry:
            raise Refused(f"no session was started for request {checked!r}: the launcher has "
                          "never recorded that request id.", 5)
        return str(entry.get("session_id") or "")
    if wanted:
        return wanted
    holder = lock_holder(paths.lock)
    if holder.get("id"):
        return str(holder["id"])
    newest = session_ids(paths)
    if not newest:
        raise Refused(f"no session has ever run under {paths.state_root}.", 5)
    return newest[0]


def cmd_status(paths: Paths, args) -> int:
    reconcile(paths)
    session_id = resolve_selector(paths, args.id, getattr(args, "request_id", ""))
    record = read_session(paths, session_id)
    view = session_view(paths, record)
    if args.json:
        print(json.dumps(view, sort_keys=True, default=str))
        return 0
    print(f"session {view['id']} ({view['agent']}): {view['state']}")
    if view["title"]:
        print(f"title: {view['title']}")
    if view.get("request_id"):
        print(f"request: {view['request_id']}")
    print(f"started: {view['started_at']}"
          + (f", finished: {view['finished_at']}" if view["finished_at"] else ""))
    print(f"used: {view['minutes_used']} minutes of {view['minutes_limit']} allowed")
    print(f"budget: {view['budget_usd']} US dollars"
          + ("" if view["budget_enforced"] else unenforced_budget_note(view.get("agent"))))
    print(f"effort: {view.get('effort') or 'unknown'}")
    if view.get("git_credential"):
        print(f"git credential: {view['git_credential']}"
              + (" (a push will be refused)"
                 if view["git_credential"] == "absent" else ""))
    if view["exit_code"] is not None:
        print(f"exit code: {view['exit_code']}")
    if view.get("total_cost_usd") is not None:
        print(f"cost: {view['total_cost_usd']} US dollars, turns: {view.get('num_turns')}")
    if view.get("guard_stop"):
        print(f"stopped early by the launcher: {view['guard_stop']}")
    print(f"repo: {view['repo']}; worktree: {view['worktree']} (branch {view['branch']})")
    if view["job_id"]:
        print(f"inbox job: {view['job_id']}"
              + (f", run: {view['run_id']}" if view["run_id"] else " (no run registered yet)"))
        print(f"see it under Running at {paths.base}/")
    if view.get("view"):
        print(f"view: {view['view']}")
    if view.get("start_error"):
        print(f"the start failed: {view['start_error']}")
    if view["stop_requested"]:
        print("a stop was requested for this session")
    if view.get("process_outcome"):
        print(f"outcome in the launcher: {view['process_outcome']}"
              + (f" (exit {view['exit_code']})" if view["exit_code"] is not None else ""))
    if outcomes_differ(view.get("process_outcome"), view.get("agent_outcome") or {}):
        print(f"outcome the session reported: {describe_agent_outcome(view['agent_outcome'])}")
    if view["terminal_error"] and "run_finished" in str(view["terminal_error"]):
        print("outcome in the console: the session published its own, so the launcher added none")
    elif view["terminal_error"]:
        print(f"the terminal event was not published: {view['terminal_error']}")
    if view.get("terminal_pending"):
        print(f"the terminal event is waiting to be published (attempts "
              f"{view.get('terminal_attempts')}): {view.get('terminal_last_error') or 'no error yet'}")
    if view.get("session_dir"):
        print(f"directories: {paths.supervisor_dir(view['id'])} (root, supervisor) and "
              f"{view['session_dir']} (the session's own)")
    if view["log"]:
        print(f"log: {view['log']}")
        tail = view["log_tail"]
        if tail:
            print(f"last {len(tail)} log lines:")
            for line in tail:
                print(f"  {line}")
        else:
            print("the log is empty or has not been created yet")
    return 0


def cmd_stop(paths: Paths, args) -> int:
    reconcile(paths)
    record = read_session(paths, args.id)
    view = session_view(paths, record)
    if view["state"] == "failed to start":
        print(f"session {args.id} never started (the start failed: "
              f"{view.get('start_error') or 'no reason was recorded'}); nothing was stopped.")
        return 0
    if view["state"] == "finished":
        print(f"session {args.id} already finished (exit code {view['exit_code']}); "
              "nothing was stopped.")
        return 0
    pgid = record.get("pgid") or record.get("pid")
    started = record.get("pid_start")
    for _ in range(50):                          # the watcher records the group just after spawn
        if pgid:
            break
        time.sleep(0.2)
        record = read_session(paths, args.id)
        pgid = record.get("pgid") or record.get("pid")
        started = record.get("pid_start")
    if not pgid:
        raise Refused(
            f"session {args.id} has recorded no process yet, so there is nothing to stop. It may "
            f"still be starting; `console-launcher status --id {args.id}` reads its log.", 4)
    if started:
        current = process_start_time(pgid)
        if current is None or str(current) != str(started):
            # A PID is reused. Signalling whatever holds the number the record names would kill a
            # process this session never started, so nothing is signalled (finding 3).
            print("the recorded process is gone or its PID was reused; nothing was signalled",
                  file=sys.stderr)
            print(json.dumps({"id": args.id, "stopped": False,
                              "detail": "stale process identity"}, sort_keys=True))
            return 4
    merge_session(paths, args.id, stop_requested=True)
    plan = read_json(paths.record_file(args.id, "command.json"), default={}) or {}
    if os.name == "posix":
        kill_group(int(pgid), signal.SIGTERM)
        for _ in range(75):
            if not pid_alive(pgid):
                break
            time.sleep(0.2)
        kill_group(int(pgid), signal.SIGKILL)
    else:
        try:
            os.kill(int(pgid), signal.SIGTERM)
        except OSError:
            pass
    # Written to the outbox first, so a stop whose publication fails is delivered by the next
    # invocation instead of leaving the run running in the app.
    published = record_and_publish(paths, args.id, terminal_fields(
        paths, args.id, dict(record, **plan), "cancelled",
        "Stopped. The worktree and its branch are left in place.",
        exit_code=record.get("exit_code"), process_outcome="cancelled",
        agent_outcome=record.get("agent_outcome") or {}))
    print(json.dumps({"id": args.id, "stopped": True, "worktree": record.get("worktree"),
                      "inbox": published}, sort_keys=True))
    return 0


def cmd_reconcile(paths: Paths, args) -> int:
    """Deliver the terminal outcomes earlier attempts could not reach the app."""
    results = reconcile(paths, quiet=bool(args.json))
    if args.json:
        print(json.dumps({"reconciled": results}, sort_keys=True))
        return 0 if all(row.get("delivered") for row in results) else 4
    if not results:
        print(f"no terminal outcome is waiting to be published under {paths.state_root}")
        return 0
    return 0 if all(row.get("delivered") for row in results) else 4


def cmd_list(paths: Paths, args) -> int:
    reconcile(paths)
    rows = []
    for session_id in session_ids(paths)[:10]:
        record = read_json(paths.record_file(session_id, "session.json"), default=None)
        if not record:
            continue
        view = session_view(paths, record)
        rows.append({key: view[key] for key in
                     ("id", "agent", "title", "state", "exit_code", "started_at",
                      "minutes_used", "worktree", "job_id", "request_id")})
    if args.json:
        print(json.dumps({"sessions": rows}, sort_keys=True, default=str))
        return 0
    if not rows:
        print(f"no sessions under {paths.state_root}")
        return 0
    for row in rows:
        print(f"{row['id']}  {row['agent']:5s}  {row['state']:9s}  "
              f"{row['started_at']}  exit={row['exit_code']}  {row['title']}"
              + (f"  request={row['request_id']}" if row.get("request_id") else ""))
    return 0


# ── command line ──────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="console-launcher",
        description="Start, watch and stop one capped headless Claude Code, Codex or Pi "
                    "session on this host, attached to the console inbox.")
    sub = parser.add_subparsers(dest="command", required=True)

    start = sub.add_parser("start", help="start one session (validated before anything runs)")
    start.add_argument("--agent", required=True, choices=AGENTS)
    start.add_argument("--title", required=True,
                       help="what the operator sees under Running (plain words, one line)")
    start.add_argument("--prompt-file", required=True,
                       help="a file holding the prompt: goal, repository, constraints, done-when")
    start.add_argument("--repo", required=True, help="a name from the launcher's repos.json")
    start.add_argument("--budget-usd", default=MAX_BUDGET_USD,
                       help=f"spending limit in US dollars (at most {MAX_BUDGET_USD:g})")
    start.add_argument("--minutes", default=None,
                       help=f"wall clock in minutes (at most {MAX_MINUTES}; default "
                            f"{MAX_MINUTES}, and {PI_DEFAULT_MINUTES} for --agent pi)")
    start.add_argument("--model", default="", help="pass a specific model to the agent")
    start.add_argument("--effort", default=DEFAULT_EFFORT,
                       help="reasoning effort to pass on: " + ", ".join(EFFORTS)
                            + f" (default {DEFAULT_EFFORT})")
    start.add_argument("--request-id", default="",
                       help="the id of the Chat message that asked for this session (8 to 80 of "
                            "A-Z a-z 0-9 _ . : -): one request starts one session, and a retry "
                            "answers with the session it already started")
    start.add_argument("--retry-request", action="store_true",
                       help="launch again for a request whose recorded session ended without "
                            "ever starting its process (needs --request-id)")
    start.add_argument("--dry-run", action="store_true",
                       help="validate everything, print the exact command, and start nothing")
    start.set_defaults(func=cmd_start)

    watch = sub.add_parser("watch", help="the detached supervisor (start runs this itself)")
    watch.add_argument("--id", required=True)
    watch.set_defaults(func=cmd_watch)

    status = sub.add_parser("status", help="what a session is doing, or what it did")
    status.add_argument("--id", default="", help="default: the running session, else the newest")
    status.add_argument("--request-id", default="",
                        help="find the session the Chat message with this id started")
    status.add_argument("--json", action="store_true", help="one JSON object instead of a page")
    status.set_defaults(func=cmd_status)

    stop = sub.add_parser("stop", help="stop a running session, publish cancelled, keep the tree")
    stop.add_argument("--id", required=True)
    stop.set_defaults(func=cmd_stop)

    listing = sub.add_parser("list", help="the last ten sessions")
    listing.add_argument("--json", action="store_true")
    listing.set_defaults(func=cmd_list)

    reconciling = sub.add_parser(
        "reconcile", help="publish a terminal outcome an earlier attempt could not reach the app")
    reconciling.add_argument("--json", action="store_true")
    reconciling.set_defaults(func=cmd_reconcile)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    paths = Paths()
    raised = elevation_argv(paths, list(sys.argv[1:] if argv is None else argv))
    if raised:
        os.execv(raised[0], raised)
    lock_fd = os.environ.get("LO_CONSOLE_LAUNCHER_LOCK_FD")
    try:
        if args.command == "watch" and lock_fd:
            return args.func(paths, args, int(lock_fd))
        return args.func(paths, args)
    except Refused as refused:
        # A refusal is this program's own sentence about a path or a limit; masking it would hide
        # which file or repository the reader has to look at.
        print(f"error: {refused}", file=sys.stderr)
        return refused.code
    except Failed as failed:
        print(f"error: {mask(str(failed))}", file=sys.stderr)
        return 4
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
