"""The operator's chat with the assistant, inside the console.

The conversation lives in the app the operator already has on the phone, as a **Chat**
tab beside **Needs you** and **Running**, instead of in a separate chat client. This
module is the store, the rules, the small client for the relay in the assistant's network
namespace and the one background thread that carries a message to the assistant and its
answer back. It speaks no HTTP and knows nothing about the browser: ``app.py``
authenticates the operator with the console's existing operator login (the same door the
inbox uses), authenticates a producer with its own bearer token, and calls in here.
Keeping the split that way is what lets the whole record, the turn machine and the relay
rules be tested against a temporary database and a fake relay.

## What it is not

Chat stores and relays text. Nothing here can read, answer, approve, deny, withdraw or
dispatch an inbox request or a service-job approval: this module imports no part of the
inbox and calls nothing that does. A message that says "yes" changes nothing but the
transcript. The browser never receives the relay token, the assistant's key or a producer
token, and there is no route here that forwards an arbitrary path to the relay.

## What is stored (SQLite on the app's own /data volume)

``threads`` (the conversation; the first release has one, ``thr_main000000000000``),
``messages`` (one row per thing said, by the operator, by the assistant, by a producer, or
by the console itself when an inbox question opens, with the status the operator sees) and
``turns`` (one per operator message: the durable "work to send").

An inbox notice is a row this module writes from the item the inbox already returned
(``notice``): it repeats the job and the question in two lines and its link opens the
question where it is decided. It is a pointer, not a second inbox: chat still cannot read,
answer, approve or withdraw anything, and ``chat.py`` imports no part of the inbox.

A turn is written in the SAME transaction as its message, before the phone gets its
200, so a message that was accepted is always work the engine can find again. The engine
never loses it to a restart: on start-up it submits every turn with no run id again under
its stored idempotency key (safe, because the assistant replays the same key) and polls
every turn that has one.

``change`` is one database-wide counter, stamped on every insert and every revision or
status change. ``GET ...messages?after=<change>`` returns everything whose ``change`` is
greater, ordered by it, so one poll carries new messages, edits and status changes alike;
the phone orders what it shows by ``seq``.

## Statuses the operator sees

An operator message is exactly one of ``saved`` (stored, not yet handed to the assistant),
``working`` (the assistant accepted the run), ``replied`` (the assistant's reply is
stored), ``interrupted`` (it is known the assistant did not act: every attempt was
refused, or its run ended and its own record says no tool ran) and ``unknown`` (it cannot
be told whether it acted: an assistant restart interrupted the run and its record does not
say what ran, the run ended with a tool invocation recorded, the run reads ``unknown``, the
run id is gone, or the harness answered a word this code does not know).
Messages by the assistant and by producers are ``posted``.

## What ends a turn

The agent harness publishes these run statuses: ``queued``, ``running``,
``waiting_for_approval`` and ``stopping`` while the run is still going; ``completed``,
``failed``, ``cancelled`` and ``interrupted`` when it has ended (its own
``TERMINAL_STATUSES``). ``in_progress`` is the relay's other word for running.
``interrupted`` is what the harness publishes for a run it cut short, which is why an
assistant restart must not leave a message ``working`` for ever. Any other word is polled
for ``UNFAMILIAR_WAIT_S`` and then ends the turn as ``unknown``: an unknown word can
neither hold the conversation indefinitely nor be read as finished at once.

Why a run ended and what is known about its effects are kept apart. Every terminal word
other than ``completed`` ends the turn through ``_run_outcome``: the terminal word is
stored as the reason (``messages.outcome_reason``) and the run record's own evidence as
``messages.outcome_effects`` (``none``, ``ran`` or ``unknown``). The operator-facing
status is ``interrupted`` only for ``none``; every other case, including a record that
says nothing, is ``unknown``, because a run that may have acted must never promise that
nothing was applied.

## What the assistant did during a turn, and adding to a turn

Three switches, each off unless ``app.py`` turns it on, and each absent when off.

**Trace** (``features["trace"]``). While a turn is working the engine reads, on its own poll,
the page of events the relay offers for that run and stores them in ``trace_events``. The
relay has already dropped every event kind and field it does not list and masked secrets, so
this database never holds an unmasked preview; this module cuts and counts once more and
stores nothing else. A trace belongs to the TURN: it is keyed by the operator message that
started the run and by the run id, and ``turns.trace_seq`` is the last event read, so a
restart of this app carries on where it stopped and a retry (a new run) starts a new
sequence under the same message. The operator message carries a small summary
(``messages.trace``: counts, and whether anything is missing) that rides the ordinary
messages poll; the detail is one more owner read, ``Chat.trace``.

The budget is stated, and exceeding it is said: at most ``TRACE_MAX_EVENTS`` events and
``TRACE_MAX_BYTES`` bytes per turn, ``TRACE_TEXT_CHARS`` characters per text. What does not
fit is counted in ``dropped``; a text that was cut says so; events the assistant no longer had are
``gap``; a turn that ended before its stream was read to the end is ``incomplete``. Detail is
kept for the newest ``TRACE_KEEP_TURNS`` turns that have any; older turns keep their counts.

**Reasoning** (``features["reasoning"]``) stores the two event kinds that carry the model's
own words (``reasoning.available``, ``message.interim``) beside the tool events. Off, they
are dropped on arrival.

**Steer** (``features["steer"]``): one piece of text added to the run of a message the assistant is
working on. It is a message row of kind ``steer`` by the operator, whose ``reply_to`` is the
message it adds to, with its own four statuses: ``saved`` (stored, being handed over),
``added`` (The assistant took it), ``not_added`` (it refused it, it never reached it, or it
finished before reading it: nothing changed and the text is still here to send as a new
message) and ``unconfirmed`` (no answer came back, so it is not known). Nothing is ever sent
twice on its own. It has no turn: it is not work the engine carries, and it never becomes a
second run.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.request
import zlib
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlparse

import naming

#: Bumped only with a new entry in MIGRATIONS. Read from ``PRAGMA user_version``.
SCHEMA_VERSION = 6

#: Attachments: what the operator may add to a message. Images are sent to the
#: assistant as images (its API takes png, jpeg, webp and gif); a text file is sent as
#: text under its name. Anything else is refused with a sentence, because the assistant's
#: API takes no other kind of part and a file it cannot read is worse than a refusal.
ATTACHMENT_ID = r"att_[0-9a-f]{16}"
ATTACHMENT_IMAGE_TYPES = ("image/png", "image/jpeg", "image/webp", "image/gif")
ATTACHMENT_MAX_PER_MESSAGE = 4
ATTACHMENT_IMAGE_BYTES = 3 * 1024 * 1024          # one image
ATTACHMENT_TEXT_BYTES = 16 * 1024                 # one text file
ATTACHMENT_TOTAL_IMAGE_BYTES = 6 * 1024 * 1024    # the assistant's API takes 10 MB a request
ATTACHMENT_NAME_CHARS = 120
#: An upload no message has named is dropped after this long.
ATTACHMENT_UNBOUND_S = 24 * 3600.0
#: What the assistant is sent for one message: its text and its text files together.
MAX_SENT_TEXT = 30000
_IMAGE_MAGIC = ((b"\x89PNG\r\n\x1a\n", "image/png"), (b"\xff\xd8\xff", "image/jpeg"),
                (b"GIF87a", "image/gif"), (b"GIF89a", "image/gif"))

#: The id patterns this module mints and refuses. ``job_id`` and ``request_id`` are the
#: inbox's own formats, spelled out here rather than imported: chat must not depend on
#: the module that holds the approval record.
#: Thread ids are 16 lowercase alphanumerics after ``thr_``: the fixed first-release
#: conversation is ``thr_main000000000000`` and minted ones are hexadecimal.
THREAD_ID = r"thr_[0-9a-z]{16}"
MESSAGE_ID = r"msg_[0-9a-f]{16}"
RUN_ID = r"run_[0-9a-f]{32}"
JOB_ID = r"job_[0-9a-f]{16}"
REQUEST_ID = r"req_[0-9a-f]{16}"
PRODUCER_NAME = r"[a-z][a-z0-9-]{1,31}"
#: One client's own id for one message: the phone's, or a producer's.
CLIENT_ID = r"[A-Za-z0-9_.:-]{8,64}"
PRODUCER_DIGEST = r"[0-9a-f]{64}"

#: The conversation the first release shows. The schema allows more; nothing here
#: creates a second one.
MAIN_THREAD = "thr_main000000000000"
MAIN_THREAD_TITLE = naming.DEFAULT_NAME

OWNER = "owner"
ASSISTANT = naming.ASSISTANT_ID
#: The author of the inbox's notices in this thread. The assistant's own machine writes
#: them, so no producer may take the name: a producer called ``inbox`` would write into the
#: console's own notices and could then revise what it wrote there.
INBOX = "inbox"
#: The authors a producer may not take. The assistant's own author name IS available to
#: a producer: its progress lines belong in the conversation under that name, and a message
#: posted through the producer route is still distinguishable from the engine's replies,
#: which carry no producer message id (see ``revise_message``).
RESERVED_AUTHORS = frozenset({OWNER, INBOX})

KINDS = ("text", "progress")
#: The operator's addition to a turn the assistant is working on. Never a producer's kind.
STEER = "steer"
STEER_STATUSES = ("saved", "added", "not_added", "unconfirmed")
#: One addition: its length, how many one run takes, and how long the hand-over may take
#: (shorter than the page's own 10 s read, so the answer normally arrives with the press).
STEER_MAX_TEXT = 4000
STEER_MAX_PER_RUN = 5
STEER_TIMEOUT_S = 8.0
STEER_REFUSED = ("The assistant was not taking additions at that moment: the turn had ended, or it "
                 "was waiting for an answer. Nothing was added.")
STEER_NOT_REACHED = "This did not reach the assistant. Nothing was added."
STEER_UNCONFIRMED = "No answer came back, so it is not known whether the assistant got this."
STEER_UNREAD = "The assistant finished this turn before it read it. Nothing was added."

#: What is kept of what the assistant did during one turn. See the module docstring.
TRACE_MAX_EVENTS = 400
#: 1.5 MB since a tool's result is now an excerpt of up to 5,000 characters, not
#: an empty preview, so the same 400 events hold more.
TRACE_MAX_BYTES = 1_500_000
TRACE_TEXT_CHARS = 4000
TRACE_KEEP_TURNS = 50
#: How many pages of events one engine tick reads for one turn.
TRACE_PAGES_PER_TICK = 5
#: The event kinds stored, by the switch that allows them. Anything else the relay sends is
#: not stored: the relay's list is the outer wall and this is the inner one.
TRACE_TOOL_KINDS = frozenset({
    "tool.started", "tool.completed", "run.steered", "subagent.start", "subagent.complete",
    "run.failed", "run.cancelled", "run.interrupted"})
TRACE_REASONING_KINDS = frozenset({"reasoning.available", "message.interim"})
#: The fields kept of one event: texts (cut to TRACE_TEXT_CHARS) and plain values. `output`
#: and `output_tail` are what a tool returned: the first and the last part of it,
#: with `output_omitted` characters left out between them and `output_len` in all.
TRACE_TEXT_FIELDS = ("tool", "preview", "tool_call_id", "text", "goal", "summary", "status",
                     "model", "error", "output", "output_tail")
TRACE_VALUE_FIELDS = ("duration", "accepted", "depth", "tool_count", "duration_seconds",
                      "output_len", "output_omitted")
#: The model's thinking is not one of the assistant's events: the relay offers it beside
#: them, a block per model response, and it is stored under this kind with a NEGATIVE seq made
#: from the block's own id, so it can never collide with one of the assistant's and a block read again
#: (it grows while the model is still thinking) replaces itself.
TRACE_THINKING_KIND = "reasoning.block"
TRACE_THINKING_BLOCKS = 60
FEATURES = ("trace", "reasoning", "steer")
OWNER_STATUSES = ("saved", "working", "replied", "interrupted", "unknown")
UNFINISHED = ("saved", "working")
POSTED = "posted"

#: One message's text. A reply longer than this is stored in consecutive messages.
MAX_TEXT = 8000
TEXT_LIMIT = 200
#: What the assistant's reply becomes when its run finished with nothing to say.
EMPTY_REPLY = "(Finished without a reply.)"

#: How much of an inbox request's own sentence its Chat notice repeats. The notice is a
#: pointer to the question, not a second copy of it: Needs you holds the whole text.
NOTICE_TEXT_LIMIT = 500
#: The second line of an inbox notice, by where the question stands. One place decides
#: it, so reconciling the same request twice rewrites nothing.
NOTICE_BLOCKING = "Waiting for your answer."
NOTICE_OPTIONAL = "Optional; work continues."
NOTICE_WITHDRAWN = "Withdrawn."
NOTICE_SUPERSEDED = "Replaced by a newer question."

#: Turn states. ``pending`` has no run id and must be submitted; ``running`` has one and
#: must be polled; ``done`` is finished and the message carries the outcome.
#: What the operator may answer to one approval request from Chat: the assistant's own
#: four answers, and for a given request only those the assistant offers for it. The
#: ``session`` and ``always`` answers exist so a person is not flooded with approval
#: requests that repeat the same decision.
APPROVAL_CHOICES = ("once", "session", "always", "deny")
APPROVAL_REQUEST_ID = r"[A-Za-z0-9_.:\-]{8,128}"

TURN_PENDING = "pending"
TURN_RUNNING = "running"
TURN_DONE = "done"

#: How many times one turn is submitted, and how long the engine waits between those
#: attempts. Retrying the same idempotency key is safe whether or not the first attempt
#: reached the assistant, which is why a lost answer is retried rather than given up on.
MAX_ATTEMPTS = 8
RETRY_DELAYS = (2.0, 5.0, 15.0, 30.0, 60.0, 60.0, 60.0, 60.0)
#: Poll pace: the first minute of a turn is checked often, after it slowly. There is no
#: overall time limit, because the assistant may run a tool for minutes.
POLL_FAST_S = 2.0
POLL_SLOW_S = 5.0
POLL_FAST_WINDOW_S = 60.0

#: Run statuses that mean the run is still going: keep polling. ``stopping`` and
#: ``waiting_for_approval`` are the agent harness's own non-terminal words (its
#: ``TERMINAL_STATUSES`` holds only completed, failed, cancelled and interrupted), and
#: ``in_progress`` is what the relay publishes beside ``running``.
RUN_ONGOING = frozenset({"queued", "running", "in_progress", "stopping",
                         "waiting_for_approval"})
#: The harness's terminal words other than ``completed`` and ``interrupted``: the run
#: ended without a reply. Why it ended is one fact; whether it acted is another, read
#: from the run's own record (see ``_run_outcome``).
RUN_ENDED_NOT_COMPLETED = frozenset({"failed", "cancelled", "stopped"})

#: What a run's record says about the actions it took, stored beside the word the
#: operator sees (``messages.outcome_effects``). ``none`` is the ONLY thing that allows the
#: "nothing was applied" promise; a record that names a tool, and a record that says
#: nothing at all, are both ``ran``/``unknown`` and end the turn as ``unknown``.
EFFECTS_NONE = "none"
EFFECTS_RAN = "ran"
EFFECTS_UNKNOWN = "unknown"
EFFECTS_WORDS = (EFFECTS_NONE, EFFECTS_RAN, EFFECTS_UNKNOWN)
#: How long a status word this code does not know is polled before the turn ends as
#: ``unknown``. It is long enough for a slow answer and short enough that one message can
#: never hold the conversation while nobody can say what the assistant is doing.
UNFAMILIAR_WAIT_S = 120.0

#: HTTP answers from the relay that mean "nothing was taken": a refused connection, or
#: the relay saying the assistant is unreachable. Anything else that failed might have
#: been acted on, and the message is then honestly ``unknown`` rather than ``interrupted``.
NEVER_TAKEN_STATUSES = frozenset({502, 503})

#: The two markers of what the page shows about the assistant's rail, carried in the
#: messages answer: what the engine last saw, in the engine's own words.
RELAY_OK = "ok"
RELAY_UNREACHABLE = "unreachable"
RELAY_UNKNOWN = "unknown"

#: The head markup chat adds to the console shell, inserted by ``app.py`` directly
#: after the inbox's own head markup when the chat switch is on. The tab button and the
#: panel are built by ``chat.js`` in the DOM at run time; the server adds no other markup.
HEAD_MARKUP = ('<link rel="stylesheet" href="/chat.css" />\n'
               '  <script src="/chat.js" defer></script>')

#: The anchor ``app.py`` inserts ``HEAD_MARKUP`` after: the inbox's own head markup.
HEAD_ANCHOR = ('<link rel="stylesheet" href="/inbox.css" />\n'
               '  <script src="/inbox.js" defer></script>')

MIGRATIONS = (
    (1, (
        """CREATE TABLE IF NOT EXISTS threads (
               thread_id        TEXT PRIMARY KEY,
               title            TEXT NOT NULL,
               agent_session_id TEXT NOT NULL DEFAULT '',
               created          REAL NOT NULL,
               updated          REAL NOT NULL
           )""",
        """CREATE TABLE IF NOT EXISTS chat_counter (
               id    INTEGER PRIMARY KEY CHECK (id = 1),
               value INTEGER NOT NULL
           )""",
        "INSERT OR IGNORE INTO chat_counter (id, value) VALUES (1, 0)",
        """CREATE TABLE IF NOT EXISTS messages (
               message_id        TEXT PRIMARY KEY,
               thread_id         TEXT NOT NULL REFERENCES threads(thread_id) ON DELETE CASCADE,
               seq               INTEGER NOT NULL UNIQUE,
               author            TEXT NOT NULL,
               kind              TEXT NOT NULL DEFAULT 'text',
               text              TEXT NOT NULL,
               revision          INTEGER NOT NULL DEFAULT 1,
               reply_to          TEXT NOT NULL DEFAULT '',
               client_message_id TEXT NOT NULL DEFAULT '',
               status            TEXT NOT NULL,
               status_detail     TEXT NOT NULL DEFAULT '',
               job_id            TEXT NOT NULL DEFAULT '',
               request_id        TEXT NOT NULL DEFAULT '',
               link              TEXT NOT NULL DEFAULT '',
               created           REAL NOT NULL,
               updated           REAL NOT NULL,
               change            INTEGER NOT NULL
           )""",
        "CREATE INDEX IF NOT EXISTS messages_by_thread ON messages(thread_id, seq)",
        "CREATE INDEX IF NOT EXISTS messages_by_change ON messages(change)",
        # One client id names one message: the operator's per thread (two devices and a
        # double tap both land on the same row), a producer's per producer.
        """CREATE UNIQUE INDEX IF NOT EXISTS messages_owner_client
               ON messages(thread_id, client_message_id)
               WHERE author = 'owner' AND client_message_id <> ''""",
        """CREATE UNIQUE INDEX IF NOT EXISTS messages_producer_client
               ON messages(author, client_message_id)
               WHERE author <> 'owner' AND client_message_id <> ''""",
        """CREATE TABLE IF NOT EXISTS turns (
               message_id      TEXT PRIMARY KEY
                               REFERENCES messages(message_id) ON DELETE CASCADE,
               thread_id       TEXT NOT NULL,
               idempotency_key TEXT NOT NULL,
               generation      INTEGER NOT NULL DEFAULT 1,
               run_id          TEXT NOT NULL DEFAULT '',
               state           TEXT NOT NULL DEFAULT 'pending',
               attempts        INTEGER NOT NULL DEFAULT 0,
               next_attempt_at REAL NOT NULL DEFAULT 0,
               poll_started    REAL,
               never_taken     INTEGER NOT NULL DEFAULT 1,
               last_error      TEXT NOT NULL DEFAULT ''
           )""",
        "CREATE INDEX IF NOT EXISTS turns_open ON turns(state)",
        """CREATE UNIQUE INDEX IF NOT EXISTS turns_key ON turns(idempotency_key)""",
    )),
    # 2: when this engine first saw a run status word it does not know, so the bounded
    # wait for one (UNFAMILIAR_WAIT_S) survives a restart of this app instead of starting
    # again. NULL on every turn that has not seen such a word.
    (2, (
        "ALTER TABLE turns ADD COLUMN unfamiliar_since REAL",
    )),
    (3, (
        # What a message carries, as a JSON list of {attachment_id, name, mime, size, kind}.
        "ALTER TABLE messages ADD COLUMN attachments TEXT NOT NULL DEFAULT '[]'",
        """CREATE TABLE IF NOT EXISTS attachment_data (
               attachment_id TEXT PRIMARY KEY,
               message_id    TEXT NOT NULL DEFAULT '',
               name          TEXT NOT NULL,
               mime          TEXT NOT NULL,
               kind          TEXT NOT NULL,
               size          INTEGER NOT NULL,
               sha256        TEXT NOT NULL,
               data          BLOB NOT NULL,
               created       REAL NOT NULL
           )""",
        "CREATE INDEX IF NOT EXISTS attachment_message ON attachment_data (message_id)",
    )),
    # 4: why a run ended and what its own record says about its effects are two facts, and
    # they are stored apart. An empty reason means the turn did not end from a run status;
    # an empty effect word means nothing was recorded about its effects either way.
    (4, (
        "ALTER TABLE messages ADD COLUMN outcome_reason TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE messages ADD COLUMN outcome_effects TEXT NOT NULL DEFAULT ''",
    )),
    # 5: what the assistant did during a turn, and the operator's additions to one.
    # ``messages.trace`` is the operator message's summary as JSON (empty: no trace);
    # ``messages.steer_run`` is the run an addition was sent to; ``turns.trace_seq`` is the
    # last event of the turn's current run this app has read (-1: none yet).
    (5, (
        "ALTER TABLE messages ADD COLUMN trace TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE messages ADD COLUMN steer_run TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE turns ADD COLUMN trace_seq INTEGER NOT NULL DEFAULT -1",
        """CREATE TABLE IF NOT EXISTS trace_events (
               message_id TEXT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
               run_id     TEXT NOT NULL,
               seq        INTEGER NOT NULL,
               kind       TEXT NOT NULL,
               at         REAL NOT NULL,
               data       TEXT NOT NULL,
               PRIMARY KEY (message_id, run_id, seq)
           )""",
        "CREATE INDEX IF NOT EXISTS messages_steer_run ON messages(steer_run)"
        " WHERE steer_run <> ''",
    )),
    (6, (
        # Independent of transcript retention. A missing acknowledgement never proves delivery.
        """CREATE TABLE runtime_decisions (
               id           INTEGER PRIMARY KEY,
               message_id   TEXT NOT NULL,
               run_id       TEXT NOT NULL,
               request_id   TEXT NOT NULL,
               generation   INTEGER,
               choice       TEXT NOT NULL CHECK (choice IN ('once','session','always','deny')),
               attempted_at REAL NOT NULL,
               confirmed_at REAL
           )""",
        """CREATE UNIQUE INDEX confirmed_runtime_offer ON runtime_decisions
           (message_id, run_id, request_id, ifnull(generation, ''))
           WHERE confirmed_at IS NOT NULL""",
    )),
)


class ChatError(Exception):
    """A refused request: the HTTP status and the body the caller should see."""

    def __init__(self, status: int, error: str, detail: str = "", **fields) -> None:
        super().__init__(detail or error)
        self.status = status
        self.error = error
        self.detail = detail
        self.fields = fields

    def body(self) -> dict:
        out = {"error": self.error}
        if self.detail:
            out["detail"] = self.detail
        out.update(self.fields)
        return out


class RelayAnswer:
    """One answer from the relay, including "there was no answer".

    ``status`` is the HTTP status, or 0 when no HTTP answer arrived at all; ``kind`` then
    says what happened instead (``refused``, ``timeout``, ``broken``), which is what
    separates "the assistant never took this" from "it might have".
    """

    __slots__ = ("status", "body", "kind", "detail")

    def __init__(self, status: int, body=None, kind: str = "http", detail: str = "") -> None:
        self.status = int(status)
        self.body = body if isinstance(body, dict) else {}
        self.kind = kind
        self.detail = detail

    @property
    def answered(self) -> bool:
        return self.status != 0

    def __repr__(self) -> str:  # pragma: no cover - only read in a failure message
        return f"RelayAnswer({self.status}, {self.kind!r}, {self.body!r})"


def _match(pattern: str, value) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _text(value, field: str, *, limit: int, required: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ChatError(400, "invalid_fields", f"{field} must be text", field=field)
    value = value.strip()
    if len(value) > limit:
        raise ChatError(400, "too_long", f"{field} is limited to {limit} characters",
                        field=field, limit=limit)
    if required and not value:
        raise ChatError(400, "invalid_fields", f"{field} is required", field=field)
    return value


def _flag(value, field: str, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    raise ChatError(400, "invalid_fields", f"{field} must be true or false", field=field)


def _whole(value, field: str, *, minimum: int = 1) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise ChatError(400, "invalid_fields", f"{field} must be a whole number",
                        field=field)
    return value


def _cursor(value, field: str = "after") -> int:
    """A cursor as the query string carries it: digits only, or the default 0."""
    if value is None or value == "":
        return 0
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,18}", value):
        raise ChatError(400, "invalid_cursor",
                        f"{field} must be a cursor from this endpoint", field=field)
    return int(value)


def link_domains() -> tuple[str, ...]:
    """The domains a message's https link may point at: ``LO_CONSOLE_LINK_DOMAINS``, comma
    separated, each matching itself and its subdomains. Empty (the default) allows only
    references into the console itself."""
    listed = []
    for item in os.environ.get("LO_CONSOLE_LINK_DOMAINS", "").split(","):
        domain = item.strip().lower().strip(".")
        if re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+", domain):
            listed.append(domain)
    return tuple(listed)


def _link(value, field: str) -> str:
    """An operator-visible anchor: a same-origin path naming one thing, or an https URL on
    the console's own domain.

    Anything else is refused rather than stored, because the page renders the value as a
    link and a message must not be able to send the operator anywhere.
    """
    link = _text(value, field, limit=600)
    if not link:
        return ""
    if re.fullmatch(
            r"/\?(chat=msg_[0-9a-f]{16}|service_job_plan=[0-9a-f]{32}"
            r"|inbox=req_[0-9a-f]{16})", link):
        return link
    parsed = urlparse(link)
    host = (parsed.hostname or "").lower()
    if (parsed.scheme != "https" or not host or parsed.username or parsed.password
            or not any(host == domain or host.endswith("." + domain)
                       for domain in link_domains())):
        raise ChatError(400, "invalid_link",
                        f"{field} must be a console reference or an https link on a domain "
                        "this installation allows",
                        field=field)
    return link


def _notice_line(request: dict) -> str:
    """Line one of an inbox notice: the job, then the request, cut to 500 characters."""
    text = str(request.get("text") or "")
    if len(text) > NOTICE_TEXT_LIMIT:
        text = text[:NOTICE_TEXT_LIMIT] + "\u2026"
    job = request.get("job") if isinstance(request.get("job"), dict) else {}
    return str(job.get("title") or "A job") + ": " + text


def _notice_standing(request: dict) -> str:
    """Line two of an inbox notice: where the question stands, in one sentence."""
    state = str(request.get("state") or "open")
    if state == "answered":
        answer = request.get("answer") if isinstance(request.get("answer"), dict) else {}
        response = str(answer.get("response") or "")
        return "Answered: " + response + "." if response else "Answered."
    if state == "withdrawn":
        return NOTICE_WITHDRAWN
    if state == "superseded":
        return NOTICE_SUPERSEDED
    return NOTICE_BLOCKING if request.get("blocking") else NOTICE_OPTIONAL


def _notice_link(request: dict) -> str:
    """The notice's link: the exact review for an approval, else the question itself.

    This module's own link rule accepts a service-job plan only as 32 lowercase hex
    digits, so a provider id in any other shape links to the request in Needs you
    instead of storing something the page would refuse to render.
    """
    provider = str(request.get("provider_request_id") or "")
    if request.get("kind") == "approval" and re.fullmatch(r"[0-9a-f]{32}", provider):
        return "/?service_job_plan=" + provider
    return "/?inbox=" + str(request.get("request_id") or "")


def _chunks(text: str, size: int = MAX_TEXT) -> list[str]:
    """One reply, in consecutive messages of at most ``size`` characters, in order."""
    return [text[start:start + size] for start in range(0, len(text), size)]


class Chat:
    """The conversation record and its rules. One instance per process."""

    def __init__(self, path, *, now=time.time, push=None, notice_push=None,
                 approval_push=None, features=None) -> None:
        self.path = Path(path)
        self._now = now
        #: The three feature switches: ``trace``, ``reasoning`` and ``steer``, each off unless
        #: named true. Reasoning is part of the trace, so it needs the trace on.
        named = features if isinstance(features, dict) else {}
        self.features = {name: named.get(name) is True for name in FEATURES}
        self.features["reasoning"] = self.features["reasoning"] and self.features["trace"]
        self._push = push
        #: The notification sent when the assistant asks to run a command (once per
        #: request).
        self._approval_push = approval_push
        #: The approval the assistant is waiting on, per conversation: live state read from
        #: its run on every poll, never stored. After a restart of this app the next poll
        #: puts it back.
        self._approvals: dict[str, dict] = {}
        self._approvals_lock = threading.Lock()
        #: The notification sent when a blocking question opens (the console's own push
        #: payload, not the producer one): ``None`` leaves the notice in the transcript
        #: without waking the phone.
        self._notice_push = notice_push
        self._schema_lock = threading.Lock()
        self._schema_ready = False
        #: What the engine last saw from the relay (``ok``, ``unreachable``, ``unknown``).
        #: ``unknown`` until a call has been made in this process: an unmeasured rail is
        #: never reported as healthy.
        self.relay_state = RELAY_UNKNOWN

    # ── the database ───────────────────────────────────────────────────────────

    def now(self) -> float:
        return float(self._now())

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 15000")
        return conn

    def ensure_schema(self) -> None:
        """Create the schema idempotently, applying any migration this file knows.

        ``PRAGMA user_version`` is the record of what has been applied and each step runs
        in one transaction, so a crash mid-migration leaves the version where it was. A
        database from a NEWER version of this module is refused rather than read with a
        schema it does not have.
        """
        with self._schema_lock:
            if self._schema_ready:
                return
            self.path.parent.mkdir(parents=True, exist_ok=True)
            conn = self.connect()
            try:
                conn.execute("PRAGMA journal_mode = WAL")
                version = int(conn.execute("PRAGMA user_version").fetchone()[0])
                if version > SCHEMA_VERSION:
                    raise RuntimeError(
                        f"chat database {self.path} is schema {version}, this code knows "
                        f"{SCHEMA_VERSION}; refusing to read it")
                for target, statements in MIGRATIONS:
                    if version >= target:
                        continue
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        for statement in statements:
                            conn.execute(statement)
                        conn.execute(f"PRAGMA user_version = {int(target)}")
                        conn.execute("COMMIT")
                    except BaseException:
                        conn.execute("ROLLBACK")
                        raise
                    version = target
            finally:
                conn.close()
            self._schema_ready = True

    @contextmanager
    def _read(self):
        self.ensure_schema()
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _write(self):
        """One write transaction. ``BEGIN IMMEDIATE`` takes the write lock first, so a
        racing double tap is serialised behind this one rather than failing at COMMIT."""
        self.ensure_schema()
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def approval(self, thread_id: str) -> dict | None:
        """The approval the assistant is waiting on in this conversation, or ``None``."""
        with self._approvals_lock:
            held = self._approvals.get(thread_id)
            return dict(held) if held else None

    def note_approval(self, thread_id: str, message_id: str, run_id: str, event) -> bool:
        """Record what the assistant's run is waiting on (``event`` is its ``approval``
        field), or clear it with ``None``. Returns True when the page has a review it
        has not shown yet, which is the one moment a notification is sent.

        An offer is identified by the run, the message, the request and the execution
        generation TOGETHER, and by what the operator is asked to review: the command and
        the choices offered. The assistant publishing generation 8 with a changed command
        under the same request id replaces generation 7, because the operator must never
        answer a command the page no longer shows.
        """
        shaped = None
        if isinstance(event, dict):
            # The assistant names the request `prompt_id` (with the run's
            # `execution_generation`) on the path this installation uses, and `request_id`
            # on the other path of the same API.
            request_id = event.get("prompt_id") or event.get("request_id")
            generation = event.get("execution_generation")
            if isinstance(request_id, str) and _match(APPROVAL_REQUEST_ID, request_id):
                offered = event.get("choices")
                offered = offered if isinstance(offered, list) else []
                # Only the assistant's own answers that it actually offered: an unrecognised
                # list gives the operator no buttons rather than invented ones.
                choices = [c for c in APPROVAL_CHOICES if c in offered]
                shaped = {
                    "message_id": message_id, "run_id": run_id, "request_id": request_id,
                    "generation": generation if type(generation) is int else None,
                    "command": str(event.get("command") or "")[:4000],
                    "description": str(event.get("description") or "")[:1000],
                    "choices": choices,
                    "since": self.now()}
        with self._approvals_lock:
            held = self._approvals.get(thread_id)
            if shaped is None:
                self._approvals.pop(thread_id, None)
                return False
            if held is not None and _same_offer(held, shaped):
                return False
            self._approvals[thread_id] = shaped
        if self._approval_push is not None:
            try:
                self._approval_push(dict(shaped))
            except Exception:  # noqa: BLE001 - a push failure must not hide the request
                pass
        return True

    def clear_approval(self, thread_id: str, message_id: str, run_id: str,
                       request_id: str, generation: int | None) -> bool:
        """Clear the held offer only when it is still the one named, and say whether it was.

        An answer that comes back after the assistant published a different offer must not
        take the new question off the screen: the operator was shown the newer one and still
        owes the assistant an answer to it.
        """
        with self._approvals_lock:
            held = self._approvals.get(thread_id)
            if held is None:
                return False
            if (held.get("message_id") != message_id or held.get("run_id") != run_id
                    or held.get("request_id") != request_id
                    or held.get("generation") != generation):
                return False
            self._approvals.pop(thread_id, None)
            return True

    def begin_decision(self, held: dict, choice: str) -> int:
        """Commit intent before sending, without retaining any command or prompt text."""
        key = (held["message_id"], held["run_id"], held["request_id"], held.get("generation"))
        with self._write() as conn:
            if conn.execute(
                    "SELECT 1 FROM runtime_decisions WHERE message_id=? AND run_id=?"
                    " AND request_id=? AND generation IS ? AND confirmed_at IS NOT NULL",
                    key).fetchone():
                raise ChatError(409, "approval_not_pending")
            return conn.execute(
                "INSERT INTO runtime_decisions"
                " (message_id, run_id, request_id, generation, choice, attempted_at)"
                " VALUES (?, ?, ?, ?, ?, ?)", (*key, choice, self.now())).lastrowid

    def confirm_decision(self, attempt: int) -> None:
        with self._write() as conn:
            if conn.execute(
                    "UPDATE runtime_decisions SET confirmed_at=? WHERE id=? AND confirmed_at IS NULL",
                    (self.now(), attempt)).rowcount != 1:
                raise RuntimeError("missing runtime decision attempt")

    def open_turn(self, message_id: str) -> dict:
        """The unfinished turn of one operator message, for an answer or a stop."""
        if not _match(MESSAGE_ID, message_id):
            raise ChatError(404, "no_such_message")
        with self._read() as conn:
            row = conn.execute("SELECT * FROM turns WHERE message_id=?",
                               (message_id,)).fetchone()
        if row is None:
            raise ChatError(404, "no_such_message")
        if row["state"] != TURN_RUNNING or not row["run_id"]:
            raise ChatError(409, "not_running", f"{naming.display_name()} is not working on this message now")
        return dict(row)

    def note_relay(self, word: str) -> None:
        self.relay_state = word if word in (RELAY_OK, RELAY_UNREACHABLE, RELAY_UNKNOWN) \
            else RELAY_UNKNOWN

    def _next_change(self, conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT value FROM chat_counter WHERE id = 1").fetchone()
        value = int(row["value"]) + 1
        conn.execute("UPDATE chat_counter SET value = ? WHERE id = 1", (value,))
        return value

    def _next_seq(self, conn: sqlite3.Connection) -> int:
        return int(conn.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM messages"
                                ).fetchone()[0])

    # ── threads ────────────────────────────────────────────────────────────────

    def ensure_main_thread(self) -> None:
        """Create the one conversation the first release shows, if it is not there yet."""
        at = self.now()
        with self._write() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO threads (thread_id, title, agent_session_id,"
                " created, updated) VALUES (?, ?, '', ?, ?)",
                (MAIN_THREAD, MAIN_THREAD_TITLE, at, at))

    def threads(self) -> dict:
        self.ensure_main_thread()
        with self._read() as conn:
            rows = conn.execute(
                "SELECT * FROM threads ORDER BY created ASC").fetchall()
        return {"threads": [self._thread(row) for row in rows], "checked_at": self.now()}

    def messages(self, thread_id: str, *, after=None, limit=None, before=None,
                 newest=None) -> dict:
        """One page of the conversation, read forward or backwards.

        Three reads, one meaning each:

        * ``after=<change>`` follows the change counter, so one poll carries every new
          message, edit and status change since the last one (the phone's update read);
        * ``newest=1`` is the page that ENDS at the true newest message, which is what the
          page opens with. Reading forward from zero would open a long conversation at an
          old message, and would walk the whole history to get here;
        * ``before=<seq>`` is the page that ends just before that message, which is how
          older history is read on demand and how a link to an old message is opened.

        ``more`` always means "more in the direction you asked". A backwards read also
        names the page it returned (``oldest_seq``, ``newest_seq``) and carries the thread's
        newest change as ``cursor``, so the phone's next forward poll carries everything
        that arrives after it.
        """
        if not _match(THREAD_ID, thread_id):
            raise ChatError(404, "no_such_thread")
        cursor = _cursor(after, "after")
        asking_newest = newest not in (None, "", 0, "0", False)
        asking_before = before not in (None, "")
        backwards = asking_newest or asking_before
        if backwards and cursor:
            raise ChatError(400, "invalid_fields",
                            "read forward with after, or backwards with before or newest,"
                            " not both", field="after")
        if asking_newest and asking_before:
            raise ChatError(400, "invalid_fields",
                            "read the newest page with newest, or older history with"
                            " before, not both", field="before")
        if limit in (None, ""):
            count = 100
        elif isinstance(limit, str) and re.fullmatch(r"[0-9]{1,3}", limit):
            count = int(limit)
        else:
            raise ChatError(400, "invalid_limit", "limit is between 1 and 200",
                            field="limit", limit=200)
        if not 1 <= count <= 200:
            raise ChatError(400, "invalid_limit", "limit is between 1 and 200",
                            field="limit", limit=200)
        ceiling = None
        if backwards:
            if asking_before:
                if not (isinstance(before, str)
                        and re.fullmatch(r"[0-9]{1,18}", before)) or int(before) < 1:
                    raise ChatError(
                        400, "invalid_fields",
                        "before must be the seq of a message in this conversation",
                        field="before")
                ceiling = int(before)
            elif newest not in ("1", "true", "yes", 1, True):
                raise ChatError(400, "invalid_fields",
                                "newest must be 1 for the newest page", field="newest")
        with self._read() as conn:
            thread = conn.execute("SELECT * FROM threads WHERE thread_id=?",
                                  (thread_id,)).fetchone()
            if thread is None:
                raise ChatError(404, "no_such_thread")
            if backwards:
                if ceiling is None:
                    rows = conn.execute(
                        "SELECT * FROM messages WHERE thread_id=?"
                        " ORDER BY seq DESC LIMIT ?", (thread_id, count + 1)).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM messages WHERE thread_id=? AND seq < ?"
                        " ORDER BY seq DESC LIMIT ?",
                        (thread_id, ceiling, count + 1)).fetchall()
                more = len(rows) > count
                rows = list(reversed(rows[:count]))
                highest = int(conn.execute(
                    "SELECT COALESCE(MAX(change), 0) FROM messages WHERE thread_id=?",
                    (thread_id,)).fetchone()[0])
                return {"thread": self._thread(thread),
                        "messages": [self._message(row) for row in rows],
                        "cursor": highest, "more": more,
                        "oldest_seq": int(rows[0]["seq"]) if rows else 0,
                        "newest_seq": int(rows[-1]["seq"]) if rows else 0,
                        "approval": self.approval(thread_id),
                        "features": dict(self.features),
                        "assistant": self.relay_state, "checked_at": self.now()}
            rows = conn.execute(
                "SELECT * FROM messages WHERE thread_id=? AND change > ?"
                " ORDER BY change ASC LIMIT ?", (thread_id, cursor, count + 1)).fetchall()
        more = len(rows) > count
        rows = rows[:count]
        highest = int(rows[-1]["change"]) if rows else cursor
        return {"thread": self._thread(thread),
                "messages": [self._message(row) for row in rows],
                "cursor": highest, "more": more,
                "oldest_seq": int(rows[0]["seq"]) if rows else 0,
                "newest_seq": int(rows[-1]["seq"]) if rows else 0,
                "approval": self.approval(thread_id),
                "features": dict(self.features),
                "assistant": self.relay_state, "checked_at": self.now()}

    def message(self, message_id: str) -> dict:
        if not _match(MESSAGE_ID, message_id):
            raise ChatError(404, "no_such_message")
        with self._read() as conn:
            row = conn.execute("SELECT * FROM messages WHERE message_id=?",
                               (message_id,)).fetchone()
            if row is None:
                raise ChatError(404, "no_such_message")
            thread = conn.execute("SELECT * FROM threads WHERE thread_id=?",
                                  (row["thread_id"],)).fetchone()
        return {"message": self._message(row), "thread": self._thread(thread)}

    def _thread_row(self, conn: sqlite3.Connection, thread_id: str) -> sqlite3.Row:
        if not _match(THREAD_ID, thread_id):
            raise ChatError(404, "no_such_thread")
        row = conn.execute("SELECT * FROM threads WHERE thread_id=?",
                           (thread_id,)).fetchone()
        if row is None:
            raise ChatError(404, "no_such_thread")
        return row

    # ── the operator's messages ────────────────────────────────────────────────

    def submit_owner_message(self, thread_id: str, body) -> dict:
        """Store one operator message and the work to send it, in ONE transaction.

        The turn row is what makes this durable: the phone's 200 says the message is
        stored AND that the engine will carry it, so closing the app cancels nothing.
        The same client message id with the same text is the same message (a double tap,
        or a retry from the same phone); the same id with different text is refused.
        """
        if not isinstance(body, dict):
            raise ChatError(400, "invalid_fields", "a JSON object is required")
        if not {"client_message_id", "text", "reply_to"} <= set(body) \
                or not set(body) <= {"client_message_id", "text", "reply_to", "attachments"}:
            raise ChatError(400, "invalid_fields",
                            "send client_message_id, text and reply_to, and attachments"
                            " when the message has any")
        wanted = body.get("attachments", [])
        if not isinstance(wanted, list) or len(wanted) > ATTACHMENT_MAX_PER_MESSAGE \
                or any(not _match(ATTACHMENT_ID, item) for item in wanted) \
                or len(set(wanted)) != len(wanted):
            raise ChatError(400, "invalid_fields",
                            f"attachments is a list of at most {ATTACHMENT_MAX_PER_MESSAGE}"
                            " upload ids", field="attachments")
        client_id = _text(body["client_message_id"], "client_message_id",
                          limit=64, required=True)
        if not _match(CLIENT_ID, client_id):
            raise ChatError(400, "invalid_fields",
                            "client_message_id is 8 to 64 of A-Z a-z 0-9 _ . : -",
                            field="client_message_id")
        text = _text(body["text"], "text", limit=MAX_TEXT, required=True)
        reply_to = _text(body["reply_to"], "reply_to", limit=64)
        if reply_to and not _match(MESSAGE_ID, reply_to):
            raise ChatError(400, "invalid_fields",
                            "reply_to must be a message id or empty", field="reply_to")
        message_id = "msg_" + secrets.token_hex(8)
        at = self.now()
        if thread_id == MAIN_THREAD:
            # The first release's conversation is created on first use, whether the phone
            # reads the thread list first or posts straight to it.
            self.ensure_main_thread()
        with self._write() as conn:
            self._thread_row(conn, thread_id)
            if reply_to:
                parent = conn.execute(
                    "SELECT thread_id FROM messages WHERE message_id=?", (reply_to,)).fetchone()
                if parent is None or parent["thread_id"] != thread_id:
                    raise ChatError(400, "invalid_fields",
                                    "reply_to must name a message in this conversation",
                                    field="reply_to")
            existing = conn.execute(
                "SELECT * FROM messages WHERE thread_id=? AND author='owner'"
                " AND client_message_id=?", (thread_id, client_id)).fetchone()
            if existing is not None:
                # A send is identified by its text, its reply target and the ordered
                # uploads it carries. A retry replays only that exact combination; any
                # change is a conflict, so a different file can never be sent under an
                # id the server already stored as something else.
                carried_ids = [item.get("attachment_id")
                               for item in _attachment_list(existing)
                               if isinstance(item, dict)]
                if (existing["text"] != text or existing["reply_to"] != reply_to
                        or carried_ids != wanted):
                    raise ChatError(
                        409, "client_message_id_conflict",
                        "this client_message_id was used for a message with different"
                        " text, reply target or attachments",
                        message_id=existing["message_id"])
                return {"message": self._message(existing), "replayed": True}
            carried = self._bind_attachments(conn, wanted, message_id, text)
            change = self._next_change(conn)
            seq = self._next_seq(conn)
            conn.execute(
                "INSERT INTO messages (message_id, thread_id, seq, author, kind, text,"
                " revision, reply_to, client_message_id, status, status_detail, job_id,"
                " request_id, link, created, updated, change, attachments)"
                " VALUES (?, ?, ?, 'owner', 'text', ?, 1, ?, ?, 'saved', '', '', '', '',"
                " ?, ?, ?, ?)",
                (message_id, thread_id, seq, text, reply_to, client_id, at, at, change,
                 json.dumps(carried)))
            conn.execute(
                "INSERT INTO turns (message_id, thread_id, idempotency_key, generation,"
                " run_id, state, attempts, next_attempt_at, poll_started, never_taken,"
                " last_error) VALUES (?, ?, ?, 1, '', 'pending', 0, 0, NULL, 1, '')",
                (message_id, thread_id, self._key(message_id, 1)))
            conn.execute("UPDATE threads SET updated=? WHERE thread_id=?", (at, thread_id))
            row = conn.execute("SELECT * FROM messages WHERE message_id=?",
                               (message_id,)).fetchone()
        return {"message": self._message(row), "replayed": False}

    # ── attachments ────────────────────────────────────────────────────────────

    def add_attachment(self, name, mime, data: bytes) -> dict:
        """Store one upload, not yet part of any message. Returns its description.

        The kind is decided here, from the bytes as well as the declared type: an image
        must be one of the four types the assistant's API takes AND start with that type's
        own signature, and a text file must be UTF-8 text. Anything else is refused.
        """
        name = re.sub(r"[\x00-\x1f\x7f/\\\\]+", " ", str(name or "")).strip()[:ATTACHMENT_NAME_CHARS] \
            or "attachment"
        mime = str(mime or "").split(";", 1)[0].strip().lower()
        if not isinstance(data, (bytes, bytearray)) or not data:
            raise ChatError(400, "empty_attachment", "the file is empty")
        data = bytes(data)
        if mime in ATTACHMENT_IMAGE_TYPES or mime == "image/jpg":
            mime = "image/jpeg" if mime == "image/jpg" else mime
            if len(data) > ATTACHMENT_IMAGE_BYTES:
                raise ChatError(413, "attachment_too_large",
                                "an image is limited to 3 MB", limit=ATTACHMENT_IMAGE_BYTES)
            real = next((kind for magic, kind in _IMAGE_MAGIC if data.startswith(magic)), None)
            if real is None and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
                real = "image/webp"
            if real != mime:
                raise ChatError(415, "unsupported_attachment",
                                "the file is not the image its type says it is")
            kind = "image"
        else:
            if len(data) > ATTACHMENT_TEXT_BYTES:
                raise ChatError(413, "attachment_too_large",
                                "a text file is limited to 16 KB; an image to 3 MB",
                                limit=ATTACHMENT_TEXT_BYTES)
            try:
                decoded = data.decode("utf-8")
            except UnicodeDecodeError:
                decoded = None
            if decoded is None or "\x00" in decoded:
                raise ChatError(415, "unsupported_attachment",
                                "Images (PNG, JPEG, WebP, GIF) and text"
                                " files; this file is neither")
            mime, kind = "text/plain", "text"
        attachment_id = "att_" + secrets.token_hex(8)
        at = self.now()
        with self._write() as conn:
            conn.execute("DELETE FROM attachment_data WHERE message_id='' AND created < ?",
                         (at - ATTACHMENT_UNBOUND_S,))
            conn.execute(
                "INSERT INTO attachment_data (attachment_id, message_id, name, mime, kind,"
                " size, sha256, data, created) VALUES (?, '', ?, ?, ?, ?, ?, ?, ?)",
                (attachment_id, name, mime, kind, len(data),
                 hashlib.sha256(data).hexdigest(), data, at))
        return {"attachment": {"attachment_id": attachment_id, "name": name, "mime": mime,
                               "size": len(data), "kind": kind}}

    def attachment(self, attachment_id: str) -> dict:
        """One stored attachment with its bytes, for the operator's own page."""
        if not _match(ATTACHMENT_ID, attachment_id):
            raise ChatError(404, "no_such_attachment")
        with self._read() as conn:
            row = conn.execute("SELECT * FROM attachment_data WHERE attachment_id=?",
                               (attachment_id,)).fetchone()
        if row is None:
            raise ChatError(404, "no_such_attachment")
        return {"name": row["name"], "mime": row["mime"], "kind": row["kind"],
                "data": bytes(row["data"])}

    def _bind_attachments(self, conn: sqlite3.Connection, wanted, message_id: str,
                          text: str) -> list[dict]:
        """Make the named uploads part of one message, inside its transaction."""
        carried, images, sent = [], 0, len(text)
        for attachment_id in wanted:
            row = conn.execute(
                "SELECT attachment_id, message_id, name, mime, kind, size FROM attachment_data"
                " WHERE attachment_id=?", (attachment_id,)).fetchone()
            if row is None or row["message_id"]:
                raise ChatError(400, "invalid_fields",
                                "an attachment is unknown or already part of a message",
                                field="attachments")
            if row["kind"] == "image":
                images += int(row["size"])
            else:
                sent += int(row["size"]) + len(row["name"]) + 40
            carried.append({"attachment_id": row["attachment_id"], "name": row["name"],
                            "mime": row["mime"], "size": int(row["size"]),
                            "kind": row["kind"]})
        if images > ATTACHMENT_TOTAL_IMAGE_BYTES:
            raise ChatError(413, "attachment_too_large",
                            "the images of one message are limited to 6 MB together",
                            limit=ATTACHMENT_TOTAL_IMAGE_BYTES)
        if sent > MAX_SENT_TEXT:
            raise ChatError(413, "attachment_too_large",
                            "the text and the text files of one message are limited to"
                            " 30,000 characters together", limit=MAX_SENT_TEXT)
        for item in carried:
            conn.execute("UPDATE attachment_data SET message_id=? WHERE attachment_id=?",
                         (message_id, item["attachment_id"]))
        return carried

    def turn_payload(self, message_id: str, text: str) -> tuple[str, list[str]]:
        """What the assistant is sent for one message: the text with its text files
        under their names, and its images as ``data:`` URLs, in the order the operator
        attached them."""
        with self._read() as conn:
            message = conn.execute("SELECT attachments FROM messages WHERE message_id=?",
                                   (message_id,)).fetchone()
            rows = conn.execute(
                "SELECT attachment_id, name, mime, kind, data FROM attachment_data"
                " WHERE message_id=? ORDER BY rowid ASC", (message_id,)).fetchall()
        by_id = {row["attachment_id"]: row for row in rows}
        wanted = [item.get("attachment_id") for item in _attachment_list(message)
                  if isinstance(item, dict)] if message is not None else []
        if wanted:
            # The message's own list records the selection order; upload completion order
            # is not that order.
            rows = [by_id[attachment_id] for attachment_id in wanted
                    if attachment_id in by_id]
        images, parts = [], [text]
        for row in rows:
            if row["kind"] == "image":
                encoded = base64.b64encode(bytes(row["data"])).decode("ascii")
                images.append(f"data:{row['mime']};base64,{encoded}")
            else:
                file_text = bytes(row["data"]).decode("utf-8", "replace")
                parts.append(f"[Attached file: {row['name']}]\n```\n{file_text}\n```")
        return "\n\n".join(parts), images

    def retry_message(self, message_id: str, body) -> dict:
        """Queue one interrupted or unknown operator message for the assistant again.

        ``interrupted`` with no run means the assistant never took it, so the turn goes
        back under the SAME idempotency key (a run it already made would replay, not
        repeat). ``unknown`` means it may have acted, so the operator has confirmed sending
        it again and the turn gets a NEW key, which is a new run. Any other status is
        refused, except a message already queued and not yet handed to the assistant: that
        is the same retry arriving twice (a double tap, or a press whose answer was lost),
        and it is answered as queued without queueing a second execution.
        """
        if not isinstance(body, dict):
            raise ChatError(400, "invalid_fields", "a JSON object is required")
        if not _match(MESSAGE_ID, message_id):
            raise ChatError(404, "no_such_message")
        at = self.now()
        with self._write() as conn:
            row = conn.execute("SELECT * FROM messages WHERE message_id=?",
                               (message_id,)).fetchone()
            if row is None:
                raise ChatError(404, "no_such_message")
            if row["author"] != OWNER:
                raise ChatError(409, "not_retryable",
                                "only an owner message can be sent again")
            status = row["status"]
            turn = conn.execute("SELECT * FROM turns WHERE message_id=?",
                                (message_id,)).fetchone()
            if turn is None:
                raise ChatError(409, "not_retryable", "this message has no work to send")
            if status == "saved" and turn["state"] == TURN_PENDING:
                # Already queued under its current generation: answering the second press
                # changes nothing, so one retry can never become two executions.
                return {"message": self._message(row), "queued": True}
            if status not in ("interrupted", "unknown"):
                raise ChatError(409, "not_retryable",
                                f"a message whose status is {status} cannot be sent again",
                                message_status=status)
            generation = int(turn["generation"])
            # A run the assistant already made and ended (failed, cancelled, stopped from
            # Chat) is what the same key would replay: the retry would end at once exactly
            # as before, so pressing "Send again" after a Stop would do nothing. The same
            # key is kept only when the assistant never took the message at all.
            if status == "unknown" or turn["run_id"]:
                generation += 1
            conn.execute(
                "UPDATE turns SET idempotency_key=?, generation=?, run_id='',"
                " state='pending', attempts=0, next_attempt_at=0, poll_started=NULL,"
                " never_taken=1, last_error='', unfamiliar_since=NULL, trace_seq=-1"
                " WHERE message_id=?",
                (self._key(message_id, generation), generation, message_id))
            change = self._next_change(conn)
            conn.execute(
                "UPDATE messages SET status='saved', status_detail='', outcome_reason='',"
                " outcome_effects='', updated=?, change=? WHERE message_id=?",
                (at, change, message_id))
            conn.execute("UPDATE threads SET updated=? WHERE thread_id=?",
                         (at, row["thread_id"]))
            row = conn.execute("SELECT * FROM messages WHERE message_id=?",
                               (message_id,)).fetchone()
        return {"message": self._message(row), "queued": True}

    @staticmethod
    def _key(message_id: str, generation: int) -> str:
        return f"chat-{message_id}-{int(generation)}"

    # ── producers ──────────────────────────────────────────────────────────────

    def producer_message(self, producer: str, body) -> dict:
        """Store one producer's message and, when asked, push one notification.

        The push carries no message text, no producer name (the notification shows the
        assistant's name) and no link but the one that opens this message, so a producer can
        wake the phone without putting anything of its own on the lock screen.
        """
        if not _match(PRODUCER_NAME, producer) or producer in RESERVED_AUTHORS:
            raise ChatError(401, "producer_token_required", "a producer token is required")
        if not isinstance(body, dict):
            raise ChatError(400, "invalid_fields", "a JSON object is required")
        producer_id = _text(body.get("producer_message_id"), "producer_message_id",
                            limit=64, required=True)
        if not _match(CLIENT_ID, producer_id):
            raise ChatError(400, "invalid_fields",
                            "producer_message_id is 8 to 64 of A-Z a-z 0-9 _ . : -",
                            field="producer_message_id")
        text = _text(body.get("text"), "text", limit=MAX_TEXT, required=True)
        kind = _text(body.get("kind"), "kind", limit=16) or "text"
        if kind not in KINDS:
            raise ChatError(400, "invalid_fields", "kind must be text or progress",
                            field="kind")
        thread_id = _text(body.get("thread_id"), "thread_id", limit=40) or MAIN_THREAD
        reply_to = _text(body.get("reply_to"), "reply_to", limit=64)
        if reply_to and not _match(MESSAGE_ID, reply_to):
            raise ChatError(400, "invalid_fields",
                            "reply_to must be a message id or empty", field="reply_to")
        job_id = _text(body.get("job_id"), "job_id", limit=40)
        if job_id and not _match(JOB_ID, job_id):
            raise ChatError(400, "invalid_fields",
                            "job_id must look like job_ followed by 16 hex characters",
                            field="job_id")
        request_id = _text(body.get("request_id"), "request_id", limit=40)
        if request_id and not _match(REQUEST_ID, request_id):
            raise ChatError(400, "invalid_fields",
                            "request_id must look like req_ followed by 16 hex characters",
                            field="request_id")
        link = _link(body.get("link"), "link")
        push = _flag(body.get("push"), "push", False)
        message_id = "msg_" + secrets.token_hex(8)
        at = self.now()
        if thread_id == MAIN_THREAD:
            self.ensure_main_thread()
        with self._write() as conn:
            self._thread_row(conn, thread_id)
            if reply_to:
                parent = conn.execute("SELECT thread_id FROM messages WHERE message_id=?",
                                      (reply_to,)).fetchone()
                if parent is None or parent["thread_id"] != thread_id:
                    raise ChatError(400, "invalid_fields",
                                    "reply_to must name a message in this conversation",
                                    field="reply_to")
            existing = conn.execute(
                "SELECT * FROM messages WHERE author=? AND client_message_id=?",
                (producer, producer_id)).fetchone()
            if existing is not None:
                if existing["text"] != text:
                    raise ChatError(
                        409, "producer_message_id_conflict",
                        "this producer_message_id was used for a message with different text",
                        message_id=existing["message_id"])
                # A retry of a message already stored is not a second message, and it is
                # not a second notification either.
                return {"message": self._message(existing), "replayed": True,
                        "push": {"sent": 0, "failed": 0}}
            change = self._next_change(conn)
            seq = self._next_seq(conn)
            conn.execute(
                "INSERT INTO messages (message_id, thread_id, seq, author, kind, text,"
                " revision, reply_to, client_message_id, status, status_detail, job_id,"
                " request_id, link, created, updated, change)"
                " VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, 'posted', '', ?, ?, ?, ?, ?, ?)",
                (message_id, thread_id, seq, producer, kind, text, reply_to, producer_id,
                 job_id, request_id, link, at, at, change))
            conn.execute("UPDATE threads SET updated=? WHERE thread_id=?", (at, thread_id))
            row = conn.execute("SELECT * FROM messages WHERE message_id=?",
                               (message_id,)).fetchone()
        result = {"message": self._message(row), "replayed": False}
        if push:
            result["push"] = self._push_message(message_id)
        return result

    def _push_message(self, message_id: str) -> dict:
        """One push to every enrolled device, or a shaped failure. Never raises."""
        if self._push is None:
            return {"sent": 0, "failed": 0}
        try:
            answer = self._push(message_id)
        except Exception:  # noqa: BLE001 - a push failure must not fail the message
            return {"sent": 0, "failed": 1}
        if not isinstance(answer, dict):
            return {"sent": 0, "failed": 1}
        return {"sent": int(answer.get("sent", 0)), "failed": int(answer.get("failed", 0))}

    def notice(self, request, *, push: bool = False) -> dict:
        """Mirror one inbox request into the main thread: create it, or revise it.

        Idempotent per ``request_id``: the same request reconciled twice is one message
        and one revision, whatever event brought it here, and a replay never sends a
        second notification. The notice is ONE message with two lines (the job and the
        question, then where the question stands), so a question being answered changes
        the line underneath instead of adding a message nobody asked for.
        """
        if not isinstance(request, dict):
            raise ChatError(400, "invalid_fields", "a request item is required")
        request_id = _text(request.get("request_id"), "request_id", limit=40,
                           required=True)
        if not _match(REQUEST_ID, request_id):
            raise ChatError(400, "invalid_fields",
                            "request_id must look like req_ followed by 16 hex characters",
                            field="request_id")
        job_id = _text(request.get("job_id"), "job_id", limit=40)
        if job_id and not _match(JOB_ID, job_id):
            raise ChatError(400, "invalid_fields",
                            "job_id must look like job_ followed by 16 hex characters",
                            field="job_id")
        text = _notice_line(request) + "\n" + _notice_standing(request)
        link = _link(_notice_link(request), "link")
        at = self.now()
        self.ensure_main_thread()
        created = revised = False
        with self._write() as conn:
            self._thread_row(conn, MAIN_THREAD)
            row = conn.execute(
                "SELECT * FROM messages WHERE author=? AND request_id=?",
                (INBOX, request_id)).fetchone()
            if row is None:
                change = self._next_change(conn)
                seq = self._next_seq(conn)
                message_id = "msg_" + secrets.token_hex(8)
                conn.execute(
                    "INSERT INTO messages (message_id, thread_id, seq, author, kind, text,"
                    " revision, reply_to, client_message_id, status, status_detail, job_id,"
                    " request_id, link, created, updated, change)"
                    " VALUES (?, ?, ?, ?, 'text', ?, 1, '', '', 'posted', '', ?, ?, ?, ?, ?,"
                    " ?)",
                    (message_id, MAIN_THREAD, seq, INBOX, text, job_id, request_id, link,
                     at, at, change))
                created = True
            elif row["text"] != text:
                change = self._next_change(conn)
                conn.execute(
                    "UPDATE messages SET text=?, revision=revision + 1, updated=?, change=?"
                    " WHERE message_id=?", (text, at, change, row["message_id"]))
                revised = True
            if created or revised:
                conn.execute("UPDATE threads SET updated=? WHERE thread_id=?",
                             (at, MAIN_THREAD))
            row = conn.execute("SELECT * FROM messages WHERE author=? AND request_id=?",
                               (INBOX, request_id)).fetchone()
        message = self._message(row)
        result = {"message": message, "created": created, "revised": revised}
        if created and push and request.get("blocking") is True \
                and str(request.get("state") or "open") == "open":
            result["push"] = self._push_notice(message)
        return result

    def _push_notice(self, message: dict) -> dict:
        """One notification for a newly opened blocking question. Never raises."""
        if self._notice_push is None:
            return {"sent": 0, "failed": 0}
        try:
            answer = self._notice_push(message)
        except Exception:  # noqa: BLE001 - a push refusal must not fail the notice
            return {"sent": 0, "failed": 1}
        if not isinstance(answer, dict):
            return {"sent": 0, "failed": 1}
        return {"sent": int(answer.get("sent", 0)), "failed": int(answer.get("failed", 0))}

    def revise_message(self, producer: str, message_id: str, body) -> dict:
        """Replace a producer's own message text, with the revision the client last saw."""
        if not _match(PRODUCER_NAME, producer) or producer in RESERVED_AUTHORS:
            raise ChatError(401, "producer_token_required", "a producer token is required")
        if not _match(MESSAGE_ID, message_id):
            raise ChatError(404, "no_such_message")
        if not isinstance(body, dict):
            raise ChatError(400, "invalid_fields", "a JSON object is required")
        if set(body) != {"text", "revision"}:
            raise ChatError(400, "invalid_fields", "send exactly text and revision")
        text = _text(body["text"], "text", limit=MAX_TEXT, required=True)
        revision = _whole(body["revision"], "revision")
        at = self.now()
        with self._write() as conn:
            row = conn.execute("SELECT * FROM messages WHERE message_id=?",
                               (message_id,)).fetchone()
            if row is None:
                raise ChatError(404, "no_such_message")
            if row["author"] != producer:
                raise ChatError(403, "not_your_message",
                                "this message was written by another author")
            if not row["client_message_id"]:
                # The assistant's engine replies carry no producer message id, and neither
                # do the inbox's notices, so neither is something a producer route wrote: a
                # producer posting under the assistant's own name can extend the transcript,
                # never rewrite what is in it.
                raise ChatError(403, "not_a_producer_message",
                                "this message was not written through the producer route")
            if int(row["revision"]) != revision:
                raise ChatError(409, "stale_revision",
                                "this message was revised; read it again",
                                revision=int(row["revision"]))
            change = self._next_change(conn)
            conn.execute(
                "UPDATE messages SET text=?, revision=revision + 1, updated=?, change=?"
                " WHERE message_id=?", (text, at, change, message_id))
            conn.execute("UPDATE threads SET updated=? WHERE thread_id=?",
                         (at, row["thread_id"]))
            row = conn.execute("SELECT * FROM messages WHERE message_id=?",
                               (message_id,)).fetchone()
        return {"message": self._message(row)}

    # ── the engine's side ──────────────────────────────────────────────────────

    def oldest_open_turns(self) -> list[dict]:
        """The OLDEST unfinished turn of each thread, so a thread's follow-up waits."""
        with self._read() as conn:
            rows = conn.execute(
                "SELECT t.*, m.text AS text, m.seq AS seq FROM turns t"
                " JOIN messages m ON m.message_id = t.message_id"
                " WHERE t.state <> 'done' ORDER BY m.seq ASC").fetchall()
        oldest: dict[str, dict] = {}
        for row in rows:
            oldest.setdefault(row["thread_id"], dict(row))
        return sorted(oldest.values(), key=lambda turn: turn["seq"])

    def thread_session(self, thread_id: str) -> str:
        """The assistant's session id for a conversation, or empty before its first reply."""
        with self._read() as conn:
            row = self._thread_row(conn, thread_id)
        return str(row["agent_session_id"])

    def turn_accepted(self, message_id: str, run_id: str, *, attempts: int,
                      poll_at: float) -> None:
        """The assistant took the run: remember its id and start polling it."""
        at = self.now()
        with self._write() as conn:
            self._turn_row(conn, message_id)
            conn.execute(
                "UPDATE turns SET run_id=?, state='running', attempts=?,"
                " next_attempt_at=?, poll_started=?, last_error='', unfamiliar_since=NULL,"
                " trace_seq=-1 WHERE message_id=?",
                (run_id, int(attempts), float(poll_at), at, message_id))
            self._set_status(conn, message_id, "working", "")

    def turn_deferred(self, message_id: str, *, attempts: int, next_at: float,
                      last_error: str, never_taken: bool) -> None:
        """A submit attempt failed in a way worth retrying, with the same key."""
        with self._write() as conn:
            self._turn_row(conn, message_id)
            conn.execute(
                "UPDATE turns SET attempts=?, next_attempt_at=?, never_taken=?,"
                " last_error=? WHERE message_id=?",
                (int(attempts), float(next_at), 1 if never_taken else 0,
                 last_error[:600], message_id))

    def turn_poll_later(self, message_id: str, *, attempts: int, next_at: float,
                        last_error: str = "", unfamiliar_since: float = 0.0) -> None:
        """A poll did not answer usefully: change nothing, try again later.

        ``unfamiliar_since`` is when this engine first saw a run status word it does not
        know, kept so the bounded wait survives a restart of this app; ``0.0`` clears it
        (the run is speaking a word this code knows again).
        """
        with self._write() as conn:
            self._turn_row(conn, message_id)
            conn.execute(
                "UPDATE turns SET attempts=?, next_attempt_at=?, last_error=?,"
                " unfamiliar_since=? WHERE message_id=?",
                (int(attempts), float(next_at), last_error[:600],
                 float(unfamiliar_since) if unfamiliar_since else None, message_id))

    def turn_finished(self, message_id: str, status: str, *, detail: str = "",
                      attempts: int | None = None, reason: str = "",
                      effects: str = "") -> None:
        """End a turn with the outcome the operator is shown. One transaction.

        ``attempts`` records how many submit attempts were made, so the stored turn says
        why it ended rather than one fewer than reality. ``reason`` and ``effects`` keep
        the two facts about a run that ended without a reply apart: the harness's terminal
        word, and the record's own evidence about what it did.
        """
        if status not in OWNER_STATUSES:
            raise ValueError(f"unknown owner message status {status}")
        if effects and effects not in EFFECTS_WORDS:
            raise ValueError(f"unknown run effect word {effects}")
        with self._write() as conn:
            self._turn_row(conn, message_id)
            if attempts is None:
                conn.execute("UPDATE turns SET state='done' WHERE message_id=?",
                             (message_id,))
            else:
                conn.execute("UPDATE turns SET state='done', attempts=? WHERE message_id=?",
                             (int(attempts), message_id))
            self._trace_end(conn, message_id)
            self._set_status(conn, message_id, status, detail[:600],
                             outcome_reason=reason, outcome_effects=effects)

    def turn_completed(self, message_id: str, output: str, *, session_id: str = "") -> None:
        """Store the assistant's reply, adopt its session, and mark the message replied.

        The reply, the session and the status are one transaction: a restart can never
        leave a message replied with no reply stored, or a reply the thread has no
        session for.
        """
        at = self.now()
        reply = output if isinstance(output, str) else ""
        pieces = _chunks(reply) if reply.strip() else [EMPTY_REPLY]
        with self._write() as conn:
            turn = self._turn_row(conn, message_id)
            conn.execute("UPDATE turns SET state='done' WHERE message_id=?", (message_id,))
            conn.execute("UPDATE threads SET agent_session_id=?, updated=?"
                         " WHERE thread_id=? AND agent_session_id=''",
                         (session_id[:128], at, turn["thread_id"]))
            seq = self._next_seq(conn)
            for piece in pieces:
                conn.execute(
                    "INSERT INTO messages (message_id, thread_id, seq, author, kind, text,"
                    " revision, reply_to, client_message_id, status, status_detail, job_id,"
                    " request_id, link, created, updated, change)"
                    " VALUES (?, ?, ?, 'assistant', 'text', ?, 1, ?, '', 'posted', '', '', '',"
                    " '', ?, ?, ?)",
                    ("msg_" + secrets.token_hex(8), turn["thread_id"], seq, piece,
                     message_id, at, at, self._next_change(conn)))
                seq += 1
            conn.execute("UPDATE threads SET updated=? WHERE thread_id=?",
                         (at, turn["thread_id"]))
            self._trace_end(conn, message_id)
            self._set_status(conn, message_id, "replied", "")

    # ── what the assistant did during a turn ──────────────────────────────

    def store_trace(self, message_id: str, run_id: str, page) -> dict:
        """Store one page of a run's events against the turn it belongs to.

        ``page`` is the relay's answer: ``events``, ``last_seq``, ``closed``, ``gap``. The
        page is applied only while the turn still names ``run_id`` (a retry has a new run and
        a late page for the old one is dropped), and only the events after the turn's own
        ``trace_seq`` are taken, so a page read twice stores nothing twice. Returns what was
        done, for the engine and the tests.
        """
        if not isinstance(page, dict):
            return {"stored": 0, "dropped": 0, "changed": False}
        events = page.get("events")
        events = events if isinstance(events, list) else []
        allowed = set(TRACE_TOOL_KINDS)
        if self.features["reasoning"]:
            allowed |= TRACE_REASONING_KINDS
        stored = dropped = 0
        with self._write() as conn:
            turn = conn.execute("SELECT * FROM turns WHERE message_id=?",
                                (message_id,)).fetchone()
            if turn is None or turn["run_id"] != run_id:
                return {"stored": 0, "dropped": 0, "changed": False}
            seen = int(turn["trace_seq"])
            summary = _trace_summary(conn.execute(
                "SELECT trace FROM messages WHERE message_id=?", (message_id,)).fetchone())
            before = dict(summary)
            held = conn.execute(
                # Bytes, as the limit is documented: LENGTH() of a text counts characters, so
                # a turn of non-ASCII text held up to four times TRACE_MAX_BYTES.
                "SELECT COUNT(*) AS n, COALESCE(SUM(LENGTH(CAST(data AS BLOB))), 0) AS size"
                " FROM trace_events WHERE message_id=?", (message_id,)).fetchone()
            count, size = int(held["n"]), int(held["size"])
            for event in events:
                if not isinstance(event, dict):
                    continue
                seq, kind = event.get("seq"), event.get("event")
                if type(seq) is not int or seq <= seen or kind not in allowed:
                    continue
                data, cut = {}, []
                for field in TRACE_TEXT_FIELDS:
                    if field.startswith("output") and kind != "tool.completed":
                        continue        # a result belongs to the event that finished a call
                    value = event.get(field)
                    if isinstance(value, str) and value:
                        if len(value) > TRACE_TEXT_CHARS:
                            value = value[:TRACE_TEXT_CHARS]
                            cut.append(field)
                        data[field] = value
                for field in TRACE_VALUE_FIELDS:
                    if field.startswith("output") and kind != "tool.completed":
                        continue
                    value = event.get(field)
                    if isinstance(value, (bool, int, float)):
                        data[field] = value
                if event.get("error") is True:
                    data["error"] = True
                marked = event.get("cut")
                cut += [name for name in (marked if isinstance(marked, list) else [])
                        if isinstance(name, str) and name in TRACE_TEXT_FIELDS
                        and name not in cut]
                if cut:
                    data["cut"] = cut
                encoded = json.dumps(data, ensure_ascii=False)
                weight = len(encoded.encode("utf-8"))
                if count >= TRACE_MAX_EVENTS or size + weight > TRACE_MAX_BYTES:
                    dropped += 1
                    continue
                at = event.get("at")
                at = float(at) if isinstance(at, (int, float)) and not isinstance(at, bool) \
                    else self.now()
                done = conn.execute(
                    "INSERT OR IGNORE INTO trace_events (message_id, run_id, seq, kind, at,"
                    " data) VALUES (?, ?, ?, ?, ?, ?)",
                    (message_id, run_id, seq, kind, at, encoded))
                if done.rowcount:
                    stored += 1
                    count += 1
                    size += weight
            last = page.get("last_seq")
            if type(last) is int and last > seen:
                conn.execute("UPDATE turns SET trace_seq=? WHERE message_id=?",
                             (last, message_id))
            thinking = page.get("thinking") if self.features["reasoning"] else None
            for block in (thinking if isinstance(thinking, list) else [])[:TRACE_THINKING_BLOCKS]:
                if not isinstance(block, dict) or not isinstance(block.get("id"), str) \
                        or not isinstance(block.get("text"), str) or not block["text"]:
                    continue
                at = block.get("at")
                if not isinstance(at, (int, float)) or isinstance(at, bool):
                    continue
                data = {"text": block["text"][:TRACE_TEXT_CHARS]}
                if isinstance(block.get("tail"), str) and block["tail"]:
                    data["tail"] = block["tail"][:TRACE_TEXT_CHARS]
                for name in ("len", "omitted"):
                    if type(block.get(name)) is int and block[name] >= 0:
                        data[name] = block[name]
                if block.get("live") is True:
                    data["live"] = True
                encoded = json.dumps(data, ensure_ascii=False)
                seq = -1 - (zlib.crc32(block["id"].encode("utf-8")) & 0x7FFFFFFF)
                held_row = conn.execute(
                    "SELECT data FROM trace_events WHERE message_id=? AND run_id=? AND seq=?",
                    (message_id, run_id, seq)).fetchone()
                if held_row is not None and held_row["data"] == encoded:
                    continue
                weight = len(encoded.encode("utf-8"))
                was = len(held_row["data"].encode("utf-8")) if held_row is not None else 0
                # A block that grows is weighed too: the version already held stays when its
                # replacement would take the turn over the limit.
                if (held_row is None and count >= TRACE_MAX_EVENTS) \
                        or size - was + weight > TRACE_MAX_BYTES:
                    dropped += 1
                    continue
                conn.execute(
                    "INSERT OR REPLACE INTO trace_events (message_id, run_id, seq, kind, at,"
                    " data) VALUES (?, ?, ?, ?, ?, ?)",
                    (message_id, run_id, seq, TRACE_THINKING_KIND, float(at), encoded))
                stored += 1
                if held_row is None:
                    count += 1
                size += weight - was
            if stored or dropped:
                summary.update(self._trace_counts(conn, message_id))
                summary["dropped"] = int(summary.get("dropped", 0)) + dropped
            if page.get("gap") is True:
                summary["gap"] = True
            if page.get("closed") is True:
                summary["closed"] = True
            changed = summary != before
            if changed:
                self._trace_save(conn, message_id, summary)
        return {"stored": stored, "dropped": dropped, "changed": changed}

    def _trace_counts(self, conn: sqlite3.Connection, message_id: str) -> dict:
        """The figures the operator reads on the one line of a turn, from the stored events."""
        counts = {"tools": 0, "failed": 0, "reasoning": 0, "notes": 0, "events": 0}
        for row in conn.execute("SELECT kind, data FROM trace_events WHERE message_id=?",
                                (message_id,)):
            counts["events"] += 1
            kind = row["kind"]
            if kind == "tool.started":
                counts["tools"] += 1
            elif kind == "tool.completed":
                if '"error": true' in row["data"]:
                    counts["failed"] += 1
            elif kind in ("reasoning.available", TRACE_THINKING_KIND):
                counts["reasoning"] += 1
            elif kind == "message.interim":
                counts["notes"] += 1
        return counts

    def _trace_save(self, conn: sqlite3.Connection, message_id: str, summary: dict) -> None:
        """Write a changed summary and stamp the message, so the next poll carries it."""
        summary["rev"] = int(summary.get("rev", 0)) + 1
        conn.execute("UPDATE messages SET trace=?, updated=?, change=? WHERE message_id=?",
                     (json.dumps(summary), self.now(), self._next_change(conn), message_id))

    def _trace_end(self, conn: sqlite3.Connection, message_id: str) -> None:
        """The turn ended: say so on its trace, say when the end of it was not read, and
        drop the detail of turns older than the newest TRACE_KEEP_TURNS that have any."""
        row = conn.execute("SELECT trace FROM messages WHERE message_id=?",
                           (message_id,)).fetchone()
        if row is None or not row["trace"]:
            return
        summary = _trace_summary(row)
        summary["ended"] = True
        if not summary.get("closed"):
            summary["incomplete"] = True
        summary["rev"] = int(summary.get("rev", 0)) + 1
        # No change stamp of its own: the status change that follows in the same
        # transaction stamps the message.
        conn.execute("UPDATE messages SET trace=? WHERE message_id=?",
                     (json.dumps(summary), message_id))
        conn.execute(
            "DELETE FROM trace_events WHERE message_id NOT IN ("
            " SELECT message_id FROM trace_events GROUP BY message_id"
            " ORDER BY MAX(rowid) DESC LIMIT ?)", (TRACE_KEEP_TURNS,))

    def trace(self, message_id: str) -> dict:
        """What the assistant did during the turn of one owner message, as the page shows it.

        The stored events in the order they arrived, with each tool call's start and finish
        joined into one item: by the call id when the assistant gave one, otherwise the oldest
        unfinished call of the same tool. A finish with no start, and a start the turn ended
        without finishing, are shown as what they are rather than paired by guess.
        """
        if not self.features["trace"]:
            raise ChatError(404, "not_found")
        if not _match(MESSAGE_ID, message_id):
            raise ChatError(404, "no_such_message")
        with self._read() as conn:
            row = conn.execute("SELECT * FROM messages WHERE message_id=?",
                               (message_id,)).fetchone()
            if row is None or row["author"] != OWNER or row["kind"] == STEER:
                raise ChatError(404, "no_such_message")
            events = conn.execute(
                "SELECT run_id, seq, kind, at, data FROM trace_events WHERE message_id=?"
                " ORDER BY rowid ASC", (message_id,)).fetchall()
        # The assistant's events arrive in order. A thinking block arrives beside them and is placed
        # by its own time: directly before the first event that happened after it began.
        thoughts = sorted((e for e in events if e["kind"] == TRACE_THINKING_KIND),
                          key=lambda e: float(e["at"]))
        if thoughts:
            placed, waiting = [], list(thoughts)
            for event in events:
                if event["kind"] == TRACE_THINKING_KIND:
                    continue
                while waiting and float(waiting[0]["at"]) <= float(event["at"]) \
                        and waiting[0]["run_id"] == event["run_id"]:
                    placed.append(waiting.pop(0))
                placed.append(event)
            events = placed + waiting
        summary = _trace_summary(row)
        items: list[dict] = []
        open_calls: list[dict] = []
        run = ""
        for event in events:
            try:
                data = json.loads(event["data"])
            except ValueError:
                continue
            kind, at = event["kind"], float(event["at"])
            cut = data.get("cut") if isinstance(data.get("cut"), list) else []
            if run and event["run_id"] != run:
                # A retry: the same message, a new run. Calls of the old one stay unfinished.
                open_calls = []
                items.append({"type": "run_break", "at": at})
            run = event["run_id"]
            if kind == "tool.started":
                item = {"type": "tool", "tool": str(data.get("tool") or "tool"),
                        "call_id": str(data.get("tool_call_id") or ""),
                        "input": str(data.get("preview") or ""),
                        "input_cut": "preview" in cut, "at": at, "state": "running",
                        "duration": None, "result": "", "result_cut": False}
                items.append(item)
                open_calls.append(item)
            elif kind == "tool.completed":
                call_id = str(data.get("tool_call_id") or "")
                tool = str(data.get("tool") or "tool")
                match = next((c for c in open_calls if call_id and c["call_id"] == call_id),
                             None)
                if match is None and not call_id:
                    match = next((c for c in open_calls if c["tool"] == tool), None)
                if match is None:
                    match = {"type": "tool", "tool": tool, "call_id": call_id, "input": "",
                             "input_cut": False, "at": at, "unpaired": True}
                    items.append(match)
                else:
                    open_calls.remove(match)
                    # The assistant publishes a duration of 0 on the path Chat uses, so the
                    # two timestamps are the measure when it gives none.
                    told = data.get("duration")
                    match["duration"] = round(float(told), 3) \
                        if isinstance(told, (int, float)) and told > 0 \
                        else round(max(0.0, at - float(match["at"])), 3)
                match.setdefault("duration", None)
                match["state"] = "failed" if data.get("error") is True else "ok"
                # What the tool returned: the kept excerpt when the relay had
                # one, otherwise the assistant's own preview, which is empty on the path Chat uses.
                kept = data.get("output")
                if isinstance(kept, str) and kept:
                    match["result"] = kept
                    match["result_tail"] = str(data.get("output_tail") or "")
                    omitted = data.get("output_omitted")
                    match["result_omitted"] = omitted if type(omitted) is int else 0
                    length = data.get("output_len")
                    match["result_len"] = length if type(length) is int else len(kept)
                    match["result_cut"] = bool(match["result_omitted"]) or "output" in cut
                else:
                    match["result"] = str(data.get("preview") or "")
                    match["result_cut"] = "preview" in cut
            elif kind == TRACE_THINKING_KIND:
                omitted = data.get("omitted")
                items.append({"type": "reasoning", "text": str(data.get("text") or ""),
                              "tail": str(data.get("tail") or ""),
                              "omitted": omitted if type(omitted) is int else 0,
                              "cut": bool(omitted), "live": data.get("live") is True
                              and not summary.get("ended"), "at": at})
            elif kind in ("reasoning.available", "message.interim"):
                items.append({"type": "reasoning" if kind == "reasoning.available" else "note",
                              "text": str(data.get("text") or ""), "cut": "text" in cut,
                              "at": at})
            elif kind == "run.steered":
                items.append({"type": "steer", "at": at})
            elif kind in ("subagent.start", "subagent.complete"):
                items.append({"type": "subagent", "phase": kind.split(".", 1)[1],
                              "text": str(data.get("goal") or data.get("summary") or ""),
                              "status": str(data.get("status") or ""), "at": at})
            elif kind in ("run.failed", "run.cancelled", "run.interrupted"):
                items.append({"type": "run_end", "word": kind.split(".", 1)[1],
                              "text": data.get("error") if isinstance(data.get("error"), str)
                              else "", "at": at})
        if summary.get("ended"):
            for call in open_calls:
                call["state"] = "unfinished"
        return {"message_id": message_id, "summary": summary, "items": items,
                # The counts say there was more than the detail that is left: the detail of
                # an older turn was dropped (TRACE_KEEP_TURNS), which is not "nothing ran".
                "pruned": bool(summary.get("events")) and not events,
                "limits": {"events": TRACE_MAX_EVENTS, "bytes": TRACE_MAX_BYTES,
                           "text": TRACE_TEXT_CHARS, "turns": TRACE_KEEP_TURNS},
                "features": dict(self.features), "checked_at": self.now()}

    # ── the operator's additions to a working turn ───────────────────

    def steer_begin(self, message_id: str, body) -> dict:
        """Store one addition to the turn of ``message_id``, before it is handed to the assistant.

        One transaction decides everything the operator must be able to predict: the turn is
        working NOW and its run is named, the same client id with the same text is the same
        addition (a double tap, a second device, a lost answer), at most one addition is
        being handed over at a time, and a run takes at most STEER_MAX_PER_RUN. The text is
        stored first, so nothing typed is lost whatever the assistant answers.
        """
        if not self.features["steer"]:
            raise ChatError(404, "not_found")
        if not isinstance(body, dict) or set(body) != {"client_message_id", "text"}:
            raise ChatError(400, "invalid_fields", "send client_message_id and text")
        client_id = _text(body["client_message_id"], "client_message_id", limit=64,
                          required=True)
        if not _match(CLIENT_ID, client_id):
            raise ChatError(400, "invalid_fields",
                            "client_message_id is 8 to 64 of A-Z a-z 0-9 _ . : -",
                            field="client_message_id")
        text = _text(body["text"], "text", limit=STEER_MAX_TEXT, required=True)
        if not _match(MESSAGE_ID, message_id):
            raise ChatError(404, "no_such_message")
        at = self.now()
        with self._write() as conn:
            target = conn.execute("SELECT * FROM messages WHERE message_id=?",
                                  (message_id,)).fetchone()
            if target is None or target["author"] != OWNER or target["kind"] == STEER:
                raise ChatError(404, "no_such_message")
            existing = conn.execute(
                "SELECT * FROM messages WHERE thread_id=? AND author='owner'"
                " AND client_message_id=?", (target["thread_id"], client_id)).fetchone()
            if existing is not None:
                if (existing["kind"] != STEER or existing["text"] != text
                        or existing["reply_to"] != message_id):
                    raise ChatError(409, "client_message_id_conflict",
                                    "this client_message_id was used for something else",
                                    message_id=existing["message_id"])
                return {"message": self._message(existing), "replayed": True, "run_id": ""}
            turn = conn.execute("SELECT * FROM turns WHERE message_id=?",
                                (message_id,)).fetchone()
            if (turn is None or turn["state"] != TURN_RUNNING or not turn["run_id"]
                    or target["status"] != "working"):
                raise ChatError(409, "not_running",
                                "The assistant is not working on this message now, so there is no"
                                " turn to add to. Send it as a new message.")
            run_id = turn["run_id"]
            sent = conn.execute(
                "SELECT COUNT(*) AS n, COALESCE(SUM(status = 'saved'), 0) AS going"
                " FROM messages WHERE steer_run=?", (run_id,)).fetchone()
            if int(sent["going"]):
                raise ChatError(409, "steer_in_flight",
                                "an earlier addition is still being handed to the assistant")
            if int(sent["n"]) >= STEER_MAX_PER_RUN:
                raise ChatError(429, "steer_limit",
                                f"one turn takes at most {STEER_MAX_PER_RUN} additions;"
                                " send this as a new message", limit=STEER_MAX_PER_RUN)
            steer_id = "msg_" + secrets.token_hex(8)
            conn.execute(
                "INSERT INTO messages (message_id, thread_id, seq, author, kind, text,"
                " revision, reply_to, client_message_id, status, status_detail, job_id,"
                " request_id, link, created, updated, change, steer_run)"
                " VALUES (?, ?, ?, 'owner', ?, ?, 1, ?, ?, 'saved', '', '', '', '', ?, ?, ?,"
                " ?)",
                (steer_id, target["thread_id"], self._next_seq(conn), STEER, text,
                 message_id, client_id, at, at, self._next_change(conn), run_id))
            conn.execute("UPDATE threads SET updated=? WHERE thread_id=?",
                         (at, target["thread_id"]))
            row = conn.execute("SELECT * FROM messages WHERE message_id=?",
                               (steer_id,)).fetchone()
        return {"message": self._message(row), "replayed": False, "run_id": run_id}

    def steer_result(self, steer_id: str, status: str, detail: str = "") -> dict:
        """Record what became of one addition. Only one still being handed over changes."""
        if status not in STEER_STATUSES:
            raise ValueError(f"unknown addition status {status}")
        with self._write() as conn:
            conn.execute(
                "UPDATE messages SET status=?, status_detail=?, updated=?, change=?"
                " WHERE message_id=? AND kind=? AND status='saved'",
                (status, detail[:600], self.now(), self._next_change(conn), steer_id, STEER))
            row = conn.execute("SELECT * FROM messages WHERE message_id=?",
                               (steer_id,)).fetchone()
        return {"message": self._message(row)}

    def steer_unread(self, run_id: str, pending) -> int:
        """The assistant's run ended still holding addition text it never read (its
        ``pending_steer``): every addition to that run found in it was not added."""
        if isinstance(pending, (list, tuple)):
            pending = "\n".join(str(part) for part in pending)
        if not isinstance(pending, str) or not pending.strip() or not _match(RUN_ID, run_id):
            return 0
        changed = 0
        with self._write() as conn:
            rows = conn.execute(
                "SELECT message_id, text FROM messages WHERE steer_run=? AND status='added'",
                (run_id,)).fetchall()
            for row in rows:
                if row["text"] not in pending:
                    continue
                conn.execute(
                    "UPDATE messages SET status='not_added', status_detail=?, updated=?,"
                    " change=? WHERE message_id=?",
                    (STEER_UNREAD, self.now(), self._next_change(conn), row["message_id"]))
                changed += 1
        return changed

    def steer_recover(self) -> int:
        """After a restart of this app: an addition still ``saved`` was being handed over
        when the app stopped, and whether the assistant got it cannot be known any more."""
        with self._write() as conn:
            rows = conn.execute("SELECT message_id FROM messages WHERE kind=? AND"
                                " status='saved'", (STEER,)).fetchall()
            for row in rows:
                conn.execute(
                    "UPDATE messages SET status='unconfirmed', status_detail=?, updated=?,"
                    " change=? WHERE message_id=?",
                    (STEER_UNCONFIRMED, self.now(), self._next_change(conn),
                     row["message_id"]))
        return len(rows)

    def _turn_row(self, conn: sqlite3.Connection, message_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM turns WHERE message_id=?",
                           (message_id,)).fetchone()
        if row is None:
            raise ChatError(404, "no_such_message")
        return row

    def _set_status(self, conn: sqlite3.Connection, message_id: str, status: str,
                    detail: str, *, outcome_reason: str = "",
                    outcome_effects: str = "") -> None:
        at = self.now()
        change = self._next_change(conn)
        conn.execute(
            "UPDATE messages SET status=?, status_detail=?, outcome_reason=?,"
            " outcome_effects=?, updated=?, change=? WHERE message_id=?",
            (status, detail, outcome_reason, outcome_effects, at, change, message_id))

    # ── rows and views ─────────────────────────────────────────────────────────

    def _thread(self, row: sqlite3.Row) -> dict:
        title = naming.display_name() if row["thread_id"] == MAIN_THREAD else row["title"]
        return {"thread_id": row["thread_id"], "title": title,
                "agent_session_id": row["agent_session_id"],
                "created": row["created"], "updated": row["updated"]}

    def _message(self, row: sqlite3.Row) -> dict:
        return {
            "message_id": row["message_id"], "thread_id": row["thread_id"],
            "seq": int(row["seq"]), "author": row["author"], "kind": row["kind"],
            "text": row["text"], "revision": int(row["revision"]),
            "reply_to": row["reply_to"], "client_message_id": row["client_message_id"],
            "status": row["status"], "status_detail": row["status_detail"],
            "job_id": row["job_id"], "request_id": row["request_id"],
            "link": row["link"], "created": row["created"], "updated": row["updated"],
            "change": int(row["change"]),
            # Why a run ended and what its record says about its effects, kept apart from
            # the operator-facing status so a missing record is never read as "nothing ran".
            "outcome": _outcome_view(row),
            "attachments": _attachment_list(row),
            # What the assistant did during this message's turn, as counts; ``None``
            # for a message with no trace, and always with the trace switch off.
            "trace": _trace_view(row) if self.features["trace"] else None,
        }


def _outcome_view(row: sqlite3.Row) -> dict:
    """The stored outcome of a run that ended without a reply, or empty words."""
    try:
        return {"reason": str(row["outcome_reason"] or ""),
                "effects": str(row["outcome_effects"] or "")}
    except (IndexError, KeyError):
        return {"reason": "", "effects": ""}


def _trace_summary(row) -> dict:
    """A message's stored trace summary; a row without one starts an empty summary."""
    try:
        held = json.loads(row["trace"] or "{}") if row is not None else {}
    except (IndexError, KeyError, ValueError, TypeError):
        held = {}
    return held if isinstance(held, dict) else {}


def _trace_view(row: sqlite3.Row):
    summary = _trace_summary(row)
    return summary or None


def _attachment_list(row: sqlite3.Row) -> list:
    """A message's attachment descriptions; a row from before schema 3 has none."""
    try:
        held = json.loads(row["attachments"] or "[]")
    except (IndexError, KeyError, ValueError, TypeError):
        return []
    return held if isinstance(held, list) else []


class Producers:
    """The bearer tokens producers may post with, read from one small JSON file.

    The file is read on every call, so adding or removing a producer needs no restart,
    and only the sha256 of each token is stored anywhere. A missing, unreadable or
    malformed file means no producer can post: an absent file is not a file of no
    tokens, it is no producer at all.
    """

    def __init__(self, path) -> None:
        self.path = Path(path)

    def entries(self) -> dict[str, str]:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except OSError:
            return {}
        try:
            data = json.loads(raw)
        except ValueError:
            return {}
        if not isinstance(data, dict):
            return {}
        out: dict[str, str] = {}
        for name, entry in data.items():
            if (not _match(PRODUCER_NAME, name) or name in RESERVED_AUTHORS
                    or not isinstance(entry, dict)):
                continue
            digest = entry.get("sha256")
            if isinstance(digest, str) and re.fullmatch(PRODUCER_DIGEST, digest):
                out[name] = digest
        return out

    def authenticate(self, token) -> str:
        """The producer name behind one bearer token, or a 401 with nothing disclosed."""
        refusal = ChatError(401, "producer_token_required", "a producer token is required")
        if not isinstance(token, str) or not token or len(token) > 512:
            raise refusal
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        found = ""
        for name, expected in self.entries().items():
            if hmac.compare_digest(expected, digest):
                found = name
        if not found:
            raise refusal
        return found


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Follow nothing: the relay answers this conversation and no other path."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


def _bounded_json(read, limit: int = 65536) -> dict:
    raw = read(limit + 1)
    if len(raw) > limit:
        return {}
    try:
        loaded = json.loads(raw or b"{}")
    except (ValueError, UnicodeDecodeError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _tool_record(body: dict) -> bool | None:
    """Whether a run's status record says a tool ran before the run ended.

    ``True`` a tool ran, ``False`` the record says none did, ``None`` the record offers
    nothing either way. Only what the payload itself carries is read: the agent harness
    names the last thing that happened in ``last_event`` (``tool.started`` and
    ``tool.completed`` while a tool runs), and a harness that counts tools sends a list
    or a count. An absent record is never read as "nothing ran", because a shutdown
    overwrites ``last_event`` with ``run.interrupted`` and the tools it ran are then not
    in the answer at all.
    """
    for name in ("tool_calls", "tools"):
        value = body.get(name)
        if isinstance(value, list):
            return bool(value)
        if isinstance(value, int) and not isinstance(value, bool):
            return value > 0
    count = body.get("tool_count")
    if isinstance(count, int) and not isinstance(count, bool):
        return count > 0
    event = body.get("last_event")
    if isinstance(event, str) and event.startswith("tool."):
        return True
    return None


def _run_reason(body: dict, status: str) -> str:
    """Why the harness ended a run, in its own words, with the status as the fallback."""
    error = body.get("error")
    if isinstance(error, str) and error.strip():
        return f"The run ended as {status}: {error.strip()[:400]}"
    return f"The run ended as {status}"


def _effects(body: dict) -> str:
    """What the run's own record says about the actions it took, as one stored word."""
    ran = _tool_record(body)
    if ran is None:
        return EFFECTS_UNKNOWN
    return EFFECTS_RAN if ran else EFFECTS_NONE


def _run_outcome(body: dict, status: str) -> tuple[str, str, str]:
    """A run that ended without a reply, as (the status shown, effects, detail).

    Two facts are decided here and stored apart. The harness's terminal word is WHY the
    run ended; the record's tool evidence is WHAT is known about its effects. Only
    ``EFFECTS_NONE``, positive evidence that no tool ran, may end the turn as
    ``interrupted`` ("nothing was applied"). A recorded tool invocation and a record that
    says nothing both end it as ``unknown``, which is what makes the page ask before
    repeating work that may already have happened.
    """
    effects = _effects(body)
    owner_status = "interrupted" if effects == EFFECTS_NONE else "unknown"
    detail = _run_reason(body, status)
    if effects == EFFECTS_RAN:
        detail += "; the run's record shows a tool ran"
    elif effects == EFFECTS_UNKNOWN:
        detail += "; the run's record does not say what it did"
    return owner_status, effects, detail


def _pending_approval(body: dict):
    """The approval a run is waiting on, from either shape the assistant's API publishes.

    One shape: the status carries ``pending_controls``, a list whose approval entry has
    ``prompt_id``, ``execution_generation``, ``command``, ``description`` and ``choices``.
    The API's other path publishes one ``approval`` object with ``request_id``. ``None``
    when neither names a request.
    """
    controls = body.get("pending_controls")
    if isinstance(controls, list):
        for control in controls:
            if isinstance(control, dict) and control.get("kind") == "approval":
                return control
    held = body.get("approval")
    return held if isinstance(held, dict) else None


#: What identifies one displayed approval offer: the run, the message, the request, the
#: execution generation, and what the operator is being asked to review.
OFFER_FIELDS = ("message_id", "run_id", "request_id", "generation", "command",
                "description", "choices")


def _same_offer(left: dict, right: dict) -> bool:
    """True when two polls describe the SAME offer for the operator to answer."""
    return all(left.get(field) == right.get(field) for field in OFFER_FIELDS)


def _answer_identity(body: dict) -> dict:
    """The offer an answer names, when the page names one.

    A page that carries the run, the message, the request and the generation it displayed
    and sends them back can be refused HERE, before anything reaches the assistant, when
    the offer changed under it. An older page that names only the request is answered
    against the offer the server holds, which is all the server can know about it.
    """
    named: dict = {}
    for field, pattern in (("message_id", MESSAGE_ID), ("run_id", RUN_ID)):
        value = body.get(field)
        if value is None:
            continue
        if not _match(pattern, value):
            raise ChatError(400, "invalid_fields",
                            f"{field} must be the one this offer names", field=field)
        named[field] = value
    if "generation" in body:
        generation = body.get("generation")
        if generation is not None and type(generation) is not int:
            raise ChatError(400, "invalid_fields",
                            "generation is the whole number the agent harness published",
                            field="generation")
        named["generation"] = generation
    return named


def _names_offer(held: dict, named: dict) -> bool:
    """True when every part of the offer an answer names matches the one held."""
    for field in ("message_id", "run_id", "generation"):
        if field in named and named[field] != held.get(field):
            return False
    return True


def _unfamiliar(turn: dict) -> float:
    """When this engine first saw an unfamiliar run status, or ``0.0`` for none."""
    value = turn["unfamiliar_since"]
    return float(value) if value is not None else 0.0


class Relay:
    """The relay operations chat needs, and nothing else.

    The relay sits in the assistant's network namespace and lists its own routes (see
    ``relay.py``): submit a run, read it, answer one approval, stop it, and, behind its two
    switches, read what a run did and add one text to a working run. This client speaks
    those and no other path. The token is read from its file on every call (rotation needs
    no restart) and never leaves this process.
    """

    def __init__(self, base: str, token_file, *, timeout: float = 30.0) -> None:
        self.base = base.rstrip("/")
        self.token_file = Path(token_file)
        self.timeout = float(timeout)
        opener = urllib.request.OpenerDirector()
        opener.add_handler(urllib.request.HTTPHandler())
        opener.add_handler(urllib.request.HTTPSHandler())
        opener.add_handler(_NoRedirect())
        opener.add_handler(urllib.request.HTTPErrorProcessor())
        opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
        self._opener = opener

    def token(self) -> str:
        try:
            value = self.token_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise RuntimeError(
                f"cannot read the relay token file {self.token_file}: {exc.strerror}") from None
        if not value:
            raise RuntimeError(f"the relay token in {self.token_file} is empty")
        return value

    def submit(self, key: str, text: str, session_id: str = "", images=None,
               instructions: str = "") -> RelayAnswer:
        payload = {"input": text}
        if session_id:
            payload["session_id"] = session_id
        if images:
            payload["images"] = list(images)
        if instructions:
            # the operator's requirements for this turn. Absent when it has none, so
            # a message without requirements is byte for byte the request it always was.
            payload["instructions"] = instructions
        return self._call("POST", "/v1/runs", payload, {"Idempotency-Key": key})

    def poll(self, run_id: str) -> RelayAnswer:
        return self._call("GET", "/v1/runs/" + run_id)

    def approve(self, run_id: str, request_id: str, choice: str,
                generation: int | None = None) -> RelayAnswer:
        """Answer ONE approval prompt of a run: one of the assistant's four answers, with
        the request id and the execution generation of the offer that was shown."""
        payload = {"choice": choice, "request_id": request_id}
        if generation is not None:
            payload["execution_generation"] = int(generation)
        return self._call("POST", "/v1/runs/" + run_id + "/approval", payload)

    def stop_run(self, run_id: str) -> RelayAnswer:
        return self._call("POST", "/v1/runs/" + run_id + "/stop", {})

    def events(self, run_id: str, after: int = -1) -> RelayAnswer:
        """One page of what a run has done after event ``after``. The page is
        larger than any other answer of the relay, so it has its own bound."""
        return self._call("GET", f"/v1/runs/{run_id}/events?after={int(after)}",
                          limit=400_000)

    def steer(self, run_id: str, text: str, timeout: float | None = None) -> RelayAnswer:
        """Add one text to one working run, with a short wait of its own."""
        return self._call("POST", "/v1/runs/" + run_id + "/steer", {"input": text},
                          timeout=STEER_TIMEOUT_S if timeout is None else timeout)

    def health(self, timeout: float = 5.0) -> RelayAnswer:
        """The relay's own ``GET /health``: is the assistant there, without sending it
        anything.

        A short timeout of its own, because the engine asks between turns and must not
        hold a waiting message behind a relay that does not answer."""
        return self._call("GET", "/health", timeout=timeout)

    def _call(self, method: str, path: str, payload=None, extra=None, *,
              timeout: float | None = None, limit: int = 65536) -> RelayAnswer:
        wait = self.timeout if timeout is None else float(timeout)
        try:
            token = self.token()
        except RuntimeError as broken:
            # A token file this process cannot read is a local fault, not an answer from
            # the assistant: the request never left this container, so the turn is reported
            # as one the assistant never took rather than frozen mid-conversation.
            return RelayAnswer(0, {}, "local", str(broken)[:200])
        headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
        headers.update(extra or {})
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base + path, data=data, method=method,
                                         headers=headers)
        try:
            with self._opener.open(request, timeout=wait) as response:
                return RelayAnswer(int(response.status),
                                   _bounded_json(response.read, limit))
        except urllib.error.HTTPError as exc:
            try:
                body = _bounded_json(exc.read)
            except (OSError, http.client.HTTPException):
                body = {}
            return RelayAnswer(int(exc.code), body, "http", f"the relay answered {exc.code}")
        except urllib.error.URLError as exc:
            return self._unreachable(getattr(exc, "reason", None))
        except TimeoutError as exc:
            return RelayAnswer(0, {}, "timeout", f"no answer in {wait:.0f} s: {exc}")
        except (OSError, http.client.HTTPException) as exc:
            return self._unreachable(exc)

    def _unreachable(self, reason) -> RelayAnswer:
        if isinstance(reason, ConnectionRefusedError):
            return RelayAnswer(0, {}, "refused", "the relay refused the connection")
        if isinstance(reason, TimeoutError):
            return RelayAnswer(0, {}, "timeout", "the relay did not answer in time")
        text = str(reason or "the relay did not answer")
        return RelayAnswer(0, {}, "broken", text[:200])


class Engine:
    """One background thread: submit each turn, then poll it until the assistant is done.

    It works only on the OLDEST unfinished message of each thread, so a follow-up from a
    second device is submitted after the earlier turn ended and with the session that
    turn produced. A submit the relay did not take is retried with the SAME idempotency
    key, which is safe whether or not the first attempt reached the assistant; a poll that
    cannot reach the relay changes nothing and is tried again, and never ends a turn.

    The clock, the sleep and every interval are constructor arguments so tests do not
    wait real minutes, and so the whole turn machine can be stepped deterministically.
    """

    def __init__(self, store: Chat, relay: Relay, *, now=time.time,
                 retry_delays=RETRY_DELAYS, poll_fast_s: float = POLL_FAST_S,
                 poll_slow_s: float = POLL_SLOW_S,
                 poll_fast_window_s: float = POLL_FAST_WINDOW_S,
                 unfamiliar_wait_s: float = UNFAMILIAR_WAIT_S,
                 idle_sleep_s: float = 0.5, on_error=None,
                 health_every_s: float = 0.0, instructions=None) -> None:
        self.store = store
        self.relay = relay
        self._decision_lock = threading.Lock()
        #: a callable answering the operator's requirements as one text ("" for
        #: none), asked once per turn and remembered for its retries, because a retry reuses
        #: the turn's idempotency key and must carry the same request. The memory is this
        #: process's: a retry after an app restart asks again.
        self._instructions = instructions
        self._turn_instructions: dict[str, str] = {}
        self._now = now
        self.retry_delays = tuple(retry_delays)
        self.poll_fast_s = float(poll_fast_s)
        self.poll_slow_s = float(poll_slow_s)
        self.poll_fast_window_s = float(poll_fast_window_s)
        self.unfamiliar_wait_s = float(unfamiliar_wait_s)
        self.idle_sleep_s = float(idle_sleep_s)
        self._on_error = on_error
        # 0 is off (the tests step the engine by hand); the app asks once a minute.
        self.health_every_s = float(health_every_s)
        self._health_at: float | None = None
        self._park = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    # ── lifecycle ──────────────────────────────────────────────────────────────

    def start(self) -> None:
        """Start the one background thread. Starting twice starts nothing new."""
        if self._thread is not None and self._thread.is_alive():
            return
        # An addition that was being handed over when this app last stopped is no longer
        # "being handed over": say that its outcome is not known.
        self.store.steer_recover()
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="console-chat-engine",
                                        daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Ask the thread to finish and wait for it. Safe when it was never started."""
        self._stop.set()
        self._park.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout)

    def wake(self) -> None:
        """Interrupt the idle sleep, so a new message is picked up at once."""
        self._park.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.step()
            except Exception as exc:  # noqa: BLE001 - one bad tick must not stop the rail
                if self._on_error is not None:
                    try:
                        self._on_error(exc)
                    except Exception:  # noqa: BLE001
                        pass
            if self._stop.is_set():
                break
            try:
                self.probe()
            except Exception:  # noqa: BLE001 - a failed question is not a failed rail
                pass
            self._park.wait(self.idle_sleep_s)
            self._park.clear()

    def probe(self, force: bool = False) -> str | None:
        """Ask the relay whether the assistant is there, at most once per
        ``health_every_s``.

        The state the operator sees is otherwise learnt only from a message being sent, so
        a restart of the app would leave Chat saying the assistant's state is unknown until
        the next message. Returns the word it recorded, or ``None`` when it did not ask.
        """
        if self.health_every_s <= 0 and not force:
            return None
        now = self.now()
        if not force and self._health_at is not None \
                and (now - self._health_at) < self.health_every_s:
            return None
        self._health_at = now
        answer = self.relay.health()
        if answer.status == 200:
            said = answer.body.get("assistant")
            word = RELAY_OK if said in (None, "ok") else RELAY_UNREACHABLE
        elif answer.status == 0 or answer.status >= 500:
            word = RELAY_UNREACHABLE
        else:
            word = RELAY_UNKNOWN
        self.store.note_relay(word)
        return word

    # ── the operator's two actions on a run that is going ──────────────────────

    def answer_approval(self, message_id: str, body) -> dict:
        # Serialize this Console's taps through acknowledgement, never a database
        # transaction across the network. The harness still arbitrates the offer.
        with self._decision_lock:
            return self._answer_approval(message_id, body)

    def _answer_approval(self, message_id: str, body) -> dict:
        """The operator's answer to the one request the assistant is waiting on.

        The answer may carry the run, the message, the request and the generation the page
        displayed, and all of them must match the offer the server holds: an answer to an
        offer that has been replaced is refused here, before it reaches the assistant, and
        the newer question stays on the screen.
        """
        identity = {"message_id", "run_id", "generation"}
        if not isinstance(body, dict) or not {"choice", "request_id"} <= set(body) \
                or not set(body) <= {"choice", "request_id"} | identity:
            raise ChatError(400, "invalid_fields", "send choice and request_id")
        choice = body.get("choice")
        if choice not in APPROVAL_CHOICES:
            raise ChatError(400, "invalid_choice", "choice is once, session, always or deny",
                            field="choice")
        request_id = body.get("request_id")
        if not isinstance(request_id, str) or not _match(APPROVAL_REQUEST_ID, request_id):
            raise ChatError(400, "invalid_fields", "name the request being answered",
                            field="request_id")
        named = _answer_identity(body)
        turn = self.store.open_turn(message_id)
        held = self.store.approval(turn["thread_id"])
        if not held or held["request_id"] != request_id \
                or held["message_id"] != message_id or not _names_offer(held, named):
            raise ChatError(409, "approval_not_pending",
                            f"{naming.display_name()} is no longer waiting on this request")
        if choice not in held["choices"]:
            raise ChatError(400, "invalid_choice",
                            f"{naming.display_name()} does not offer that answer for this request", field="choice")
        attempt = self.store.begin_decision(held, choice)
        answer = self.relay.approve(held["run_id"], held["request_id"], choice,
                                    held.get("generation"))
        self._note(answer)
        if answer.status == 200:
            self.store.confirm_decision(attempt)
            self.store.clear_approval(turn["thread_id"], held["message_id"],
                                      held["run_id"], held["request_id"],
                                      held.get("generation"))
            self.wake()
            return {"answered": True, "choice": choice, "request_id": request_id}
        if answer.status == 409:
            self.store.clear_approval(turn["thread_id"], held["message_id"],
                                      held["run_id"], held["request_id"],
                                      held.get("generation"))
            raise ChatError(409, "approval_not_pending",
                            f"{naming.display_name()} is no longer waiting on this request")
        raise ChatError(502 if answer.status else 503, "assistant_did_not_take_it",
                        (answer.detail or "the answer did not reach the assistant")[:200])

    def stop_turn(self, message_id: str) -> dict:
        """Ask the assistant to stop the run of one operator message. The poll then ends
        the turn."""
        turn = self.store.open_turn(message_id)
        answer = self.relay.stop_run(turn["run_id"])
        self._note(answer)
        if answer.status == 200:
            self.wake()
            return {"stopping": True}
        if answer.status in (404, 409):
            raise ChatError(409, "not_running", f"{naming.display_name()} is not working on this message now")
        raise ChatError(502 if answer.status else 503, "assistant_did_not_take_it",
                        (answer.detail or "the stop did not reach the assistant")[:200])

    def steer_turn(self, message_id: str, body) -> dict:
        """Add the operator's text to the turn of one message the assistant is working on.

        The text is stored first and the answer always carries that stored row, so the page
        shows what became of it in the transcript: ``added``, ``not_added`` with the reason,
        or ``unconfirmed``. It is sent to the exact run the turn named when it was stored,
        once; a replay of the same press sends nothing.
        """
        begun = self.store.steer_begin(message_id, body)
        steer = begun["message"]
        if begun["replayed"]:
            return {"message": steer, "replayed": True}
        answer = self.relay.steer(begun["run_id"], steer["text"])
        if answer.status == 200 and answer.body.get("accepted") is True:
            status, detail = "added", ""
        elif answer.status in (404, 409):
            status, detail = "not_added", STEER_REFUSED
        elif answer.status in NEVER_TAKEN_STATUSES or (
                answer.status == 0 and answer.kind in ("refused", "local")):
            status, detail = "not_added", STEER_NOT_REACHED
        elif 400 <= answer.status < 500:
            status, detail = "not_added", (
                f"The relay refused it ({answer.status}). Nothing was added.")
        else:
            status, detail = "unconfirmed", STEER_UNCONFIRMED
        if answer.status == 200 or answer.status == 0 or answer.status >= 500:
            self._note(answer)
        result = self.store.steer_result(steer["message_id"], status, detail)
        self.wake()
        return {"message": result["message"], "replayed": False}

    def _collect(self, turn: dict) -> None:
        """Read what the turn's run has published since the last read.

        Nothing here can end, delay or fail a turn: an unreadable page is tried again on the
        next tick from the same place, and the turn's status is decided by the status read
        alone.
        """
        if not self.store.features["trace"]:
            return
        after = int(turn["trace_seq"]) if turn["trace_seq"] is not None else -1
        for _ in range(TRACE_PAGES_PER_TICK):
            answer = self.relay.events(turn["run_id"], after)
            if answer.status != 200:
                return
            self.store.store_trace(turn["message_id"], turn["run_id"], answer.body)
            last = answer.body.get("last_seq")
            if answer.body.get("more") is not True or type(last) is not int or last <= after:
                return
            after = last

    # ── one tick ───────────────────────────────────────────────────────────────

    def now(self) -> float:
        return float(self._now())

    def step(self) -> None:
        """Advance every thread by at most one action on its oldest unfinished turn."""
        with self._lock:
            for turn in self.store.oldest_open_turns():
                if turn["state"] == TURN_PENDING:
                    self._submit(turn)
                else:
                    self._poll(turn)

    def _submit(self, turn: dict) -> None:
        now = self.now()
        if float(turn["next_attempt_at"] or 0) > now:
            return
        session = self.store.thread_session(turn["thread_id"])
        text, images = self.store.turn_payload(turn["message_id"], turn["text"])
        wanted = self._turn_instructions.get(turn["message_id"])
        if wanted is None:
            try:
                wanted = str(self._instructions() or "") if self._instructions else ""
            except Exception:  # noqa: BLE001 - a settings file that cannot be read sends none
                wanted = ""
            if len(self._turn_instructions) > 200:
                self._turn_instructions.clear()
            self._turn_instructions[turn["message_id"]] = wanted
        if wanted:
            answer = self.relay.submit(turn["idempotency_key"], text, session, images,
                                       instructions=wanted)
        else:
            answer = self.relay.submit(turn["idempotency_key"], text, session, images)
        self._note(answer)
        attempts = int(turn["attempts"]) + 1
        if answer.status == 202:
            run_id = answer.body.get("run_id")
            if not isinstance(run_id, str) or not _match(RUN_ID, run_id):
                # The assistant may have made a run this app cannot name, so nothing is
                # known about its effects: the honest word is unknown, never interrupted.
                self.store.turn_finished(
                    turn["message_id"], "unknown",
                    detail="the relay accepted the message without a run id",
                    attempts=attempts)
                return
            self.store.turn_accepted(turn["message_id"], run_id, attempts=attempts,
                                     poll_at=now + self.poll_fast_s)
            return
        if self._retryable(answer):
            never_taken = (turn["never_taken"] and
                           (answer.status in NEVER_TAKEN_STATUSES
                            or (answer.status == 0
                                and answer.kind in ("refused", "local"))))
            if attempts >= MAX_ATTEMPTS:
                self.store.turn_finished(
                    turn["message_id"],
                    "interrupted" if never_taken else "unknown",
                    detail=(answer.detail or answer.kind)[:600], attempts=attempts)
                return
            delay = self.retry_delays[min(attempts - 1, len(self.retry_delays) - 1)]
            self.store.turn_deferred(
                turn["message_id"], attempts=attempts, next_at=now + delay,
                last_error=(answer.detail or answer.kind), never_taken=never_taken)
            return
        # A refusal (400, 401, 404, 409, 413) is not retried: nothing changed at the
        # assistant.
        self.store.turn_finished(
            turn["message_id"], "interrupted",
            detail=f"the relay refused the message: {answer.status} "
                   f"{answer.detail}".strip(), attempts=attempts)

    def _poll(self, turn: dict) -> None:
        now = self.now()
        if float(turn["next_attempt_at"] or 0) > now:
            return
        answer = self.relay.poll(turn["run_id"])
        self._note(answer)
        if answer.status == 404:
            # The run is gone, and so is any approval it was holding: an offer left behind
            # here could be shown for ever and never answered.
            self.store.note_approval(turn["thread_id"], turn["message_id"], turn["run_id"], None)
            self.store.turn_finished(turn["message_id"], "unknown",
                                     detail="the agent harness no longer knows this run")
            return
        if answer.status == 0:
            self.store.turn_poll_later(turn["message_id"], attempts=int(turn["attempts"]),
                                       next_at=now + self._poll_delay(turn, now),
                                       last_error=answer.detail or answer.kind,
                                       unfamiliar_since=_unfamiliar(turn))
            return
        if answer.status != 200:
            # 502/503 while it restarts, or any other non-200: nothing changes and the poll
            # is tried again. A readable answer that is not 200 never ends a turn.
            self.store.turn_poll_later(turn["message_id"], attempts=int(turn["attempts"]),
                                       next_at=now + self._poll_delay(turn, now),
                                       last_error=answer.detail or f"answered {answer.status}",
                                       unfamiliar_since=_unfamiliar(turn))
            return
        body = answer.body
        status = body.get("status")
        status = status.strip() if isinstance(status, str) else ""
        # What the run did so far, read before its status is acted on: a run that has just
        # ended closed its event stream first, so this read is the one that reaches its end.
        try:
            self._collect(turn)
        except Exception as exc:  # noqa: BLE001 - the trace must never cost the turn
            if self._on_error is not None:
                self._on_error(exc)
        if status not in RUN_ONGOING:
            self.store.steer_unread(turn["run_id"], body.get("pending_steer"))
        if status == "completed":
            # The run is over, so nothing is waiting for an answer in it any more.
            self.store.note_approval(turn["thread_id"], turn["message_id"], turn["run_id"],
                                     None)
            self.store.turn_completed(turn["message_id"],
                                      body.get("output") or "",
                                      session_id=str(body.get("session_id") or ""))
            return
        if status in RUN_ONGOING:
            waiting = _pending_approval(body) if status == "waiting_for_approval" else None
            self.store.note_approval(turn["thread_id"], turn["message_id"], turn["run_id"],
                                     waiting)
            self.store.turn_poll_later(turn["message_id"], attempts=int(turn["attempts"]),
                                       next_at=now + (self.poll_fast_s if waiting
                                                      else self._poll_delay(turn, now)))
            return
        self.store.note_approval(turn["thread_id"], turn["message_id"], turn["run_id"], None)
        if status in RUN_ENDED_NOT_COMPLETED:
            self._end_terminal(turn, status, body)
            return
        if status == "interrupted":
            self._end_terminal(turn, status, body)
            return
        if status == "unknown":
            self.store.turn_finished(turn["message_id"], "unknown",
                                     detail=_run_reason(body, "unknown"))
            return
        self._poll_unfamiliar(turn, status, now)

    def _end_terminal(self, turn: dict, status: str, body: dict) -> None:
        """End a turn whose run ended without a reply, from the run's own record.

        Why the run ended and what is known about its effects are decided by
        ``_run_outcome`` and stored as two facts. The turn ends either way, so the next
        queued message is submitted; nothing here sends the message to the assistant again.
        """
        owner_status, effects, detail = _run_outcome(body, status)
        self.store.turn_finished(turn["message_id"], owner_status, detail=detail,
                                 reason=status, effects=effects)

    def _poll_unfamiliar(self, turn: dict, status: str, now: float) -> None:
        """A run status word this code does not know: wait, bounded, then end the turn.

        ``unknown`` is the honest word for it: the run may have finished or still be
        going, and this app cannot tell which. The turn ends after ``unfamiliar_wait_s``
        from when the word was first seen, stored on the turn so a restart of this app
        does not begin the wait again.
        """
        seen = _unfamiliar(turn)
        if seen <= 0:
            self.store.turn_poll_later(turn["message_id"], attempts=int(turn["attempts"]),
                                       next_at=now + self.poll_fast_s,
                                       unfamiliar_since=now)
            return
        if now - seen >= self.unfamiliar_wait_s:
            said = f"answered the status {status}" if status else "answered no status"
            self.store.turn_finished(
                turn["message_id"], "unknown",
                detail=(f"The run {said} for {int(self.unfamiliar_wait_s)} s, and "
                        "this app does not know that word, so whether the assistant acted on this "
                        "message is unknown"))
            return
        self.store.turn_poll_later(turn["message_id"], attempts=int(turn["attempts"]),
                                   next_at=now + self._poll_delay(turn, now),
                                   unfamiliar_since=seen)

    def _poll_delay(self, turn: dict, now: float) -> float:
        started = turn["poll_started"]
        if started is None or (now - float(started)) <= self.poll_fast_window_s:
            return self.poll_fast_s
        return self.poll_slow_s

    @staticmethod
    def _retryable(answer: RelayAnswer) -> bool:
        if answer.status == 0:
            return True
        return answer.status >= 500

    def _note(self, answer: RelayAnswer) -> None:
        """Record what this call saw of the relay, as the assistant-state word the
        messages answer carries."""
        if answer.status in (200, 202):
            self.store.note_relay(RELAY_OK)
        elif answer.status == 0 or answer.status >= 500:
            self.store.note_relay(RELAY_UNREACHABLE)
        else:
            self.store.note_relay(RELAY_UNKNOWN)
