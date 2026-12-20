"""The console's inbox: the "Needs you" and "Running" views.

Two questions the signed-in operator asks from a phone, answered from one store:

* **Needs you** — the decisions that genuinely need a person: a blocking question an
  agent is waiting on, an optional one that could be answered later, and a pointer to a
  service approval (which is decided on that approval's own review screen, never here).
  One item is one request, and answering it is done once.
* **Running** — which jobs and workers are making progress, what part is waiting, and
  where the result landed, with the last evidenced contact time.

This module is the store and the rules only. It speaks no HTTP, holds no credential
and knows nothing about the browser: ``app.py`` authenticates the operator with the
existing native operator login and authenticates a run with its own run token, then
calls in here. Keeping the split this way is what lets the whole record be tested
against a temporary database without a socket.

## What is stored (SQLite, the console's existing /data volume)

``jobs`` (one row per thing a person would call a job), ``runs`` (a worker, with its
parent, host, launch mode, state and last contact), ``requests`` (a question or an
exact approval, with its terms and revision), ``answers`` (the one winning answer)
and ``deliveries`` (how far that answer has got). ``run_tokens`` holds the hashed
per-run credential, one job each, revocable.

``milestones`` holds each run's own progress events, append-only, in the order they
arrived: one row per event with its sequence, time, event and text, bounded to the
last ``MILESTONES_KEPT`` per run. The job's single "latest progress" field stays for
the clients that read it, but a sibling run's milestone never erases this run's,
which is what the Running tab reads. ``run_pins`` holds the operator's up to
``PIN_LIMIT`` pinned runs, server-side so both devices agree.

``activity`` and ``activity_stats`` hold the **live view** a launcher publishes while
a session runs: one row per step it reports, at most ``ACTIVITY_KEPT`` rows per run,
and the numbers the pane shows (elapsed, cost, turns, agent, model, effort, the two
limits). ``seq`` is the launcher's own counter, strictly increasing per run, and a
``seq`` already held is ignored so a retried request is harmless. The rows are
bounded and are deleted with their run by the foreign key, so there is no other
expiry: a run no longer listed by ``live_runs`` keeps its stored lines for the
Running tab and the watch control.

There is no expiry column and no time limit anywhere: an open request waits until it
is answered, withdrawn or superseded. A run with no contact for longer than
``stale_after_s`` is reported as stale (and as an unknown outcome when it never sent
a terminal event); a saved answer the original session never acknowledged is
reported as an unconfirmed delivery after ``unconfirmed_after_s``. Both are derived
from the stored times, so a clock that disagrees with reality makes the page say
"since <time>" rather than pretending either state is fine.

## Answering is one transaction

The winning answer and its delivery row are inserted together under one
``BEGIN IMMEDIATE`` transaction, with the request row marked answered in the same
commit. Two simultaneous answers therefore produce one winner and the loser reads
the winner back; a wrong revision is refused with the current terms; a superseded,
withdrawn or already-answered request returns its winning state and changes nothing.
Delivery then advances separately and visible: ``saved`` (the assistant stored it),
then ``received`` when the run acknowledges it, then ``resumed`` when that run
publishes a later progress event. A run that reports it could not take the answer
leaves ``dispatch_failed``, and a run that tries again after a failed hand-over
still reaches ``received``. Once a run's later progress event has shown the work
resumed, a failure report that arrives late changes nothing. A saved delivery still
unacknowledged after the configured period is shown as ``unconfirmed``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

#: Bumped only with a new entry in MIGRATIONS. Read from ``PRAGMA user_version``.
SCHEMA_VERSION = 3

JOB_ID = r"job_[0-9a-f]{16}"
RUN_ID = r"run_[0-9a-f]{16}"
REQUEST_ID = r"req_[0-9a-f]{16}"
ANSWER_ID = r"ans_[0-9a-f]{16}"
TOKEN_ID = r"tok_[0-9a-f]{16}"
PROVIDER_ID = r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}"

AGENT_KINDS = ("claude", "codex", "pi", "assistant")
LAUNCH_MODES = ("session", "local", "ci", "container", "manual", "unknown")

#: The two states a run is doing something in. The live view calls both "running",
#: which is the only word the wire contract between the launcher and the console uses for
#: a session that has not ended.
ACTIVE_STATES = frozenset({"working", "waiting"})
LIVE_RUNNING = "running"

#: What a run can publish. "outcome unknown" is NOT one of these: it is derived for a
#: run that stopped making contact without a terminal event, so an agent cannot claim
#: uncertainty it has not measured.
EVENTS = {"progress": "working", "waiting": "waiting", "completed": "completed",
          "failed": "failed", "cancelled": "cancelled"}
TERMINAL_STATES = frozenset({"completed", "failed", "cancelled"})
RUN_STATES = frozenset({"working", "waiting"}) | TERMINAL_STATES

REQUEST_KINDS = ("question", "approval")

#: Per-field character ceilings. Everything the agent publishes crosses these before
#: it is stored, and the operator routes bound a body at the HTTP layer as well.
LIMITS = {
    "title": 200,
    "host": 120,
    "session": 200,
    "card": 500,
    "pr": 500,
    "label": 80,
    "text": 4000,
    "response": 64,
    "reason": 1000,
    "blocked": 600,
    "continues": 600,
    "progress": 500,
    "run_title": 200,
    "provider_request_id": 64,
    "idempotency_key": 64,
    "answered_by": 128,
}
MAX_ALLOWED_RESPONSES = 8

#: The live view: what a launcher may report while a session runs, and the bounds the
#: wire contract fixes. A step is one line with a time, a kind and its text; ``text`` is
#: already masked by the launcher and is stored and rendered as text, never as markup.
ACTIVITY_KINDS = ("say", "command", "edit", "read", "tool", "result", "note")
ACTIVITY_TEXT = 400
ACTIVITY_MAX_LINES = 50
#: The newest lines kept per run. There is no other bound and no pruning job: this is
#: what makes the live record bounded.
ACTIVITY_KEPT = 300
#: Lines that arrive after a run published a terminal event are still taken for this
#: long (the last ones arrive after ``completed``), then refused with 409.
ACTIVITY_GRACE_S = 60.0
#: How long a run that has ended stays in the live list, so the pane can show its
#: outcome before it closes.
ACTIVITY_WINDOW_S = 120.0
#: The numbers the pane shows. Every one is optional, and a published ``stats`` object
#: replaces the stored one; a field this list does not name is not stored.
ACTIVITY_STATS_FIELDS = ("elapsed_s", "cost_usd", "turns", "agent", "model", "effort",
                         "budget_usd", "minutes", "deadline")
ACTIVITY_STATS_NUMBERS = ("elapsed_s", "cost_usd", "budget_usd", "minutes")
ACTIVITY_STATS_TEXT = {"agent": 32, "model": 64, "effort": 16}

#: Each run's own progress events. Every ``run_event`` appends one;
#: the newest ``MILESTONES_KEPT`` are kept per run, and a retried request stores nothing a
#: second time. A repeat is recognised by the idempotency key the client sent, or by the
#: client's own time for the event, or (with neither, which is what the launcher sends)
#: by the same event and text arriving again inside ``MILESTONE_RETRY_WINDOW_S``: a retry
#: arrives in seconds, a genuinely repeated step minutes later is kept.
MILESTONES_KEPT = 200
MILESTONE_RETRY_WINDOW_S = 10.0
#: How many of a run's own milestones the Running card carries. Expanding a run reads the
#: rest from its own route, so no page and no card carries an unbounded list.
MILESTONES_CARD = 20

#: The Running tab. Every job with a run that is not finished is listed in full, however
#: long it has been quiet; the bound exists only so a runaway registration cannot make the
#: page unreadable, and when it is reached the answer says how many active jobs there are
#: instead of presenting the head as the whole list.
RUNNING_ACTIVE_MAX = 200
#: Finished history is a separate, newest-first page with a cursor: work that ended is
#: still reachable without pushing a quiet live job off the screen.
RUNNING_FINISHED_PAGE = 25
#: The operator may pin two runs. A third pin replaces the one pinned longest ago, and the
#: answer says which one it replaced.
PIN_LIMIT = 2

#: Operator-facing delivery wording. These are the five states the console keeps
#: separate and visible; ``unconfirmed`` is derived, the other four are stored.
DELIVERY_LABELS = {
    "saved": "saved by the console",
    "received": "received by the original session",
    "resumed": "work resumed",
    "dispatch_failed": "dispatch failed",
    "unconfirmed": "delivery unconfirmed",
}

#: The delivery states each acknowledgement may still move. A run's own report that it
#: did not take the answer is the authority on whether it was received, so ``received``
#: can still become ``dispatch_failed``; a later attempt that succeeds moves a failed
#: hand-over back to ``received``. ``resumed`` is past both: the run has shown work on
#: the answer since, so a failure report that arrives late is stale and moves nothing.
ACK_MOVES = {"received": ("saved", "dispatch_failed"), "failed": ("saved", "received")}

#: The two places static/index.html carries a marker. With the switch on, app.py
#: replaces each marker with the markup below; with it off, the markers stay comments
#: and the page a browser receives is byte for byte the page in the repo.
HEAD_MARKER = "<!-- LO_CONSOLE_INBOX_HEAD -->"
TABS_MARKER = "<!-- LO_CONSOLE_INBOX_TABS -->"
HEAD_MARKUP = ('<link rel="stylesheet" href="/inbox.css" />\n'
               '  <script src="/inbox.js" defer></script>')
TABS_MARKUP = ("""<div class="inbox-shell" id="inbox-shell" hidden>
    <nav class="inbox-tabs" role="tablist" aria-label="Console views">
      <button class="inbox-tab" type="button" role="tab" data-inbox-view="terminals" """
          """aria-selected="false">Terminals</button>
      <button class="inbox-tab" type="button" role="tab" data-inbox-view="needs" """
          """aria-selected="true">Needs you<span class="inbox-count" id="inbox-count" hidden></span></button>
      <button class="inbox-tab" type="button" role="tab" data-inbox-view="running" """
          """aria-selected="false">Running<span class="inbox-count inbox-count-running" """
          """id="inbox-running-count" hidden></span></button>
      <button class="inbox-tab" type="button" role="tab" data-inbox-view="usage" aria-selected="false">Usage</button>
      <button class="inbox-tab" type="button" role="tab" data-inbox-view="push" aria-selected="false">Settings</button>
    </nav>
    <div class="inbox-view" id="inbox-view-needs">
      <div class="card" id="inbox-signin" hidden>
        <h2>Sign in</h2>
        <p class="muted">The inbox and the approval review use the same operator """
            """account. Signing in here also covers the approval review on this """
            """device, and the container checks the login again on every answer.</p>
        <form id="inbox-login">
          <label>Username <input id="inbox-username" autocomplete="username" required /></label>
          <label>Password <input id="inbox-password" type="password" autocomplete="current-password" required /></label>
          <button class="inbox-primary" type="submit">Sign in</button>
          <p class="muted" id="inbox-signin-error" role="status"></p>
        </form>
      </div>
      <div class="card">
        <h2>Needs you</h2>
        <p class="muted" id="inbox-needs-state" role="status">Reading the inbox…</p>
        <div id="inbox-needs-list"></div>
        <button class="inbox-secondary" id="inbox-refresh" type="button">Check again</button>
        <button class="inbox-secondary" id="inbox-signout" type="button" hidden>Sign out</button>
      </div>
    </div>
    <div class="inbox-view" id="inbox-view-running" hidden>
      <div class="card">
        <h2>Running</h2>
        <p class="muted" id="inbox-running-state" role="status">Reading the running jobs…</p>
        <div id="inbox-running-list"></div>
        <button class="inbox-secondary" id="inbox-running-refresh" type="button">Check again</button>
      </div>
    </div>
    <div class="inbox-view" id="inbox-view-terminals" hidden>
      <div class="card">
        <h2>Terminals</h2>
        <p class="muted" id="inbox-term-state" role="status">Reading the terminals…</p>
        <div id="inbox-term-list-view">
          <form class="inbox-term-new" id="inbox-term-new" autocomplete="off">
            <label class="inbox-term-field">On
              <select id="inbox-term-dest"></select>
            </label>
            <label class="inbox-term-field">Start
              <select id="inbox-term-start">
                <option value="shell">a shell</option>
              </select>
            </label>
            <label class="inbox-term-field inbox-term-name">Name
              <input id="inbox-term-name" type="text" inputmode="url" autocapitalize="none" """
                  """autocorrect="off" spellcheck="false" maxlength="31" placeholder="for example: fixes">
            </label>
            <button class="inbox-primary" id="inbox-term-create" type="submit">New terminal</button>
          </form>
          <div id="inbox-term-list" class="inbox-term-list"></div>
          <button class="inbox-secondary" id="inbox-term-refresh" type="button">Check again</button>
        </div>
        <div id="inbox-term-open" class="inbox-term-open" hidden>
          <div class="inbox-term-bar">
            <button class="inbox-secondary" id="inbox-term-back" type="button" """
                """aria-label="All terminals">&#8249; All</button>
            <strong id="inbox-term-title"></strong>
            <select class="inbox-term-side-pick" id="inbox-term-side-pick" """
                """aria-label="Show a second terminal beside this one" hidden></select>
            <button class="inbox-secondary" id="inbox-term-keys-toggle" type="button" """
                """aria-expanded="true" aria-controls="inbox-term-keys">Keys</button>
            <button class="inbox-secondary" id="inbox-term-reconnect" type="button">Reconnect</button>
          </div>
          <div class="inbox-term-keys" id="inbox-term-keys" role="group" aria-label="Keys """
              """a phone keyboard does not have, scrolling, text size and pasting an image"></div>
          <input id="inbox-term-file" type="file" accept="image/png,image/jpeg,image/gif,image/webp" hidden>
          <div class="inbox-term-panes" id="inbox-term-panes">
            <div class="inbox-term-pane">
              <div class="inbox-term-pane-bar"><strong id="inbox-term-pane-title"></strong></div>
              <iframe id="inbox-term-frame" class="inbox-term-frame" title="Terminal" """
                  """allow="clipboard-read; clipboard-write"></iframe>
            </div>
            <div class="inbox-term-pane inbox-term-pane-side" id="inbox-term-side" hidden>
              <div class="inbox-term-pane-bar">
                <strong id="inbox-term-side-title"></strong>
                <button class="inbox-secondary" id="inbox-term-side-swap" type="button" """
                    """title="Make this the main terminal: the keys and Image act on it">Swap</button>
                <button class="inbox-secondary" id="inbox-term-side-close" type="button">Close</button>
              </div>
              <iframe id="inbox-term-frame-side" class="inbox-term-frame" title="Second terminal" """
                  """allow="clipboard-read; clipboard-write"></iframe>
            </div>
          </div>
        </div>
      </div>
    </div>
    <div class="inbox-view" id="inbox-view-usage" hidden>
      <div class="card">
        <h2>Usage</h2>
        <p class="muted" id="inbox-usage-state" role="status">Reading the usage…</p>
        <div id="inbox-usage-plans" class="inbox-usage-plans"></div>
        <div id="inbox-usage-compare"></div>
        <button class="inbox-secondary" id="inbox-usage-refresh" type="button">Check again</button>
      </div>
    </div>
    <div class="inbox-view" id="inbox-view-push" hidden>
      <div class="card">
        <h2>Assistant name</h2>
        <p class="muted">This changes only what the assistant is called. Conversations, """
            """history and pending decisions stay as they are.</p>
        <label class="inbox-settings-label">Name <input id="inbox-settings-name" """
            """type="text" maxlength="40" autocomplete="off" /></label>
        <button class="inbox-primary" id="inbox-settings-name-save" type="button">Save name</button>
        <p class="muted" id="inbox-settings-name-state" role="status"></p>
      </div>
      <div class="card">
        <h2>Signed-in devices</h2>
        <p class="muted" id="inbox-settings-stays">A device stays signed in until it lapses or is signed out.</p>
        <p class="muted" id="inbox-settings-devices-state" role="status">Reading the signed-in devices…</p>
        <div id="inbox-settings-devices"></div>
        <button class="inbox-secondary" id="inbox-settings-devices-refresh" type="button">Check again</button>
      </div>
    </div>
  </div>""")


def inject_index(html: str) -> str:
    """The console shell with the two inbox tabs, or ``ValueError`` if it cannot be.

    Raising rather than serving the page without its tabs is deliberate: a switch that
    says "enabled" and a page that has no inbox is a lie the operator cannot see through.

    The injected block ships ``hidden`` and ``static/inbox.js`` reveals it, so an
    installed copy of the page that a service worker holds while the switch is off shows
    no tabs: the script that would reveal them answers 404, and the page stays the page it
    looks like.
    """
    for marker in (HEAD_MARKER, TABS_MARKER):
        if marker not in html:
            raise ValueError(f"static/index.html lost its {marker} marker")
    return (html.replace(HEAD_MARKER, HEAD_MARKUP, 1)
                .replace(TABS_MARKER, TABS_MARKUP, 1))


MIGRATIONS = (
    (1, (
        """CREATE TABLE IF NOT EXISTS jobs (
               job_id        TEXT PRIMARY KEY,
               title         TEXT NOT NULL,
               host          TEXT NOT NULL DEFAULT '',
               session       TEXT NOT NULL DEFAULT '',
               card          TEXT NOT NULL DEFAULT '',
               pr            TEXT NOT NULL DEFAULT '',
               created       REAL NOT NULL,
               progress_text TEXT NOT NULL DEFAULT '',
               progress_at   REAL
           )""",
        """CREATE TABLE IF NOT EXISTS run_tokens (
               token_id    TEXT PRIMARY KEY,
               job_id      TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
               secret_hash TEXT NOT NULL,
               label       TEXT NOT NULL DEFAULT '',
               created     REAL NOT NULL,
               revoked_at  REAL
           )""",
        """CREATE TABLE IF NOT EXISTS runs (
               run_id          TEXT PRIMARY KEY,
               job_id          TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
               parent_run_id   TEXT REFERENCES runs(run_id) ON DELETE SET NULL,
               title           TEXT NOT NULL DEFAULT '',
               agent_kind      TEXT NOT NULL,
               host            TEXT NOT NULL DEFAULT '',
               launch_mode     TEXT NOT NULL DEFAULT 'unknown',
               state           TEXT NOT NULL DEFAULT 'working',
               accepts_answers INTEGER NOT NULL DEFAULT 1,
               last_contact    REAL NOT NULL,
               state_at        REAL NOT NULL,
               created         REAL NOT NULL
           )""",
        "CREATE INDEX IF NOT EXISTS runs_by_job ON runs(job_id, created)",
        """CREATE TABLE IF NOT EXISTS requests (
               request_id            TEXT PRIMARY KEY,
               run_id                TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
               provider_request_id   TEXT NOT NULL DEFAULT '',
               kind                  TEXT NOT NULL,
               text                  TEXT NOT NULL,
               allowed_responses     TEXT NOT NULL,
               recommendation        TEXT NOT NULL DEFAULT '',
               recommendation_reason TEXT NOT NULL DEFAULT '',
               blocked               TEXT NOT NULL DEFAULT '',
               continues             TEXT NOT NULL DEFAULT '',
               blocking              INTEGER NOT NULL DEFAULT 1,
               revision              INTEGER NOT NULL DEFAULT 1,
               state                 TEXT NOT NULL DEFAULT 'open',
               created               REAL NOT NULL,
               closed_at             REAL,
               answered_at           REAL,
               superseded_by         TEXT
           )""",
        "CREATE INDEX IF NOT EXISTS requests_open ON requests(state, blocking, created)",
        "CREATE INDEX IF NOT EXISTS requests_by_run ON requests(run_id, created)",
        """CREATE TABLE IF NOT EXISTS answers (
               seq             INTEGER PRIMARY KEY AUTOINCREMENT,
               answer_id       TEXT NOT NULL UNIQUE,
               request_id      TEXT NOT NULL UNIQUE REFERENCES requests(request_id) ON DELETE CASCADE,
               run_id          TEXT NOT NULL,
               revision        INTEGER NOT NULL,
               response        TEXT NOT NULL,
               idempotency_key TEXT NOT NULL,
               answered_by     TEXT NOT NULL DEFAULT '',
               answered_at     REAL NOT NULL
           )""",
        """CREATE TABLE IF NOT EXISTS deliveries (
               answer_id  TEXT PRIMARY KEY REFERENCES answers(answer_id) ON DELETE CASCADE,
               state      TEXT NOT NULL,
               detail     TEXT NOT NULL DEFAULT '',
               updated_at REAL NOT NULL
           )""",
    )),
    # 2: the live view of a session.
    # A database made by version 1 gains these two tables and keeps every row it had;
    # a run that never published activity has no row here and reads exactly as before.
    (2, (
        """CREATE TABLE IF NOT EXISTS activity (
               run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
               seq    INTEGER NOT NULL,
               at     REAL NOT NULL,
               kind   TEXT NOT NULL,
               text   TEXT NOT NULL,
               PRIMARY KEY (run_id, seq)
           )""",
        """CREATE TABLE IF NOT EXISTS activity_stats (
               run_id TEXT PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
               stats  TEXT NOT NULL,
               at     REAL NOT NULL
           )""",
    )),
    # 3: per-run milestones and pinned runs. A database made by
    # version 2 keeps every row it had and gains these two tables; a run that published
    # no event has no milestone and reads exactly as it did.
    (3, (
        """CREATE TABLE IF NOT EXISTS milestones (
               run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
               seq    INTEGER NOT NULL,
               at     REAL NOT NULL,
               event  TEXT NOT NULL,
               text   TEXT NOT NULL,
               key    TEXT NOT NULL DEFAULT '',
               PRIMARY KEY (run_id, seq)
           )""",
        "CREATE INDEX IF NOT EXISTS milestones_by_key ON milestones(run_id, key)",
        """CREATE TABLE IF NOT EXISTS run_pins (
               run_id    TEXT PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
               pinned_at REAL NOT NULL
           )""",
    )),
)


class InboxError(Exception):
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


def _text(value, field: str, *, limit: int, required: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise InboxError(400, "invalid_fields", f"{field} must be text", field=field)
    value = value.strip()
    if len(value) > limit:
        raise InboxError(400, "too_long", f"{field} is limited to {limit} characters",
                         field=field, limit=limit)
    if required and not value:
        raise InboxError(400, "invalid_fields", f"{field} is required", field=field)
    return value


def _flag(value, field: str, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    raise InboxError(400, "invalid_fields", f"{field} must be true or false", field=field)


def _link(value, field: str) -> str:
    """A card or pull-request link: http(s) only, because the page renders it as one."""
    link = _text(value, field, limit=LIMITS[field])
    if not link:
        return ""
    parsed = urlparse(link)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname
            or parsed.username or parsed.password):
        raise InboxError(400, "invalid_fields", f"{field} must be an http or https link",
                         field=field)
    return link


#: The one instant form the wire contract carries: ISO 8601 in UTC, the trailing ``Z``
#: its launcher writes. A fraction is allowed; an offset other than UTC is allowed too,
#: because both mean the same instant and refusing them would be pedantry.
_TIMESTAMP = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$")


def _timestamp(value, field: str) -> float:
    """One ISO 8601 instant as epoch seconds, or a 400 naming the field."""
    if not isinstance(value, str) or not _TIMESTAMP.match(value):
        raise InboxError(400, "invalid_fields",
                         f"{field} must be an ISO 8601 instant, for example "
                         "2026-11-20T20:31:02Z", field=field)
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        raise InboxError(400, "invalid_fields",
                         f"{field} must be an ISO 8601 instant, for example "
                         "2026-11-20T20:31:02Z", field=field) from None


def _iso(seconds: float) -> str:
    """Epoch seconds back out in the contract's form, in UTC: ``2026-01-09T12:00:00Z``."""
    return datetime.fromtimestamp(float(seconds), timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _activity_text(value) -> str:
    """One step's text: a single line, at most ``ACTIVITY_TEXT`` characters."""
    if not isinstance(value, str):
        raise InboxError(400, "invalid_fields", "text must be text", field="text")
    if "\n" in value or "\r" in value:
        raise InboxError(400, "invalid_fields",
                         "text must be a single line; the launcher flattens it",
                         field="text")
    value = value.strip()
    if len(value) > ACTIVITY_TEXT:
        raise InboxError(400, "too_long",
                         f"text is limited to {ACTIVITY_TEXT} characters",
                         field="text", limit=ACTIVITY_TEXT)
    return value


def _activity_line(value, index: int) -> dict:
    """One step of the live view: ``seq``, ``at``, ``kind`` and ``text``, and nothing else."""
    if not isinstance(value, dict):
        raise InboxError(400, "invalid_fields", f"lines[{index}] must be an object",
                         field="lines")
    extra = set(value) - {"seq", "at", "kind", "text"}
    if extra:
        raise InboxError(400, "invalid_fields",
                         f"lines[{index}] carries a field this route does not take: "
                         + ", ".join(sorted(extra)), field="lines")
    seq = value.get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        raise InboxError(400, "invalid_fields",
                         f"lines[{index}].seq must be a positive whole number",
                         field="seq")
    kind = _text(value.get("kind"), "kind", limit=16)
    if kind not in ACTIVITY_KINDS:
        raise InboxError(400, "invalid_fields",
                         "kind must be one of " + ", ".join(ACTIVITY_KINDS),
                         field="kind")
    return {"seq": seq, "at": _timestamp(value.get("at"), "at"), "kind": kind,
            "text": _activity_text(value.get("text"))}


def _stats(value) -> dict:
    """The published numbers, checked field by field and cut to the contract's names."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise InboxError(400, "invalid_fields", "stats must be a JSON object",
                         field="stats")
    out: dict = {}
    for name in ACTIVITY_STATS_FIELDS:
        item = value.get(name)
        if item is None:
            continue
        field = "stats." + name
        if name in ACTIVITY_STATS_NUMBERS:
            if isinstance(item, bool) or not isinstance(item, (int, float)):
                raise InboxError(400, "invalid_fields", f"{field} must be a number",
                                 field=field)
            number = float(item)
            if not math.isfinite(number) or number < 0:
                raise InboxError(400, "invalid_fields",
                                 f"{field} must be a number of zero or more", field=field)
            out[name] = number
        elif name == "turns":
            if not isinstance(item, int) or isinstance(item, bool) or item < 0:
                raise InboxError(400, "invalid_fields",
                                 f"{field} must be a whole number of zero or more",
                                 field=field)
            out[name] = int(item)
        elif name == "deadline":
            out[name] = _iso(_timestamp(item, field))
        else:
            out[name] = _text(item, field, limit=ACTIVITY_STATS_TEXT[name])
    return out


def _live_state(state: str) -> str:
    """The state word the live view uses: a run is either ``running`` or its outcome."""
    return LIVE_RUNNING if state in ACTIVE_STATES else state


#: A finished-history cursor: the ending's milliseconds and the job id of the last row of
#: the page the caller holds. It is read by the next page's own query, and anything else
#: is refused rather than guessed, so a cursor can never silently restart the history.
_FINISHED_CURSOR = re.compile(r"^[0-9]{1,18}\|" + JOB_ID + r"$")


def _finished_cursor(value) -> tuple[int, str] | None:
    """The cursor the last page returned as (millisecond ending, job id), or ``None``."""
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not _FINISHED_CURSOR.match(value):
        raise InboxError(400, "invalid_cursor",
                         "cursor must be the value the running list returned",
                         field="cursor")
    stamp, _, job_id = value.partition("|")
    return int(stamp), job_id


def _milestone_view(row: sqlite3.Row) -> dict:
    """One milestone as it is read back: ``at`` in the same epoch seconds as the rest."""
    return {"seq": int(row["seq"]), "at": float(row["at"]), "event": row["event"],
            "text": row["text"]}


def _responses(value) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_ALLOWED_RESPONSES:
        raise InboxError(400, "invalid_fields",
                         f"allowed_responses must list between 1 and {MAX_ALLOWED_RESPONSES} answers",
                         field="allowed_responses")
    out: list[str] = []
    for item in value:
        answer = _text(item, "allowed_responses", limit=LIMITS["response"], required=True)
        if answer in out:
            raise InboxError(400, "invalid_fields", "allowed_responses repeats an answer",
                             field="allowed_responses")
        out.append(answer)
    return out


class Inbox:
    """The inbox record, its rules and its cursors. One instance per process."""

    def __init__(self, path, *, now=time.time, stale_after_s: float = 1800,
                 unconfirmed_after_s: float = 600) -> None:
        self.path = Path(path)
        self._now = now
        self.stale_after_s = float(stale_after_s)
        self.unconfirmed_after_s = float(unconfirmed_after_s)
        self._schema_lock = threading.Lock()
        self._schema_ready = False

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

        ``PRAGMA user_version`` is the record of what has been applied, and each step
        runs inside one transaction, so a crash mid-migration leaves the version where
        it was rather than a half-created table. A database from a NEWER version of
        this module is refused instead of being read with a schema it does not have.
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
                        f"inbox database {self.path} is schema {version}, this code knows "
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
        racing answer is serialised behind this one rather than failing at COMMIT."""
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

    # ── tokens and jobs ────────────────────────────────────────────────────────

    def mint_token(self, *, title, host="", session="", card="", pr="", label="") -> dict:
        """Create a job and the run token scoped to it. The token is shown once."""
        job_title = _text(title, "title", limit=LIMITS["title"], required=True)
        job_host = _text(host, "host", limit=LIMITS["host"])
        job_session = _text(session, "session", limit=LIMITS["session"])
        job_card = _link(card, "card")
        job_pr = _link(pr, "pr")
        job_label = _text(label, "label", limit=LIMITS["label"])
        job_id = "job_" + secrets.token_hex(8)
        token_id = "tok_" + secrets.token_hex(8)
        secret = secrets.token_urlsafe(32)
        with self._write() as conn:
            conn.execute(
                "INSERT INTO jobs (job_id, title, host, session, card, pr, created)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (job_id, job_title, job_host, job_session, job_card, job_pr, self.now()))
            conn.execute(
                "INSERT INTO run_tokens (token_id, job_id, secret_hash, label, created)"
                " VALUES (?, ?, ?, ?, ?)",
                (token_id, job_id, self._digest(secret), job_label, self.now()))
            job = self._job(conn, job_id)
        return {"job_id": job_id, "token_id": token_id,
                "token": f"{token_id}.{secret}", "job": job}

    def revoke_token(self, token_id: str) -> dict:
        if not isinstance(token_id, str) or not _match(TOKEN_ID, token_id):
            raise InboxError(404, "no_such_token")
        with self._write() as conn:
            row = conn.execute("SELECT * FROM run_tokens WHERE token_id=?", (token_id,)).fetchone()
            if row is None:
                raise InboxError(404, "no_such_token")
            if row["revoked_at"] is None:
                conn.execute("UPDATE run_tokens SET revoked_at=? WHERE token_id=?",
                             (self.now(), token_id))
        return {"ok": True, "token_id": token_id, "revoked": True}

    @staticmethod
    def _digest(secret: str) -> str:
        return hashlib.sha256(secret.encode("utf-8")).hexdigest()

    def authenticate(self, token) -> str:
        """The job id a run token is scoped to, or ``InboxError(401)``.

        The token is ``<token_id>.<secret>``; only the sha256 of the secret is stored.
        A revoked token, a malformed one and an unknown one are the same refusal, and
        the comparison is constant time so the shape of a guess says nothing.
        """
        if not isinstance(token, str) or not token or len(token) > 200:
            raise InboxError(401, "run_token_required", "a run token is required")
        token_id, _, secret = token.partition(".")
        if not secret or not _match(TOKEN_ID, token_id):
            raise InboxError(401, "run_token_required", "a run token is required")
        with self._read() as conn:
            row = conn.execute("SELECT * FROM run_tokens WHERE token_id=?", (token_id,)).fetchone()
        if row is None or row["revoked_at"] is not None:
            raise InboxError(401, "run_token_required", "this run token is not usable")
        if not hmac.compare_digest(self._digest(secret), row["secret_hash"]):
            raise InboxError(401, "run_token_required", "this run token is not usable")
        return row["job_id"]

    # ── agent side ─────────────────────────────────────────────────────────────

    def register_run(self, job_id: str, body) -> dict:
        """Register a run for the token's own job. Re-registering the same id is a read."""
        if not isinstance(body, dict):
            raise InboxError(400, "invalid_fields", "a JSON object is required")
        agent_kind = _text(body.get("agent_kind"), "agent_kind", limit=16, required=True)
        if agent_kind not in AGENT_KINDS:
            raise InboxError(400, "invalid_fields",
                             "agent_kind must be one of " + ", ".join(AGENT_KINDS),
                             field="agent_kind")
        run_id = _text(body.get("run_id"), "run_id", limit=40)
        if run_id and not _match(RUN_ID, run_id):
            raise InboxError(400, "invalid_fields",
                             "run_id must look like run_ followed by 16 hex characters",
                             field="run_id")
        parent = _text(body.get("parent_run_id"), "parent_run_id", limit=40)
        if parent and not _match(RUN_ID, parent):
            raise InboxError(400, "invalid_fields",
                             "parent_run_id must look like run_ followed by 16 hex characters",
                             field="parent_run_id")
        run_title = _text(body.get("title"), "run_title", limit=LIMITS["run_title"])
        host = _text(body.get("host"), "host", limit=LIMITS["host"])
        launch_mode = _text(body.get("launch_mode"), "launch_mode", limit=16) or "unknown"
        if launch_mode not in LAUNCH_MODES:
            raise InboxError(400, "invalid_fields",
                             "launch_mode must be one of " + ", ".join(LAUNCH_MODES),
                             field="launch_mode")
        accepts = _flag(body.get("accepts_answers"), "accepts_answers", True)
        at = self.now()
        with self._write() as conn:
            if run_id:
                existing = conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
                if existing is not None:
                    if existing["job_id"] != job_id:
                        raise InboxError(403, "not_your_run",
                                         "this run belongs to another job")
                    return {"run": self._run(conn, existing, at=at), "created": False}
            else:
                run_id = "run_" + secrets.token_hex(8)
            if parent:
                parent_row = conn.execute("SELECT job_id FROM runs WHERE run_id=?",
                                          (parent,)).fetchone()
                if parent_row is None or parent_row["job_id"] != job_id:
                    raise InboxError(400, "invalid_fields",
                                     "parent_run_id must name a run of this job",
                                     field="parent_run_id")
            conn.execute(
                "INSERT INTO runs (run_id, job_id, parent_run_id, title, agent_kind, host,"
                " launch_mode, state, accepts_answers, last_contact, state_at, created)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 'working', ?, ?, ?, ?)",
                (run_id, job_id, parent or None, run_title, agent_kind, host, launch_mode,
                 1 if accepts else 0, at, at, at))
            row = conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
            return {"run": self._run(conn, row, at=at), "created": True}

    def run_event(self, job_id: str, run_id: str, body) -> dict:
        """Publish progress, a wait, or a terminal event for a run of this token's job.

        Every event is contact, so ``last_contact`` moves even for a waiting run, and every
        event is also stored as that run's OWN milestone, so one child's milestone never
        replaces its sibling's. The job's single "latest progress" field is still written,
        for the clients that read it.

        A retried request stores no second milestone: the client's idempotency key is used
        when it sends one, else the client's own time for the event, else the same event
        and text arriving again inside ``MILESTONE_RETRY_WINDOW_S``.

        A progress event after an acknowledged answer is what advances that delivery to
        "work resumed": the run has now evidenced it carried on.
        """
        if not _match(RUN_ID, run_id):
            raise InboxError(404, "no_such_run")
        if not isinstance(body, dict):
            raise InboxError(400, "invalid_fields", "a JSON object is required")
        event = _text(body.get("event"), "event", limit=16, required=True)
        if event not in EVENTS:
            raise InboxError(400, "invalid_fields",
                             "event must be one of " + ", ".join(EVENTS), field="event")
        text = _text(body.get("text"), "progress", limit=LIMITS["progress"])
        key = _text(body.get("idempotency_key"), "idempotency_key",
                    limit=LIMITS["idempotency_key"])
        client_at = None if body.get("at") is None else _timestamp(body.get("at"), "at")
        at = self.now()
        with self._write() as conn:
            row = self._owned_run(conn, job_id, run_id)
            if row["state"] in TERMINAL_STATES:
                raise InboxError(409, "run_finished",
                                 "this run already published a terminal event",
                                 state=row["state"])
            state = EVENTS[event]
            conn.execute(
                "UPDATE runs SET state=?, last_contact=?, state_at=?"
                " WHERE run_id=? AND job_id=?",
                (state, at, at, run_id, job_id))
            if text:
                conn.execute(
                    "UPDATE jobs SET progress_text=?, progress_at=? WHERE job_id=?",
                    (text, at, job_id))
            milestone = self._append_milestone(conn, run_id, event, text, at,
                                               key=key, client_at=client_at)
            if event == "progress":
                self._resume_deliveries(conn, run_id, at)
            row = conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
            return {"run": self._run(conn, row, at=at),
                    "job": self._job(conn, job_id), "milestone": milestone}

    def open_request(self, job_id: str, run_id: str, body) -> dict:
        """Open a request on a run of this token's job."""
        if not _match(RUN_ID, run_id):
            raise InboxError(404, "no_such_run")
        if not isinstance(body, dict):
            raise InboxError(400, "invalid_fields", "a JSON object is required")
        kind = _text(body.get("kind"), "kind", limit=16) or "question"
        if kind not in REQUEST_KINDS:
            raise InboxError(400, "invalid_fields",
                             "kind must be question or approval", field="kind")
        text = _text(body.get("text"), "text", limit=LIMITS["text"], required=True)
        allowed = _responses(body.get("allowed_responses"))
        recommendation = _text(body.get("recommendation"), "recommendation",
                               limit=LIMITS["response"])
        if recommendation and recommendation not in allowed:
            raise InboxError(400, "invalid_fields",
                             "recommendation must be one of allowed_responses",
                             field="recommendation")
        reason = _text(body.get("recommendation_reason"), "reason", limit=LIMITS["reason"])
        blocked = _text(body.get("blocked"), "blocked", limit=LIMITS["blocked"])
        continues = _text(body.get("continues"), "continues", limit=LIMITS["continues"])
        blocking = _flag(body.get("blocking"), "blocking", True)
        provider = _text(body.get("provider_request_id"), "provider_request_id",
                         limit=LIMITS["provider_request_id"])
        if provider and not _match(PROVIDER_ID, provider):
            raise InboxError(400, "invalid_fields",
                             "provider_request_id must be letters, digits, dot, colon, dash "
                             "or underscore", field="provider_request_id")
        now = self.now()
        request_id = "req_" + secrets.token_hex(8)
        with self._write() as conn:
            run = self._owned_run(conn, job_id, run_id)
            if not run["accepts_answers"]:
                raise InboxError(409, "run_does_not_accept_answers",
                                 "this run is view only and cannot open a request")
            conn.execute(
                "INSERT INTO requests (request_id, run_id, provider_request_id, kind, text,"
                " allowed_responses, recommendation, recommendation_reason, blocked,"
                " continues, blocking, revision, state, created)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'open', ?)",
                (request_id, run_id, provider, kind, text, json.dumps(allowed),
                 recommendation, reason, blocked, continues, 1 if blocking else 0, now))
            row = conn.execute("SELECT * FROM requests WHERE request_id=?",
                               (request_id,)).fetchone()
            return {"request": self._request_item(conn, row, at=now)}

    def withdraw_request(self, job_id: str, request_id: str) -> dict:
        """Withdraw an open request. An answered one is refused: the answer already stands."""
        if not _match(REQUEST_ID, request_id):
            raise InboxError(404, "no_such_request")
        now = self.now()
        with self._write() as conn:
            row = self._owned_request(conn, job_id, request_id)
            if row["state"] == "withdrawn":
                return {"request": self._request_item(conn, row, at=now), "changed": False}
            if row["state"] != "open":
                raise InboxError(409, "request_not_open",
                                 f"this request is {row['state']} and cannot be withdrawn",
                                 state=row["state"])
            conn.execute("UPDATE requests SET state='withdrawn', closed_at=? WHERE request_id=?",
                         (now, request_id))
            row = conn.execute("SELECT * FROM requests WHERE request_id=?",
                               (request_id,)).fetchone()
            return {"request": self._request_item(conn, row, at=now), "changed": True}

    def supersede_request(self, job_id: str, request_id: str, body) -> dict:
        """Replace an open request with a new revision, keeping the old one readable."""
        if not _match(REQUEST_ID, request_id):
            raise InboxError(404, "no_such_request")
        if not isinstance(body, dict):
            raise InboxError(400, "invalid_fields", "a JSON object is required")
        with self._write() as conn:
            old = self._owned_request(conn, job_id, request_id)
            if old["state"] != "open":
                raise InboxError(409, "request_not_open",
                                 f"this request is {old['state']} and cannot be superseded",
                                 state=old["state"])
            text = _text(body.get("text", old["text"]), "text", limit=LIMITS["text"],
                         required=True)
            allowed = _responses(json.loads(old["allowed_responses"])
                                 if body.get("allowed_responses") is None
                                 else body.get("allowed_responses"))
            recommendation = _text(body.get("recommendation", old["recommendation"]),
                                   "recommendation", limit=LIMITS["response"])
            if recommendation and recommendation not in allowed:
                raise InboxError(400, "invalid_fields",
                                 "recommendation must be one of allowed_responses",
                                 field="recommendation")
            reason = _text(body.get("recommendation_reason", old["recommendation_reason"]),
                           "reason", limit=LIMITS["reason"])
            blocked = _text(body.get("blocked", old["blocked"]), "blocked",
                            limit=LIMITS["blocked"])
            continues = _text(body.get("continues", old["continues"]), "continues",
                              limit=LIMITS["continues"])
            blocking = _flag(body.get("blocking"), "blocking", bool(old["blocking"]))
            now = self.now()
            new_id = "req_" + secrets.token_hex(8)
            conn.execute(
                "INSERT INTO requests (request_id, run_id, provider_request_id, kind, text,"
                " allowed_responses, recommendation, recommendation_reason, blocked,"
                " continues, blocking, revision, state, created)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)",
                (new_id, old["run_id"], old["provider_request_id"], old["kind"], text,
                 json.dumps(allowed), recommendation, reason, blocked, continues,
                 1 if blocking else 0, int(old["revision"]) + 1, now))
            conn.execute("UPDATE requests SET state='superseded', closed_at=?, superseded_by=?"
                         " WHERE request_id=?", (now, new_id, request_id))
            new_row = conn.execute("SELECT * FROM requests WHERE request_id=?",
                                   (new_id,)).fetchone()
            old_row = conn.execute("SELECT * FROM requests WHERE request_id=?",
                                   (request_id,)).fetchone()
            return {"request": self._request_item(conn, new_row, at=now),
                    "superseded": self._request_item(conn, old_row, at=now),
                    "changed": True}

    def run_answers(self, job_id: str, run_id: str, after: int) -> dict:
        """Answers for a run after a cursor, oldest first. Polling resumes from ``after``."""
        if not _match(RUN_ID, run_id):
            raise InboxError(404, "no_such_run")
        if not isinstance(after, int) or isinstance(after, bool) or after < 0:
            raise InboxError(400, "invalid_cursor", "after must be a cursor from this endpoint",
                             field="after")
        with self._read() as conn:
            row = self._owned_run(conn, job_id, run_id)
            rows = conn.execute(
                "SELECT * FROM answers WHERE run_id=? AND seq > ? ORDER BY seq LIMIT 100",
                (run_id, after)).fetchall()
            at = self.now()
            answers = [self._answer(conn, item, at=at) for item in rows]
            cursor = int(rows[-1]["seq"]) if rows else after
            return {"answers": answers, "cursor": cursor,
                    "run": self._run(conn, row, at=at), "more": len(rows) == 100}

    def acknowledge(self, job_id: str, run_id: str, answer_id: str, body) -> dict:
        """Record that a run received an answer, or that handing it over failed."""
        if not _match(RUN_ID, run_id):
            raise InboxError(404, "no_such_run")
        if not _match(ANSWER_ID, answer_id):
            raise InboxError(404, "no_such_answer")
        if not isinstance(body, dict):
            raise InboxError(400, "invalid_fields", "a JSON object is required")
        status = _text(body.get("status"), "status", limit=16) or "received"
        if status not in ("received", "failed"):
            raise InboxError(400, "invalid_fields",
                             "status must be received or failed", field="status")
        detail = _text(body.get("detail"), "detail", limit=LIMITS["blocked"])
        at = self.now()
        with self._write() as conn:
            self._owned_run(conn, job_id, run_id)
            row = conn.execute("SELECT * FROM answers WHERE answer_id=? AND run_id=?",
                               (answer_id, run_id)).fetchone()
            if row is None:
                raise InboxError(404, "no_such_answer")
            delivery = conn.execute("SELECT * FROM deliveries WHERE answer_id=?",
                                    (answer_id,)).fetchone()
            changed = delivery is not None and delivery["state"] in ACK_MOVES[status]
            if changed:
                conn.execute("UPDATE deliveries SET state=?, detail=?, updated_at=?"
                             " WHERE answer_id=?",
                             ("received" if status == "received" else "dispatch_failed",
                              detail, at, answer_id))
            # A state the delivery has already left is not moved back: a repeated report, or a
            # failure that arrives after the run has resumed work, changes nothing.
            return {"answer": self._answer(conn, row, at=at), "changed": changed}

    def publish_activity(self, job_id: str, run_id: str, body) -> dict:
        """Store the live lines and numbers a launcher publishes for one run.

        The run token is the only credential, exactly as for ``run_event``: the run must
        belong to the token's job, and a run that does not exist is a 404, never a new
        row. ``seq`` is the launcher's counter, so a replayed request stores nothing twice
        and the answer says how many of the lines are now held. Only the newest
        ``ACTIVITY_KEPT`` lines per run are kept.

        The answer also says **which** of the requested sequence numbers the run holds now
        (``held``), duplicates included, because a launcher that lost one answer must be
        able to tell what arrived from what did not. ``accepted`` counts only the lines
        this request inserted, so a launcher that reads only that field still gets a reply
        it understands.

        A run that has published a terminal event still takes lines for
        ``ACTIVITY_GRACE_S`` seconds, because the last lines arrive after ``completed``;
        after that the live view is closed and the request is refused with 409. Activity
        from a run that is still going is contact, so it moves the run's last-contact
        time; the record of a run that has ended is left exactly as it ended.
        """
        if not _match(RUN_ID, run_id):
            raise InboxError(404, "no_such_run")
        if not isinstance(body, dict):
            raise InboxError(400, "invalid_fields", "a JSON object is required")
        raw = body.get("lines")
        if raw is None:
            raw = []
        if not isinstance(raw, list):
            raise InboxError(400, "invalid_fields", "lines must be a list", field="lines")
        if len(raw) > ACTIVITY_MAX_LINES:
            raise InboxError(413, "too_many_lines",
                             f"a request carries at most {ACTIVITY_MAX_LINES} lines",
                             field="lines", limit=ACTIVITY_MAX_LINES)
        lines = [_activity_line(item, index) for index, item in enumerate(raw)]
        published = body.get("stats")
        has_stats = isinstance(published, dict)
        stats = _stats(published)
        if not lines and not has_stats:
            raise InboxError(400, "invalid_fields", "send lines, stats, or both")
        at = self.now()
        with self._write() as conn:
            row = self._owned_run(conn, job_id, run_id)
            terminal = row["state"] in TERMINAL_STATES
            if terminal and (at - float(row["state_at"])) > ACTIVITY_GRACE_S:
                raise InboxError(409, "run_finished",
                                 "this run ended more than a minute ago, so its live "
                                 "view is closed", state=row["state"])
            # What the run holds before this request: a line the cap has already dropped or
            # a replay is not held afterwards either, and neither is claimed as accepted.
            wanted = {line["seq"] for line in lines}
            held_before: set = set()
            if wanted:
                marks = ",".join("?" for _ in wanted)
                held_before = {int(item["seq"]) for item in conn.execute(
                    "SELECT seq FROM activity WHERE run_id=? AND seq IN (" + marks + ")",
                    (run_id, *sorted(wanted)))}
            for line in lines:
                conn.execute(
                    "INSERT OR IGNORE INTO activity (run_id, seq, at, kind, text)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (run_id, line["seq"], line["at"], line["kind"], line["text"]))
            # Keep the newest lines and drop the rest: the cap is the only bound on this
            # table, and it is applied on every write so no job has to run.
            conn.execute(
                "DELETE FROM activity WHERE run_id=? AND seq <"
                " (SELECT seq FROM activity WHERE run_id=? ORDER BY seq DESC LIMIT 1 OFFSET ?)",
                (run_id, run_id, ACTIVITY_KEPT - 1))
            if has_stats:
                conn.execute(
                    "INSERT OR REPLACE INTO activity_stats (run_id, stats, at)"
                    " VALUES (?, ?, ?)", (run_id, json.dumps(stats), at))
            if not terminal:
                conn.execute("UPDATE runs SET last_contact=? WHERE run_id=? AND job_id=?",
                             (at, run_id, job_id))
            held = {int(item["seq"]) for item in conn.execute(
                "SELECT seq FROM activity WHERE run_id=?", (run_id,))}
            last = max(held) if held else 0
        # Only this request's own seqs: a line another request stored is not this one's.
        return {"accepted": len((held & wanted) - held_before),
                "last_seq": int(last),
                # What the run durably holds of what was asked for, duplicates included:
                # the sender can remove exactly these from its queue and keep the rest.
                "held": sorted(held & wanted),
                # The oldest line the cap still keeps. A requested line older than this is
                # gone for good, so the sender stops retrying it instead of holding the
                # front of its queue for a line that can never be shown.
                "oldest_seq": int(min(held)) if held else 0}

    # ── the signed-in operator's side ──────────────────────────────────────────

    def live_runs(self, *, limit: int = 50) -> dict:
        """The runs with a live view: still running, or ended within the last two minutes.

        A run that has never published activity is not here, so nothing changes for it.
        ``state`` is the wire contract's word (``running``, or the outcome), ``ended_at``
        is when the terminal event landed and null while the run is going, and ``stats``
        is the last published numbers or an empty object when none were published: an
        unmeasured cost is never rendered as zero here.
        """
        at = self.now()
        count = max(1, min(200, int(limit)))
        with self._read() as conn:
            rows = conn.execute(
                "SELECT r.run_id, r.job_id, r.title, r.agent_kind, r.state, r.created,"
                "       r.state_at, j.title AS job_title,"
                "       MAX(a.at) AS last_at, MAX(a.seq) AS last_seq"
                "  FROM runs r"
                "  JOIN activity a ON a.run_id = r.run_id"
                "  JOIN jobs j ON j.job_id = r.job_id"
                " GROUP BY r.run_id"
                " ORDER BY last_at DESC, r.run_id ASC").fetchall()
            out = []
            for row in rows:
                ended = row["state"] in TERMINAL_STATES
                if ended and (at - float(row["state_at"])) >= ACTIVITY_WINDOW_S:
                    continue
                out.append({
                    "run_id": row["run_id"], "job_id": row["job_id"],
                    "title": row["title"] or row["job_title"],
                    "agent_kind": row["agent_kind"],
                    "state": _live_state(row["state"]),
                    "started_at": _iso(row["created"]),
                    "last_activity_at": _iso(row["last_at"]),
                    "ended_at": _iso(row["state_at"]) if ended else None,
                    "stats": self._stats(conn, row["run_id"]),
                    "last_seq": int(row["last_seq"] or 0),
                })
                if len(out) >= count:
                    break
        return {"runs": out, "checked_at": at, "keep_after_s": ACTIVITY_WINDOW_S}

    def run_activity(self, run_id: str, after: int = 0) -> dict:
        """One run's stored live lines after a cursor, oldest first, with its numbers.

        ``after`` is the last ``seq`` the reader holds, so a poll repeats nothing. At most
        ``ACTIVITY_KEPT`` lines exist per run, which is what bounds this answer.
        """
        if not _match(RUN_ID, run_id):
            raise InboxError(404, "no_such_run")
        if not isinstance(after, int) or isinstance(after, bool) or after < 0:
            raise InboxError(400, "invalid_cursor",
                             "after must be a cursor from this endpoint", field="after")
        with self._read() as conn:
            row = conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
            if row is None:
                raise InboxError(404, "no_such_run")
            rows = conn.execute(
                "SELECT seq, at, kind, text FROM activity"
                " WHERE run_id=? AND seq > ? ORDER BY seq ASC", (run_id, after)).fetchall()
            last = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) FROM activity WHERE run_id=?",
                (run_id,)).fetchone()[0]
            return {
                "run_id": run_id, "state": _live_state(row["state"]),
                "stats": self._stats(conn, run_id),
                "lines": [{"seq": int(item["seq"]), "at": _iso(item["at"]),
                           "kind": item["kind"], "text": item["text"]}
                          for item in rows],
                "last_seq": int(last),
            }

    def needs(self) -> dict:
        """Every request still waiting for the operator, blocking first, oldest first."""
        at = self.now()
        with self._read() as conn:
            rows = conn.execute(
                "SELECT * FROM requests WHERE state='open'"
                " ORDER BY blocking DESC, created ASC LIMIT 200").fetchall()
            items = [self._request_item(conn, row, at=at) for row in rows]
            total = conn.execute("SELECT COUNT(*) FROM requests WHERE state='open'"
                                 ).fetchone()[0]
        return {"requests": items, "total": int(total), "truncated": int(total) > len(items),
                "checked_at": at}

    #: Every job that has a run which is not finished, however long it has been quiet.
    #: This is the whole of the active set: ordering every job by recency and cutting at
    #: the cap would let a quiet live job fall behind finished history and disappear
    #: from the answer.
    _ACTIVE_JOBS = (
        "SELECT j.job_id AS job_id, MAX(r.last_contact) AS sort_at"
        "  FROM jobs j JOIN runs r ON r.job_id = j.job_id"
        " WHERE r.state IN (" + ", ".join(f"'{state}'" for state in sorted(ACTIVE_STATES))
        + ")"
        " GROUP BY j.job_id"
        " ORDER BY sort_at DESC, j.job_id ASC LIMIT ?")
    _ACTIVE_TOTAL = (
        "SELECT COUNT(*) FROM (SELECT j.job_id"
        "  FROM jobs j JOIN runs r ON r.job_id = j.job_id"
        " WHERE r.state IN (" + ", ".join(f"'{state}'" for state in sorted(ACTIVE_STATES))
        + ") GROUP BY j.job_id)")
    #: Finished history: every job with no unfinished run (a job whose worker never
    #: registered is here too, so it stays discoverable instead of vanishing), newest
    #: ending first, paged by a cursor on (millisecond ending, job id).
    _FINISHED_JOBS = (
        "SELECT job_id, sort_ms FROM ("
        "  SELECT j.job_id AS job_id,"
        "         CAST(COALESCE(MAX(r.state_at), j.created) * 1000 AS INTEGER) AS sort_ms"
        "    FROM jobs j LEFT JOIN runs r ON r.job_id = j.job_id"
        "   GROUP BY j.job_id"
        "  HAVING SUM(CASE WHEN r.state IN ("
        + ", ".join(f"'{state}'" for state in sorted(ACTIVE_STATES)) + ") THEN 1 ELSE 0 END) = 0"
        ")")

    def running(self, limit: int | None = None, *,
                finished_limit: int | None = None, cursor: str = "") -> dict:
        """What is running, in full; what has finished, as a separate paged history.

        ``jobs`` is every job with a run that is not finished (working, waiting, or gone
        quiet with no terminal event), so a live job is never hidden behind finished
        ones, and its runs are complete. ``pinned`` is the operator's pinned runs first,
        each read the same way whatever its state. ``finished`` is the newest page of
        the jobs that have no unfinished run, with a ``cursor`` for the next page and an
        explicit ``more``: the page never has to guess whether it holds the whole
        history.

        ``limit`` bounds the active set only. ``RUNNING_ACTIVE_MAX`` is far more than a
        phone can read; if it is ever reached, ``active.truncated`` is true and
        ``active.total`` says how many there are, so a partial list is never presented
        as complete. The read-only summary route passes its own smaller cap.
        """
        at = self.now()
        count = max(1, min(RUNNING_ACTIVE_MAX,
                           RUNNING_ACTIVE_MAX if limit is None else int(limit)))
        page = max(1, min(100, RUNNING_FINISHED_PAGE if finished_limit is None
                          else int(finished_limit)))
        after = _finished_cursor(cursor)
        with self._read() as conn:
            total = int(conn.execute(self._ACTIVE_TOTAL).fetchone()[0])
            jobs = []
            for row in conn.execute(self._ACTIVE_JOBS, (count,)).fetchall():
                jobs.append(self._job_entry(conn, row["job_id"], at=at))
            pins = self._pin_ids(conn)
            pinned = []
            for run_id in pins:
                run = conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
                if run is None:
                    continue          # the run was deleted and its pin with it
                card = self._run_card(conn, run, at=at, pinned=True)
                card["job"] = self._job(conn, run["job_id"])
                pinned.append(card)
            finished, more, next_cursor = self._finished_page(conn, page, after, at=at)
        return {"jobs": jobs, "pinned": pinned, "pins": pins,
                "active": {"jobs": len(jobs), "total": total, "limit": count,
                           "runs": sum(len(entry["runs"]) for entry in jobs),
                           "truncated": total > len(jobs)},
                "finished": {"jobs": finished, "more": more, "cursor": next_cursor,
                             "limit": page},
                "checked_at": at,
                "stale_after_s": self.stale_after_s,
                "unconfirmed_after_s": self.unconfirmed_after_s}

    def _job_entry(self, conn: sqlite3.Connection, job_id: str, *, at: float) -> dict:
        """One job and every run of it, each run as its own card."""
        runs = conn.execute("SELECT * FROM runs WHERE job_id=? ORDER BY created ASC",
                            (job_id,)).fetchall()
        return {"job": self._job(conn, job_id),
                "runs": [self._run_card(conn, run, at=at) for run in runs]}

    def _finished_page(self, conn: sqlite3.Connection, page: int,
                       after: tuple[int, str] | None, *, at: float):
        """One page of finished history, the flag that says there is more, and the cursor."""
        if after is None:
            rows = conn.execute(self._FINISHED_JOBS + " ORDER BY sort_ms DESC, job_id ASC"
                                " LIMIT ?", (page + 1,)).fetchall()
        else:
            rows = conn.execute(
                self._FINISHED_JOBS + " WHERE (sort_ms < ? OR (sort_ms = ? AND job_id > ?))"
                " ORDER BY sort_ms DESC, job_id ASC LIMIT ?",
                (after[0], after[0], after[1], page + 1)).fetchall()
        more = len(rows) > page
        rows = rows[:page]
        jobs = [self._job_entry(conn, row["job_id"], at=at) for row in rows]
        # The cursor is where this page ends, whether or not another page exists: ``more``
        # says whether to show a control for it, and reading on past the end is an empty
        # page rather than the beginning of the history again.
        next_cursor = "" if not rows else (
            f"{int(rows[-1]['sort_ms'])}|{rows[-1]['job_id']}")
        return jobs, more, next_cursor

    def _pin_ids(self, conn: sqlite3.Connection) -> list[str]:
        """The pinned runs, oldest pin first: that is the order the page shows them in."""
        return [str(row["run_id"]) for row in conn.execute(
            "SELECT run_id FROM run_pins ORDER BY pinned_at ASC, run_id ASC").fetchall()]

    def pin_run(self, run_id: str) -> dict:
        """Pin one run for the operator, server-side so both devices agree.

        Pinning a run that is already pinned changes nothing. A third pin replaces the run
        that has been pinned longest, and the answer names it: the page says which one it
        replaced rather than quietly dropping it.
        """
        if not _match(RUN_ID, run_id):
            raise InboxError(404, "no_such_run")
        at = self.now()
        replaced = ""
        with self._write() as conn:
            row = conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
            if row is None:
                raise InboxError(404, "no_such_run")
            held = self._pin_ids(conn)
            if run_id not in held:
                if len(held) >= PIN_LIMIT:
                    replaced = held[0]
                    conn.execute("DELETE FROM run_pins WHERE run_id=?", (replaced,))
                conn.execute("INSERT INTO run_pins (run_id, pinned_at) VALUES (?, ?)",
                             (run_id, at))
            pins = self._pin_ids(conn)
        return {"run_id": run_id, "pinned": pins, "changed": run_id not in held,
                "replaced": replaced, "limit": PIN_LIMIT}

    def unpin_run(self, run_id: str) -> dict:
        """Remove one run's pin. A run that has no pin changes nothing."""
        if not _match(RUN_ID, run_id):
            raise InboxError(404, "no_such_run")
        with self._write() as conn:
            row = conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
            if row is None:
                raise InboxError(404, "no_such_run")
            changed = conn.execute("DELETE FROM run_pins WHERE run_id=?",
                                   (run_id,)).rowcount > 0
            pins = self._pin_ids(conn)
        return {"run_id": run_id, "pinned": pins, "changed": bool(changed),
                "limit": PIN_LIMIT}

    def run_milestones(self, run_id: str, after: int = 0) -> dict:
        """One run's own milestones after a cursor, oldest first.

        This is the record that keeps a sibling's milestone from replacing this run's.
        At most ``MILESTONES_KEPT`` exist per run, which is what bounds the answer; a run
        that published nothing answers with no milestones.
        """
        if not _match(RUN_ID, run_id):
            raise InboxError(404, "no_such_run")
        if not isinstance(after, int) or isinstance(after, bool) or after < 0:
            raise InboxError(400, "invalid_cursor",
                             "after must be a cursor from this endpoint", field="after")
        with self._read() as conn:
            row = conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
            if row is None:
                raise InboxError(404, "no_such_run")
            rows = conn.execute(
                "SELECT seq, at, event, text FROM milestones"
                " WHERE run_id=? AND seq > ? ORDER BY seq ASC", (run_id, after)).fetchall()
            last = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) FROM milestones WHERE run_id=?",
                (run_id,)).fetchone()[0]
        return {"run_id": run_id, "state": _live_state(row["state"]),
                "milestones": [_milestone_view(item) for item in rows],
                "last_seq": int(last), "kept": MILESTONES_KEPT}

    def open_request_counts(self) -> dict[str, int]:
        """How many requests are still open for each run: one read, and no cap.

        The summary route reports a count per run, and ``needs()`` itself stops at 200
        rows, so counting from that list would under-report a run the cap cut. Read only:
        it opens no transaction that writes.
        """
        with self._read() as conn:
            rows = conn.execute(
                "SELECT run_id, COUNT(*) AS open FROM requests WHERE state='open'"
                " GROUP BY run_id").fetchall()
        return {row["run_id"]: int(row["open"]) for row in rows}

    def read_request(self, request_id: str) -> dict:
        if not _match(REQUEST_ID, request_id):
            raise InboxError(404, "no_such_request")
        at = self.now()
        with self._read() as conn:
            row = conn.execute("SELECT * FROM requests WHERE request_id=?",
                               (request_id,)).fetchone()
            if row is None:
                raise InboxError(404, "no_such_request")
            item = self._request_item(conn, row, at=at)
            item["winner"] = self._winner(conn, request_id, at=at)
        return {"request": item, "checked_at": at}

    def answer(self, request_id: str, body, *, answered_by: str = "") -> dict:
        """Answer one request with its revision and an idempotency key.

        The winning answer and its delivery row are written in one transaction with the
        request's answered state. A replay of the same key returns the same answer; a
        request that is no longer open returns the winner and changes nothing; a stale
        revision is refused with the terms that are current.
        """
        if not _match(REQUEST_ID, request_id):
            raise InboxError(404, "no_such_request")
        if not isinstance(body, dict) or set(body) != {"revision", "answer", "idempotency_key"}:
            raise InboxError(400, "invalid_answer_fields",
                             "send exactly revision, answer and idempotency_key")
        revision = body["revision"]
        if not isinstance(revision, int) or isinstance(revision, bool) or revision < 1:
            raise InboxError(400, "invalid_fields", "revision must be a whole number",
                             field="revision")
        answer = _text(body["answer"], "answer", limit=LIMITS["response"], required=True)
        key = _text(body["idempotency_key"], "idempotency_key",
                    limit=LIMITS["idempotency_key"], required=True)
        who = _text(answered_by, "answered_by", limit=LIMITS["answered_by"])
        at = self.now()
        with self._write() as conn:
            row = conn.execute("SELECT * FROM requests WHERE request_id=?",
                               (request_id,)).fetchone()
            if row is None:
                raise InboxError(404, "no_such_request")
            if row["kind"] != "question":
                raise InboxError(
                    409, "approval_decided_on_review",
                    "this item is a service approval: it is decided on its own review "
                    "screen, not here",
                    provider_request_id=row["provider_request_id"])
            replay = conn.execute(
                "SELECT * FROM answers WHERE request_id=? AND idempotency_key=?",
                (request_id, key)).fetchone()
            if replay is not None:
                answer_view = self._answer(conn, replay, at=at)
                return {"ok": True, "changed": False, "replayed": True,
                        "request": self._request_item(conn, row, at=at),
                        "answer": answer_view, "delivery": answer_view["delivery"],
                        "winner": self._winner(conn, request_id, at=at)}
            if row["state"] != "open":
                return {"ok": True, "changed": False, "replayed": False,
                        "request": self._request_item(conn, row, at=at),
                        "winner": self._winner(conn, request_id, at=at)}
            if int(row["revision"]) != revision:
                raise InboxError(
                    409, "stale_revision",
                    "this request was revised; read it again before answering",
                    current=self._terms(row))
            allowed = json.loads(row["allowed_responses"])
            if answer not in allowed:
                raise InboxError(400, "not_an_allowed_answer",
                                 "answer must be one of the listed answers", allowed=allowed)
            answer_id = "ans_" + secrets.token_hex(8)
            conn.execute(
                "INSERT INTO answers (answer_id, request_id, run_id, revision, response,"
                " idempotency_key, answered_by, answered_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (answer_id, request_id, row["run_id"], revision, answer, key, who, at))
            conn.execute("INSERT INTO deliveries (answer_id, state, updated_at)"
                         " VALUES (?, 'saved', ?)", (answer_id, at))
            conn.execute("UPDATE requests SET state='answered', answered_at=?, closed_at=?"
                         " WHERE request_id=?", (at, at, request_id))
            row = conn.execute("SELECT * FROM requests WHERE request_id=?",
                               (request_id,)).fetchone()
            answer_row = conn.execute("SELECT * FROM answers WHERE answer_id=?",
                                      (answer_id,)).fetchone()
            answer_view = self._answer(conn, answer_row, at=at)
            return {"ok": True, "changed": True, "replayed": False,
                    "request": self._request_item(conn, row, at=at),
                    "answer": answer_view, "delivery": answer_view["delivery"],
                    "winner": self._winner(conn, request_id, at=at)}

    # ── rows and views ─────────────────────────────────────────────────────────

    def _job(self, conn: sqlite3.Connection, job_id: str) -> dict:
        row = conn.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        if row is None:
            raise InboxError(404, "no_such_job")
        return {
            "job_id": row["job_id"], "title": row["title"], "host": row["host"],
            "session": row["session"], "card": row["card"], "pr": row["pr"],
            "created": row["created"],
            "progress": {"text": row["progress_text"], "at": row["progress_at"]},
        }

    def _run(self, conn: sqlite3.Connection, row: sqlite3.Row, *, at: float) -> dict:
        last = float(row["last_contact"])
        state = row["state"]
        stale = (at - last) > self.stale_after_s
        terminal = state in TERMINAL_STATES
        return {
            "run_id": row["run_id"], "job_id": row["job_id"],
            "parent_run_id": row["parent_run_id"], "title": row["title"],
            "agent_kind": row["agent_kind"], "host": row["host"],
            "launch_mode": row["launch_mode"], "state": state,
            "last_contact": last, "state_at": row["state_at"], "created": row["created"],
            "accepts_answers": bool(row["accepts_answers"]),
            "view_only": not bool(row["accepts_answers"]),
            "stale": stale, "silent_for_s": max(0.0, at - last),
            # A run that stopped making contact without a terminal event has no known
            # ending: "unknown" is the honest state, not "still working".
            "outcome_unknown": bool(stale and not terminal),
            "state_label": "outcome unknown" if (stale and not terminal) else state,
        }

    def _request_item(self, conn: sqlite3.Connection, row: sqlite3.Row, *,
                      at: float) -> dict:
        run = conn.execute("SELECT * FROM runs WHERE run_id=?", (row["run_id"],)).fetchone()
        job_id = run["job_id"] if run is not None else ""
        answer_row = conn.execute("SELECT * FROM answers WHERE request_id=?",
                                  (row["request_id"],)).fetchone()
        item = {
            "request_id": row["request_id"], "run_id": row["run_id"], "job_id": job_id,
            "provider_request_id": row["provider_request_id"], "kind": row["kind"],
            "text": row["text"],
            "allowed_responses": json.loads(row["allowed_responses"]),
            "recommendation": row["recommendation"],
            "recommendation_reason": row["recommendation_reason"],
            "blocked": row["blocked"], "continues": row["continues"],
            "blocking": bool(row["blocking"]), "revision": int(row["revision"]),
            "state": row["state"], "created": row["created"],
            "waited_s": max(0.0, at - float(row["created"])),
            # One place decides an answer: a question, while it is still open. An exact
            # approval is decided on its review screen, and a closed request changes
            # nothing here.
            "answerable": row["kind"] == "question" and row["state"] == "open",
            "supersedes": None, "superseded_by": row["superseded_by"],
        }
        if job_id:
            item["job"] = self._job(conn, job_id)
        if run is not None:
            item["run"] = self._run(conn, run, at=at)
        if row["kind"] == "approval" and row["provider_request_id"]:
            item["review"] = {"provider_request_id": row["provider_request_id"],
                              "url": "/?service_job_plan=" + row["provider_request_id"]}
        if answer_row is not None:
            item["answer"] = self._answer(conn, answer_row, at=at)
            item["delivery"] = item["answer"]["delivery"]
        return item

    def _stats(self, conn: sqlite3.Connection, run_id: str) -> dict:
        """The last numbers a run published, or an empty object when it published none."""
        row = conn.execute("SELECT stats FROM activity_stats WHERE run_id=?",
                           (run_id,)).fetchone()
        if row is None:
            return {}
        try:
            stored = json.loads(row["stats"])
        except ValueError:
            return {}
        return stored if isinstance(stored, dict) else {}

    def _answer(self, conn: sqlite3.Connection, row: sqlite3.Row, *, at: float) -> dict:
        delivery = conn.execute("SELECT * FROM deliveries WHERE answer_id=?",
                                (row["answer_id"],)).fetchone()
        return {
            "answer_id": row["answer_id"], "request_id": row["request_id"],
            "run_id": row["run_id"], "seq": int(row["seq"]),
            "revision": int(row["revision"]), "response": row["response"],
            "answered_by": row["answered_by"], "answered_at": row["answered_at"],
            "delivery": self._delivery(delivery, at=at),
        }

    def _delivery(self, row: sqlite3.Row | None, *, at: float) -> dict | None:
        if row is None:
            return None
        state = row["state"]
        derived = False
        if state == "saved" and (at - float(row["updated_at"])) > self.unconfirmed_after_s:
            state, derived = "unconfirmed", True
        return {"state": state, "label": DELIVERY_LABELS[state],
                "stored_state": row["state"], "derived": derived,
                "detail": row["detail"], "since": row["updated_at"],
                "waiting_s": max(0.0, at - float(row["updated_at"]))}

    def _terms(self, row: sqlite3.Row) -> dict:
        return {
            "request_id": row["request_id"], "revision": int(row["revision"]),
            "text": row["text"], "allowed_responses": json.loads(row["allowed_responses"]),
            "recommendation": row["recommendation"],
            "recommendation_reason": row["recommendation_reason"],
            "blocked": row["blocked"], "continues": row["continues"],
            "blocking": bool(row["blocking"]),
        }

    def _winner(self, conn: sqlite3.Connection, request_id: str, *, at: float) -> dict:
        """The state that wins for a request: itself, or whatever superseded it."""
        seen: set[str] = set()
        row = conn.execute("SELECT * FROM requests WHERE request_id=?",
                           (request_id,)).fetchone()
        while row is not None and row["state"] == "superseded" and row["superseded_by"]:
            if row["request_id"] in seen:
                break
            seen.add(row["request_id"])
            row = conn.execute("SELECT * FROM requests WHERE request_id=?",
                               (row["superseded_by"],)).fetchone()
        if row is None:
            return {}
        item = self._request_item(conn, row, at=at)
        return {"request_id": item["request_id"], "state": item["state"],
                "revision": item["revision"], "text": item["text"],
                "allowed_responses": item["allowed_responses"],
                "answer": item.get("answer"), "delivery": item.get("delivery")}

    def _owned_run(self, conn: sqlite3.Connection, job_id: str,
                   run_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            raise InboxError(404, "no_such_run")
        if row["job_id"] != job_id:
            raise InboxError(403, "not_your_run", "this run belongs to another job")
        return row

    def _owned_request(self, conn: sqlite3.Connection, job_id: str,
                       request_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM requests WHERE request_id=?",
                           (request_id,)).fetchone()
        if row is None:
            raise InboxError(404, "no_such_request")
        run = conn.execute("SELECT job_id FROM runs WHERE run_id=?",
                           (row["run_id"],)).fetchone()
        if run is None or run["job_id"] != job_id:
            raise InboxError(403, "not_your_request",
                             "this request belongs to another job")
        return row

    def _resume_deliveries(self, conn: sqlite3.Connection, run_id: str, at: float) -> None:
        """A progress event after a received answer is the evidence work resumed."""
        conn.execute(
            "UPDATE deliveries SET state='resumed', updated_at=?"
            " WHERE state='received' AND answer_id IN"
            "   (SELECT answer_id FROM answers WHERE run_id=? AND answered_at < ?)",
            (at, run_id, at))

    def _append_milestone(self, conn: sqlite3.Connection, run_id: str, event: str,
                          text: str, at: float, *, key: str = "",
                          client_at: float | None = None) -> dict:
        """Store one run's own milestone, or read back the one a retry would have repeated.

        This is what stops a sibling run's progress from replacing this run's. ``seq`` is
        this record's counter, one per run and assigned inside the write transaction, so
        two runs of one job interleave without sharing a number and a replay stores
        nothing twice. Only the newest ``MILESTONES_KEPT`` per run are kept.
        """
        stored_at = at if client_at is None else float(client_at)
        if key:
            existing = conn.execute("SELECT * FROM milestones WHERE run_id=? AND key=?",
                                    (run_id, key)).fetchone()
            if existing is not None:
                return dict(_milestone_view(existing), duplicate=True)
        elif client_at is not None:
            existing = conn.execute(
                "SELECT * FROM milestones WHERE run_id=? AND event=? AND text=? AND at=?",
                (run_id, event, text, stored_at)).fetchone()
            if existing is not None:
                return dict(_milestone_view(existing), duplicate=True)
        newest = conn.execute("SELECT * FROM milestones WHERE run_id=?"
                              " ORDER BY seq DESC LIMIT 1", (run_id,)).fetchone()
        if (not key and client_at is None and newest is not None
                and newest["event"] == event and newest["text"] == text
                and (at - float(newest["at"])) <= MILESTONE_RETRY_WINDOW_S):
            return dict(_milestone_view(newest), duplicate=True)
        seq = int(newest["seq"]) + 1 if newest is not None else 1
        conn.execute("INSERT INTO milestones (run_id, seq, at, event, text, key)"
                     " VALUES (?, ?, ?, ?, ?, ?)",
                     (run_id, seq, stored_at, event, text, key))
        conn.execute(
            "DELETE FROM milestones WHERE run_id=? AND seq <"
            " (SELECT seq FROM milestones WHERE run_id=? ORDER BY seq DESC LIMIT 1 OFFSET ?)",
            (run_id, run_id, MILESTONES_KEPT - 1))
        return {"seq": seq, "at": stored_at, "event": event, "text": text,
                "duplicate": False}

    def _run_card(self, conn: sqlite3.Connection, row: sqlite3.Row, *,
                  at: float, pinned: bool = False) -> dict:
        """One run as the Running tab reads it.

        Its own latest milestone and how many it holds (a sibling's does not replace
        it), the newest step its launcher published for the live pane, the numbers that
        pane carries, the question it is waiting on, and the word its card shows.
        """
        card = self._run(conn, row, at=at)
        card["pinned"] = pinned
        newest = conn.execute("SELECT seq, at, event, text FROM milestones WHERE run_id=?"
                              " ORDER BY seq DESC LIMIT 1", (row["run_id"],)).fetchone()
        card["milestone"] = _milestone_view(newest) if newest is not None else None
        card["milestones_total"] = int(conn.execute(
            "SELECT COUNT(*) FROM milestones WHERE run_id=?",
            (row["run_id"],)).fetchone()[0])
        step = conn.execute("SELECT seq, at, kind, text FROM activity WHERE run_id=?"
                            " ORDER BY seq DESC LIMIT 1", (row["run_id"],)).fetchone()
        card["newest_step"] = None if step is None else {
            "seq": int(step["seq"]), "at": float(step["at"]), "kind": step["kind"],
            "text": step["text"]}
        card["stats"] = self._stats(conn, row["run_id"])
        question = conn.execute(
            "SELECT request_id, blocking FROM requests WHERE run_id=? AND state='open'"
            " ORDER BY blocking DESC, created ASC LIMIT 1", (row["run_id"],)).fetchone()
        card["question"] = None if question is None else {
            "request_id": question["request_id"], "blocking": bool(question["blocking"])}
        card["phase"] = self._phase(card)
        return card

    @staticmethod
    def _phase(card: dict) -> str:
        """The one word a Running card carries, so no two states read alike.

        ``starting`` is an active run that has evidenced nothing yet: it registered but has
        published neither a milestone nor a live step. ``silent`` is a run that stopped
        making contact without a terminal event, which the card shows as "no contact
        since <time>" and never as still working.
        """
        state = card["state"]
        if state in TERMINAL_STATES:
            return state
        if card["outcome_unknown"]:
            return "silent"
        if card["milestone"] is None and card["newest_step"] is None:
            return "starting"
        return state


def _match(pattern: str, value) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None
