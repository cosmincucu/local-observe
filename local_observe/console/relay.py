#!/usr/bin/env python3
"""console-chat-relay — the one narrow door from the console's server to the assistant.

This process forwards a small fixed set. The agent harness serves its API on port 8642, on
loopback inside its own container, and its key dispatches terminal-capable agent work: runs,
stops, steering, sessions, skills. The console needs only a few of those operations to hold a
conversation, so this process sits in the assistant's network namespace (the compose file sets
`network_mode: service:<harness>`), listens only on the address of the two-member
`console-chat` network, and forwards exactly:

    POST /v1/runs            submit one message (Idempotency-Key required), with up to four
                             images beside its text and that turn's
                             `instructions`: the operator's requirements from the app's Settings,
                             text of at most MAX_INSTRUCTIONS characters that the assistant reads as
                             this turn's own system text. It adds to what it is told; it
                             cannot grant a tool or answer an approval, and no other field of
                             its run API (a model, a tool list) is let through
    GET  /v1/runs/{run_id}   read that run's status and, when finished, its reply
    GET  /health             is the relay up, and does the assistant answer
    POST /v1/runs/{run_id}/approval   answer ONE approval prompt of that run: once, session,
                                      always or deny
    POST /v1/runs/{run_id}/stop       stop that run

    GET  /v1/runs/{run_id}/events     (only with RELAY_EVENTS=1) what that run has done so
                                      far: a bounded, shaped, secret-masked page of events
    POST /v1/runs/{run_id}/steer      (only with RELAY_STEER=1) add one piece of text to
                                      that run while it is working

Submitting a message and reading the run are what a conversation needs. Approval and stop put
the harness's approval prompts in the Chat tab, where the operator can answer them (a prompt
raised under a chat run must be answerable there or it expires unanswered), and let the
operator stop a run it no longer wants.

Events and steer are each OFF unless its own switch is set, so running this file changes
nothing until a switch is turned.

* Events is a READ, but of something the app does not otherwise hold: what the assistant's
  tools were asked to do. The harness offers it as an endless stream; this relay never hands
  the stream on. One request reads what is there now, keeps only the event kinds and fields
  listed in EVENT_FIELDS (a reply delta, an approval prompt and every unlisted field are
  dropped here), cuts each text to its limit, masks secrets (the harness's own redactor when
  it can be imported, then this file's patterns), and answers one JSON page of at most
  EVENTS_PAGE events and EVENTS_PAGE_BYTES bytes. The masking happens here so an unmasked
  preview never leaves the harness's network namespace.
* An events page can also carry what the harness's own stream does not: what each tool
  returned and what the model thought. The harness publishes an empty result preview and no
  thinking on the path Chat uses, so a trace plugin in the harness can keep a masked excerpt
  of both in a spool this relay mounts read-only (RELAY_TRACE_DIR; unset means nothing is
  added). A `tool.completed` event gains `output`, `output_tail`, `output_len` and
  `output_omitted`, and the page gains `thinking`: the blocks of that run's session since the
  run began. Every text from the spool is masked again and bounded again here, like any other
  relayed text.
* Steer is a WRITE into a live run: the one operation here that changes what the assistant
  does after the message was sent. It carries one text of at most MAX_STEER characters for
  one named run and nothing else; the harness refuses it itself (409) unless that run is
  working.

Everything else is 404 here, whatever the assistant would have said. The app authenticates
with its own token (RELAY_TOKEN_FILE); the harness key (RELAY_AGENT_KEY_FILE) never leaves
this process, so a compromised app server can talk to the assistant as the operator's chat
does, answer or stop the runs that chat started, with the switches on read what those runs
did and add text to one that is working, and do nothing else: it cannot answer every pending
request at once, read another session, or change a model.

Standard library only. Configuration is environment and two files; nothing is logged but
method, path shape, status and duration.
"""
from __future__ import annotations

import hmac
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

#: Unset (run by hand, tests): the loopback default. Set but EMPTY is how the shipped compose
#: file passes "the operator named no harness": `main` then refuses to start with that reason.
UPSTREAM = os.environ.get("RELAY_AGENT_UPSTREAM", "http://127.0.0.1:8642").strip().rstrip("/")
BIND = os.environ.get("RELAY_BIND", "127.0.0.1")
PORT = int(os.environ.get("RELAY_PORT", "8643"))
RELAY_TOKEN_FILE = os.environ.get("RELAY_TOKEN_FILE", "/run/console-chat/relay.token")
RELAY_AGENT_KEY_FILE = os.environ.get("RELAY_AGENT_KEY_FILE", "/run/console-chat/agent-api.key")
UPSTREAM_TIMEOUT_S = float(os.environ.get("RELAY_UPSTREAM_TIMEOUT_S", "30"))
#: Exit after this long without the assistant answering /health, so the restart policy
#: re-creates this process inside the assistant's NEW network namespace after it restarts
#: (a namespace shared with a restarted container is a dead one). 0 disables the watchdog,
#: as tests do.
EXIT_AFTER_DOWN_S = float(os.environ.get("RELAY_EXIT_AFTER_DOWN_S", "15"))

MAX_INPUT = 32_000          # characters of one chat message
MAX_BODY = 200_000          # bytes accepted from the app
#: A message that carries images: at most four, as `data:` URLs of the four types the harness
#: API takes, and under the 10 MB it reads for one request.
MAX_IMAGES = 4
MAX_IMAGE_CHARS = 4_200_000         # 3 MB of image as base64, with its prefix
MAX_BODY_WITH_IMAGES = 9_000_000
IMAGE_DATA_URL = re.compile(r"^data:image/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/]+={0,2}$")
MAX_REPLY = 4_000_000       # bytes relayed back from the assistant
RUN_ID = re.compile(r"^run_[A-Za-z0-9]{8,64}$")
SESSION_ID = re.compile(r"^[A-Za-z0-9_.:\-]{1,128}$")
IDEMPOTENCY = re.compile(r"^[A-Za-z0-9_.:\-]{8,128}$")
APPROVAL_REQUEST_ID = re.compile(r"^[A-Za-z0-9_.:\-]{8,128}$")
#: The harness's own four answers to an approval request. An approval prompt carries a
#: per-session and an always answer, not just a single approve: approving one prompt must not
#: silently grant everything that follows.
APPROVAL_CHOICES = ("once", "session", "always", "deny")

# -- what a run did, and one addition to a run that is working -----------------
#: Each is off unless its switch is exactly "1": the route is then a 404 like any other.
EVENTS_ENABLED = os.environ.get("RELAY_EVENTS", "") == "1"
STEER_ENABLED = os.environ.get("RELAY_STEER", "") == "1"
#: One steer: plain text for one run. The assistant reads `input`.
MAX_STEER = 4000
#: One page of events: how many, how many bytes, and how long the read may take. The assistant's
#: stream stays open while the run works, so the read ends when nothing has arrived for
#: EVENTS_IDLE_S (everything it had was sent at once) or after EVENTS_TOTAL_S.
EVENTS_PAGE = 200
EVENTS_PAGE_BYTES = 256_000
EVENTS_IDLE_S = float(os.environ.get("RELAY_EVENTS_IDLE_S", "0.4"))
EVENTS_TOTAL_S = float(os.environ.get("RELAY_EVENTS_TOTAL_S", "4"))
EVENTS_LINE_BYTES = 1_000_000       # one line of the assistant's stream; a longer one is skipped
#: The event kinds that are relayed, and for each the fields kept and the characters kept of
#: a text field (0 marks a number or a flag, kept only as that type). Anything not named
#: here never leaves this process: `message.delta` (the reply, which the status read
#: delivers whole), approval prompts (answered through /approval from the status read) and
#: every field the assistant may add later.
EVENT_FIELDS = {
    "tool.started": {"tool": 80, "preview": 1500, "tool_call_id": 96},
    "tool.completed": {"tool": 80, "preview": 600, "tool_call_id": 96, "duration": 0,
                       "error": 0},
    "reasoning.available": {"text": 4000},
    "message.interim": {"text": 4000},
    "run.steered": {"accepted": 0},
    "subagent.start": {"goal": 500, "depth": 0, "model": 80},
    "subagent.complete": {"summary": 500, "status": 40, "depth": 0, "tool_count": 0,
                          "duration_seconds": 0},
    "run.queued": {}, "run.completed": {}, "run.failed": {"error": 400},
    "run.cancelled": {}, "run.interrupted": {"error": 400},
}
#: where the assistant's console-trace plugin keeps what a tool returned and what the model
#: thought (local_observe/console/harness_plugins/console-trace/). Unset or not a directory: this
#: relay adds nothing, and the page is the page it was. The plugin masks before it writes;
#: every text read from there is masked again here, like any other relayed text.
TRACE_DIR = os.environ.get("RELAY_TRACE_DIR", "")
TRACE_OUTPUT_HEAD = 3000
TRACE_OUTPUT_TAIL = 2000
TRACE_FILE_BYTES = 64_000           # one tool file; a larger one is not the plugin's
TRACE_WAIT_S = 0.3                  # a result written a moment after its event was published
TRACE_WAIT_FRESH_S = 3.0            # ...which can only be true of an event this recent
THINKING_BLOCKS = 40
THINKING_BYTES = 120_000
THINKING_READ_BYTES = 600_000
THINKING_TEXT = 4000
THINKING_TAIL = 2000
#: the operator's requirements for one turn, sent by the app beside the message.
MAX_INSTRUCTIONS = 6000
_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]")
MASK = "[masked]"
#: This file's own masking, applied to every relayed text after the assistant's redactor (or alone
#: when that cannot be imported). It prefers masking too much to too little: a preview with
#: a masked word is still readable, a leaked credential is not recoverable.
_SECRET_NAME = r"[A-Za-z0-9_.\-]*(?:pass(?:word|wd|phrase)|secret|token|api[_\-]?key|" \
               r"authorization|credential|private[_\-]?key|cookie|session[_\-]?id|" \
               r"signature)[A-Za-z0-9_.\-]*"
_SECRET_VALUE = r"(\"[^\"\n]{4,}\"|'[^'\n]{4,}'|[^\s\"',;&|)]{6,})"
_MASKS = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
                re.S), MASK),
    (re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=\-]{12,}"), r"\1 " + MASK),
    (re.compile(r"(?i)(://[^/\s:@]{1,64}:)[^@\s/]{1,256}@"), r"\1" + MASK + "@"),
    (re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{16,}\b"), MASK),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
                r"glpat-[A-Za-z0-9_\-]{16,}|xox[abprs]-[A-Za-z0-9\-]{10,}|"
                r"hv[sb]\.[A-Za-z0-9_\-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,})"), MASK),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}"), MASK),
    # name=value, name: value, "name": "value" and --name value: the value goes, the name
    # stays. A name followed only by a space is a flag, never a sentence ("the token expired").
    (re.compile(r"(?i)([\"']?" + _SECRET_NAME + r"[\"']?\s*[=:]\s*)" + _SECRET_VALUE),
     r"\1" + MASK),
    (re.compile(r"(?i)(--" + _SECRET_NAME + r"\s+)" + _SECRET_VALUE), r"\1" + MASK),
    (re.compile(r"\b[0-9a-f]{40}\b|\b[0-9a-f]{64}\b"), MASK),
)


def _harness_redactor():
    """The assistant's own redactor, from the image this relay runs in, or ``None``."""
    try:
        if "/opt/hermes" not in sys.path:
            sys.path.append("/opt/hermes")
        from agent.redact import redact_sensitive_text  # type: ignore
        redact_sensitive_text("probe", force=True)
        return redact_sensitive_text
    except Exception:  # noqa: BLE001 - any failure means this file's patterns work alone
        return None


_HARNESS_REDACT = _harness_redactor() if os.environ.get("RELAY_HARNESS_REDACTOR", "1") == "1" else None
REDACTOR = "harness+relay" if _HARNESS_REDACT is not None else "relay"


def scrub(text: str) -> str:
    """One relayed text with its secrets masked. Never raises; never returns it unmasked."""
    if _HARNESS_REDACT is not None:
        try:
            text = str(_HARNESS_REDACT(text, force=True))
        except Exception:  # noqa: BLE001 - this file's patterns still run below
            pass
    try:
        for pattern, put in _MASKS:
            text = pattern.sub(put, text)
    except Exception:  # noqa: BLE001 - a text that cannot be masked is not relayed
        return MASK
    return text


def shape_event(event: dict) -> dict | None:
    """One of the assistant's events as the app may have it, or ``None`` for one that stays here."""
    name = event.get("event")
    fields = EVENT_FIELDS.get(name) if isinstance(name, str) else None
    seq = event.get("seq")
    if fields is None or type(seq) is not int or seq < 0:
        return None
    out: dict = {"seq": seq, "event": name}
    at = event.get("timestamp")
    if isinstance(at, (int, float)) and not isinstance(at, bool):
        out["at"] = round(float(at), 3)
    for field, limit in fields.items():
        value = event.get(field)
        if limit == 0:
            if isinstance(value, bool) or (isinstance(value, (int, float))
                                           and abs(value) < 1e12):
                out[field] = value
            continue
        if not isinstance(value, str) or not value:
            continue
        # Masked BEFORE the cut, so a cut can never leave the first half of a secret.
        value = scrub(value)
        if len(value) > limit:
            out[field] = value[:limit]
            out.setdefault("cut", []).append(field)
        else:
            out[field] = value
    return out


def _trace_name(value: str) -> str:
    """A call or session id as the plugin names its file."""
    return _SAFE_NAME.sub("_", str(value))[:128]


def _kept(data: dict, head: int, tail: int) -> dict | None:
    """One kept text of the plugin as relayed fields, masked again and bounded again."""
    text = data.get("text")
    if not isinstance(text, str):
        return None
    out = {"text": scrub(text)[:head]}
    last = data.get("tail")
    if isinstance(last, str) and last:
        out["tail"] = scrub(last)[-tail:]
    for name in ("len", "omitted"):
        value = data.get(name)
        if type(value) is int and 0 <= value < 10 ** 12:
            out[name] = value
    return out


def tool_output(call_id: str, wait_s: float = 0.0) -> dict | None:
    """What the tool call ``call_id`` returned, as the plugin kept it, or ``None``."""
    if not TRACE_DIR or not call_id:
        return None
    path = os.path.join(TRACE_DIR, "tool", _trace_name(call_id) + ".json")
    deadline = time.monotonic() + wait_s
    while True:
        try:
            with open(path, "rb") as handle:
                raw = handle.read(TRACE_FILE_BYTES + 1)
            if len(raw) > TRACE_FILE_BYTES:
                return None
            data = json.loads(raw.decode("utf-8", "replace"))
            return _kept(data, TRACE_OUTPUT_HEAD, TRACE_OUTPUT_TAIL) \
                if isinstance(data, dict) else None
        except (OSError, ValueError):
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.05)


def thinking(session_id: str, since: float) -> list[dict]:
    """The model's thinking in ``session_id`` from ``since`` on: finished blocks, oldest
    first, then the one still being streamed. Bounded in number and in bytes."""
    if not TRACE_DIR or not session_id:
        return []
    base = os.path.join(TRACE_DIR, "think", _trace_name(session_id))
    blocks: list[dict] = []
    try:
        with open(base + ".jsonl", "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - THINKING_READ_BYTES))
            lines = handle.read().decode("utf-8", "replace").splitlines()
        if size > THINKING_READ_BYTES:
            lines = lines[1:]           # the first line may be the end of a longer one
    except OSError:
        lines = []
    live = None
    try:
        with open(base + ".live.json", "rb") as handle:
            live = handle.read(TRACE_FILE_BYTES).decode("utf-8", "replace")
    except OSError:
        pass
    for raw, is_live in [(line, False) for line in lines] + ([(live, True)] if live else []):
        try:
            data = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        at, ident = data.get("at"), data.get("id")
        if not isinstance(at, (int, float)) or isinstance(at, bool) or at < since \
                or not isinstance(ident, str) or not ident:
            continue
        kept = _kept(data, THINKING_TEXT, THINKING_TAIL)
        if kept is None or not kept["text"].strip():
            continue
        block = {"id": _trace_name(ident)[:96], "at": round(float(at), 3), **kept}
        if is_live:
            if any(b["id"] == block["id"] for b in blocks):
                continue            # it finished between the two reads
            block["live"] = True
        blocks.append(block)
    blocks = blocks[-THINKING_BLOCKS:]
    while blocks and len(json.dumps(blocks)) > THINKING_BYTES:
        blocks.pop(0)
    return blocks


def read_events(run_id: str, after: int, key: str) -> tuple[int, dict]:
    """One bounded read of what a run has published after event ``after``.

    Returns (status, page). ``last_seq`` is the newest event READ, relayed or not, so the
    next read starts after it; ``closed`` says the assistant ended the stream (the run is over and
    nothing more will come); ``gap`` says the assistant no longer had every event after ``after``;
    ``more`` says this page was cut at its size and the rest is still there to read.
    """
    target = urllib.parse.urlsplit(UPSTREAM)
    conn = http.client.HTTPConnection(target.hostname or "127.0.0.1", target.port or 80,
                                      timeout=UPSTREAM_TIMEOUT_S)
    page = {"events": [], "last_seq": after, "closed": False, "gap": False, "more": False}
    try:
        try:
            conn.request("GET", f"/v1/runs/{run_id}/events?last_seq={after:d}",
                         headers={"Authorization": "Bearer " + key,
                                  "Accept": "text/event-stream"})
            response = conn.getresponse()
        except (OSError, http.client.HTTPException):
            return 0, page
        if response.status != 200:
            return response.status, page
        if conn.sock is not None:
            conn.sock.settimeout(EVENTS_IDLE_S)
        deadline = time.monotonic() + EVENTS_TOTAL_S
        size = 0
        while time.monotonic() < deadline:
            try:
                line = response.readline(EVENTS_LINE_BYTES + 1)
            except (OSError, http.client.HTTPException):
                break               # nothing more for now (idle), or the stream broke
            if not line:
                break
            if len(line) > EVENTS_LINE_BYTES and not line.endswith(b"\n"):
                # One event too large to hold: nothing after it on this connection can be
                # trusted to start at a line, so this read ends and says events are missing.
                page["gap"] = True
                break
            text = line.decode("utf-8", "replace").strip()
            if text.startswith(":"):
                if "stream closed" in text:
                    page["closed"] = True
                    break
                continue
            if not text.startswith("data:"):
                continue
            try:
                event = json.loads(text[5:])
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            if event.get("event") == "replay.truncated":
                page["gap"] = True
                continue
            seq = event.get("seq")
            if type(seq) is not int or seq <= page["last_seq"]:
                continue
            shaped = shape_event(event)
            if shaped is not None and shaped["event"] == "tool.completed" and TRACE_DIR:
                # The assistant's own preview of a result is empty on this path; the
                # plugin's kept excerpt is the result the operator reads.
                # The plugin writes a result as the call ends, so a file can only be a moment
                # behind an event that was published just now. An older event with no file has
                # none (the plugin was off, or the file has aged out), and waiting for it would
                # spend this read's few seconds on every such call.
                at = event.get("timestamp")
                fresh = isinstance(at, (int, float)) and not isinstance(at, bool) \
                    and 0 <= time.time() - at < TRACE_WAIT_FRESH_S
                kept = tool_output(str(event.get("tool_call_id") or ""),
                                   TRACE_WAIT_S if fresh else 0.0)
                if kept is not None:
                    shaped["output"] = kept["text"]
                    for name in ("tail", "len", "omitted"):
                        if name in kept:
                            shaped["output_" + name] = kept[name]
            if shaped is not None:
                cost = len(json.dumps(shaped))
                if len(page["events"]) >= EVENTS_PAGE or size + cost > EVENTS_PAGE_BYTES:
                    page["more"] = True
                    break           # not consumed: the next read starts at this event
                page["events"].append(shaped)
                size += cost
            page["last_seq"] = seq
        else:
            page["more"] = True
    finally:
        conn.close()
    return 200, page


def _secret(path: str, what: str) -> str:
    try:
        with open(path, encoding="utf-8") as handle:
            value = handle.read().strip()
    except OSError as exc:
        raise SystemExit(f"console-chat-relay: cannot read the {what} file {path}: {exc.strerror}") from None
    if len(value) < 16 or re.search(r"\s", value):
        raise SystemExit(f"console-chat-relay: the {what} in {path} is missing or too short")
    return value


def upstream(method: str, path: str, key: str, body: bytes | None = None,
             headers: dict | None = None) -> tuple[int, bytes, dict]:
    """One call to the assistant. Returns (status, body, selected headers); 0 means unreachable."""
    sent = {"Authorization": "Bearer " + key}
    if body is not None:
        sent["Content-Type"] = "application/json"
    sent.update(headers or {})
    request = urllib.request.Request(UPSTREAM + path, data=body, method=method, headers=sent)
    try:
        with urllib.request.urlopen(request, timeout=UPSTREAM_TIMEOUT_S) as response:
            return response.status, response.read(MAX_REPLY + 1), dict(response.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(MAX_REPLY + 1), dict(exc.headers)
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
        return 0, b"", {}


class Relay(BaseHTTPRequestHandler):
    server_version = "console-chat-relay/1"
    protocol_version = "HTTP/1.1"
    relay_token = ""
    agent_key = ""

    # -- plumbing -----------------------------------------------------------------
    def log_message(self, fmt, *args):  # noqa: D401 - quiet by default; _done logs one line
        return

    def _done(self, status: int, payload: dict | bytes, extra: dict | None = None) -> None:
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)
        shape = re.sub(r"run_[A-Za-z0-9]+", "run_*", self.path.split("?", 1)[0])[:60]
        elapsed_ms = (time.monotonic() - self._started) * 1000
        sys.stderr.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} "
                         f"{self.command} {shape} -> {status} ({elapsed_ms:.0f} ms)\n")

    def _refuse(self, status: int, code: str, detail: str = "") -> None:
        self._done(status, {"error": code, "detail": detail})

    def _authorised(self) -> bool:
        given = self.headers.get("Authorization", "")
        ok = given.startswith("Bearer ") and hmac.compare_digest(
            given[7:].strip().encode(), self.relay_token.encode())
        if not ok:
            self._refuse(401, "unauthorised")
        return ok

    def _forward(self, status: int, body: bytes, headers: dict) -> None:
        if status == 0:
            return self._refuse(502, "assistant_unreachable", "the agent harness did not answer")
        if len(body) > MAX_REPLY:
            return self._refuse(502, "reply_too_large")
        extra = {}
        for name in ("Idempotency-Replayed", "Retry-After"):
            if headers.get(name):
                extra[name] = headers[name]
        self._done(status, body, extra)

    # -- routes -------------------------------------------------------------------
    def do_GET(self):  # noqa: N802
        self._started = time.monotonic()
        path = self.path.split("?", 1)[0]
        if path == "/health":
            status, _, _ = upstream("GET", "/health", self.agent_key)
            return self._done(200, {"relay": "ok", "assistant": "ok" if status == 200 else
                                    "unreachable" if status == 0 else f"http_{status}",
                                    "events": EVENTS_ENABLED, "steer": STEER_ENABLED,
                                    "redactor": REDACTOR})
        if not self._authorised():
            return None
        events = re.fullmatch(r"/v1/runs/([^/]+)/events", path)
        if EVENTS_ENABLED and events and RUN_ID.match(events.group(1)):
            return self._events(events.group(1))
        match = re.fullmatch(r"/v1/runs/([^/]+)", path)
        if match and RUN_ID.match(match.group(1)):
            return self._forward(*upstream("GET", "/v1/runs/" + match.group(1), self.agent_key))
        return self._refuse(404, "not_found")

    def _events(self, run_id: str):
        """What one run has done since event ``after``: one bounded page."""
        query = urllib.parse.parse_qs(self.path.partition("?")[2], keep_blank_values=True)
        if set(query) - {"after"} or len(query.get("after", [])) > 1:
            return self._refuse(400, "invalid_fields", "send after, or nothing")
        raw = query.get("after", ["-1"])[0]
        if not re.fullmatch(r"-1|[0-9]{1,12}", raw):
            return self._refuse(400, "invalid_after", "after is the last_seq of an earlier page")
        status, page = read_events(run_id, int(raw), self.agent_key)
        if status == 0:
            return self._refuse(502, "harness_unreachable", "the agent harness did not answer")
        if status == 404:
            return self._refuse(404, "no_such_run", "The assistant no longer holds this run's events")
        if status != 200:
            return self._refuse(502, "harness_refused", f"the agent harness answered {status:d}")
        if TRACE_DIR:
            # the model's thinking for this run. It is not on the assistant's stream, so
            # it has no place in `events`; the app stores it beside them by its time. The
            # run's own status says which session it ran in and when it began. A read that
            # fails adds nothing and never fails the page.
            try:
                code, raw, _headers = upstream("GET", "/v1/runs/" + run_id, self.agent_key)
                held = json.loads(raw) if code == 200 else {}
                session = held.get("session_id") or run_id
                began = held.get("created_at")
                if isinstance(session, str) and isinstance(began, (int, float)):
                    blocks = thinking(session, float(began) - 1.0)
                    if blocks:
                        page["thinking"] = blocks
            except Exception:  # noqa: BLE001
                pass
        return self._done(200, page)

    def _steer(self, run_id: str):
        """Add one text to one working run. The assistant decides whether it takes it:
        200 when it did, 409 when that run is not working. Nothing but the text is sent."""
        try:
            length = int(self.headers.get("Content-Length", "") or 0)
        except ValueError:
            return self._refuse(411, "length_required")
        if length < 2 or length > 4 * MAX_STEER + 64:
            return self._refuse(413, "body_too_large")
        try:
            body = json.loads(self.rfile.read(length))
        except ValueError:
            return self._refuse(400, "invalid_json")
        if not isinstance(body, dict) or set(body) != {"input"}:
            return self._refuse(400, "invalid_fields", "send input and nothing else")
        text = body["input"]
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_STEER:
            return self._refuse(400, "invalid_input",
                                f"input is 1 to {MAX_STEER} characters of text")
        return self._forward(*upstream("POST", f"/v1/runs/{run_id}/steer", self.agent_key,
                                       json.dumps({"input": text}).encode()))

    def _control(self, run_id: str, what: str):
        """The operator's answer to one approval prompt, or a stop, for one run.

        The harness's approval requests arrive in the Chat tab. An answer is one of its own
        four (`once`, `session`, `always`, `deny`) for one named request, never "all of them",
        and a stop takes no fields. Nothing else about a run can be changed from here (no
        steering, no model, no other session).
        """
        try:
            length = int(self.headers.get("Content-Length", "") or 0)
        except ValueError:
            return self._refuse(411, "length_required")
        if length > 4096:
            return self._refuse(413, "body_too_large")
        try:
            body = json.loads(self.rfile.read(length)) if length else {}
        except ValueError:
            return self._refuse(400, "invalid_json")
        if not isinstance(body, dict):
            return self._refuse(400, "invalid_fields")
        if what == "stop":
            if body:
                return self._refuse(400, "invalid_fields", "a stop takes no fields")
            return self._forward(*upstream("POST", f"/v1/runs/{run_id}/stop", self.agent_key,
                                           b"{}"))
        if not set(body) <= {"choice", "request_id", "execution_generation"}:
            return self._refuse(400, "invalid_fields",
                                "send choice, request_id and execution_generation")
        choice = body.get("choice")
        if choice not in APPROVAL_CHOICES:
            return self._refuse(400, "invalid_choice", "choice is once, session, always or deny")
        request_id = body.get("request_id")
        if not isinstance(request_id, str) or not APPROVAL_REQUEST_ID.match(request_id):
            return self._refuse(400, "invalid_request_id",
                                "name the exact approval request being answered")
        sent = {"choice": choice, "request_id": request_id}
        if "execution_generation" in body:
            generation = body["execution_generation"]
            if type(generation) is not int or not 0 <= generation < 2 ** 31:
                return self._refuse(400, "invalid_generation",
                                    "execution_generation is the whole number the agent harness published")
            sent["execution_generation"] = generation
        return self._forward(*upstream(
            "POST", f"/v1/runs/{run_id}/approval", self.agent_key, json.dumps(sent).encode()))

    def do_POST(self):  # noqa: N802
        self._started = time.monotonic()
        path = self.path.split("?", 1)[0]
        if not self._authorised():
            return None
        control = re.fullmatch(r"/v1/runs/([^/]+)/(approval|stop)", path)
        if control and RUN_ID.match(control.group(1)):
            return self._control(control.group(1), control.group(2))
        steer = re.fullmatch(r"/v1/runs/([^/]+)/steer", path)
        if STEER_ENABLED and steer and RUN_ID.match(steer.group(1)):
            return self._steer(steer.group(1))
        if path != "/v1/runs":
            return self._refuse(404, "not_found")
        key = self.headers.get("Idempotency-Key", "")
        if not IDEMPOTENCY.match(key):
            return self._refuse(400, "idempotency_key_required",
                                "send Idempotency-Key: 8-128 of A-Z a-z 0-9 _ . : -")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._refuse(411, "length_required")
        if length < 2 or length > MAX_BODY_WITH_IMAGES:
            return self._refuse(413, "body_too_large")
        try:
            body = json.loads(self.rfile.read(length))
        except ValueError:
            return self._refuse(400, "invalid_json")
        if isinstance(body, dict) and not body.get("images") and length > MAX_BODY:
            return self._refuse(413, "body_too_large")
        if not isinstance(body, dict) \
                or not set(body) <= {"input", "session_id", "images", "instructions"}:
            return self._refuse(400, "invalid_fields",
                                "send input and, optionally, session_id, images and instructions")
        instructions = body.get("instructions")
        if instructions is not None and (not isinstance(instructions, str)
                                         or not instructions.strip()
                                         or len(instructions) > MAX_INSTRUCTIONS):
            return self._refuse(400, "invalid_instructions",
                                f"instructions is text of at most {MAX_INSTRUCTIONS} characters")
        images = body.get("images", [])
        if not isinstance(images, list) or len(images) > MAX_IMAGES \
                or any(not isinstance(item, str) or len(item) > MAX_IMAGE_CHARS
                       or not IMAGE_DATA_URL.match(item) for item in images):
            return self._refuse(400, "invalid_images",
                                "images is at most 4 data: URLs of PNG, JPEG, WebP or GIF")
        text = body.get("input")
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_INPUT:
            return self._refuse(400, "invalid_input")
        session = body.get("session_id")
        if session is not None and (not isinstance(session, str) or not SESSION_ID.match(session)):
            return self._refuse(400, "invalid_session_id")
        # Images and files in Chat: the harness API takes an image as an `image_url` part of
        # one user message, so a message with images is sent in that shape and a message
        # without them is sent as a plain string.
        payload = {"input": text if not images else [{"role": "user", "content": (
            [{"type": "text", "text": text}]
            + [{"type": "image_url", "image_url": {"url": item}} for item in images])}]}
        headers = {"Idempotency-Key": key}
        if instructions:
            # The assistant reads `instructions` as this turn's own system text. It adds
            # to what it is told; it cannot grant a tool or answer an approval.
            payload["instructions"] = instructions
        if session:
            payload["session_id"] = session
            headers["X-Hermes-Session-Id"] = session
        return self._forward(*upstream("POST", "/v1/runs", self.agent_key,
                                       json.dumps(payload).encode(), headers))

    def _no(self):
        self._started = time.monotonic()
        # A request with no valid token is refused as unauthorised even here, so the answer
        # says why it was refused instead of naming a method the caller never got past.
        if not self._authorised_quiet():
            return self._refuse(401, "unauthorised")
        return self._refuse(405, "method_not_allowed")

    def _authorised_quiet(self) -> bool:
        given = self.headers.get("Authorization", "")
        return given.startswith("Bearer ") and hmac.compare_digest(
            given[7:].strip().encode(), self.relay_token.encode())

    do_PUT = do_PATCH = do_DELETE = _no  # noqa: N815


def _watchdog(key: str) -> None:
    """Leave when the assistant has not answered for EXIT_AFTER_DOWN_S (see the constant)."""
    down_since = None
    while True:
        time.sleep(5)
        status, _, _ = upstream("GET", "/health", key)
        # Only "nothing listening" counts: a slow or erroring assistant is still running, and
        # leaving then would turn its cold start into this relay restarting in a loop.
        if status != 0:
            down_since = None
            continue
        down_since = down_since or time.monotonic()
        if time.monotonic() - down_since >= EXIT_AFTER_DOWN_S:
            sys.stderr.write("console-chat-relay: agent harness unreachable for "
                             f"{EXIT_AFTER_DOWN_S:.0f} s; exiting so the "
                             "restart policy rejoins its network namespace\n")
            os._exit(3)


def main() -> int:
    if not re.fullmatch(r"https?://[^\s/]+(?:/\S*)?", UPSTREAM):
        raise SystemExit("console-chat-relay: RELAY_AGENT_UPSTREAM is not set to the address of an agent "
                         "harness (http://host:port). Set LO_CONSOLE_AGENT_UPSTREAM for the assistant "
                         "profile; the relay does not start without one.")
    Relay.relay_token = _secret(RELAY_TOKEN_FILE, "relay token")
    Relay.agent_key = _secret(RELAY_AGENT_KEY_FILE, "agent harness key")
    server = ThreadingHTTPServer((BIND, PORT), Relay)
    server.daemon_threads = True
    if EXIT_AFTER_DOWN_S > 0:
        import threading
        threading.Thread(target=_watchdog, args=(Relay.agent_key,), daemon=True).start()
    sys.stderr.write(f"console-chat-relay: listening on {BIND}:{PORT}, forwarding to {UPSTREAM}; "
                     f"events {'on' if EVENTS_ENABLED else 'off'}, "
                     f"steer {'on' if STEER_ENABLED else 'off'}, masking by {REDACTOR}\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
