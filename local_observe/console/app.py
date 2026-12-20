"""local-observe Console: the console app and its Web Push delivery path.

Serves the installable console page and runs the real Web Push machinery on the
console host:

    GET  /vapid-public-key        the VAPID application-server public key
    GET  /health                  liveness (container + subscription count)
    GET  /                        the installable console page (static/)
    POST /subscribe               a browser registers a push subscription
    POST /api/send                the agent harness -> real RFC 8291 + VAPID send
    POST /api/decision            a notification press -> the harness approval webhook
    POST /api/canary              send a test E2E push (the daily liveness canary)

``/api/send`` is the production implementation of the ``WebPushRail``
``api("send_push", ...)`` seam: it takes the approval card structure the rail
produced, resolves the device's push subscription, and calls
``webpush.send_push`` which E2E-encrypts the payload (RFC 8291) and signs it
(VAPID) before the bytes leave this container.

``/api/decision`` is where the phone's press lands, and it is the one route here
that turns a browser request into a HUMAN APPROVAL. So it authenticates a human
before it speaks to the agent harness at all: the caller's own native operator
credential is verified against the installation's identity endpoint
(``LO_CONSOLE_HUMAN_IDENTITY_URL``) and that same credential is then relayed to
the agent harness, which verifies it AGAIN with its own human verifier — this
container's verdict is a fast local door, never the evidence the harness accepts.
``/api/legacy-review/<id>`` is the matching read: the harness's own record of the
exact pending operation, shown to the operator before any press, and the only
place a press can get its ``request_hash`` — the harness's proof of the exact
operation it issued that push against. The decision body is therefore
``{"action": ..., "request_hash": ...}`` and nothing else; this container checks
the shape and forwards the proof unchanged, and the harness — not this file —
decides whether that hash is the one it handed out, still live, still bound to
the queued operation. ``LO_CONSOLE_WEBHOOK_SECRET`` is a transport credential —
it proves which process forwarded a press, never that a person pressed anything —
so it is added only AFTER that verification, never on the strength of a header's
presence, a device name or a ``role`` field in a body, and never over a hop that
would put an operator login on a plain wire. An unverified press is refused here
and the approval queue never sees it.

Secrets never appear in this file — the VAPID keypair and the harness webhook
shared secret are read from the environment (``.env``), VAPID keys auto-
generated + persisted on first boot when unset.
"""

from __future__ import annotations

import http.client
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import inbox
import naming
import settings
import terminals
import webpush

STATIC = Path(__file__).resolve().parent / "static"
PORT = int(os.environ.get("LO_CONSOLE_PORT", "4178"))
# Allowlist of device names this container will push to / accept decisions for.
DEVICES = {
    d.strip()
    for d in os.environ.get("LO_CONSOLE_DEVICES", "").split(",")
    if d.strip()
}
#: The VAPID contact a push service may use to reach this installation (a mailto: or https:
#: URL). There is no default: with it unset, nothing is pushed and the inbox still works.
SUBJECT = os.environ.get("LO_CONSOLE_SUBJECT", "").strip()
SUBSCRIPTIONS_FILE = Path(os.environ.get("LO_CONSOLE_STORE", "/data/subscriptions.json"))
VAPID_KEY_FILE = Path(os.environ.get("LO_CONSOLE_KEYS", "/data/vapid.json"))
# The agent harness approval webhook. Empty -> log-only (the
# decision is still received; pointing the rail at the harness is a deploy step).
LO_CONSOLE_WEBHOOK_BASE = os.environ.get("LO_CONSOLE_WEBHOOK_BASE", "")
LO_CONSOLE_WEBHOOK_SECRET = os.environ.get("LO_CONSOLE_WEBHOOK_SECRET", "")
LO_CONSOLE_WEBHOOK_SOURCE = os.environ.get("LO_CONSOLE_WEBHOOK_SOURCE", "lo-console")
# Separate service-job approval namespace on the existing MCP process. The
# browser's native operator credential is forwarded unchanged; this server
# never adds the harness webhook secret or claims a caller-supplied human role.
SERVICE_JOBS_BASE = os.environ.get("LO_CONSOLE_SERVICE_JOBS_URL", "").rstrip('/')
if SERVICE_JOBS_BASE:
    parsed = urlparse(SERVICE_JOBS_BASE)
    if (parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username
            or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('', '/')):
        raise ValueError('LO_CONSOLE_SERVICE_JOBS_URL must name the configured MCP origin')

# ── the inbox: Needs you / Running ────────────────────────────────────────────
# OFF by default, and off means absent: with the switch unset every inbox route is
# a 404 and static/index.html is served byte for byte as it is in the image, so an
# installation that does not enable it carries nothing of these views. On, the two
# views answer from one SQLite file on the same /data volume, behind the operator's
# existing sign-in for a person and a per-run token for an agent. The switch itself
# is LO_CONSOLE_INBOX_ENABLED: unset, or any value but 1/true/yes/on, means off.
INBOX_ENABLED = os.environ.get("LO_CONSOLE_INBOX_ENABLED", "").strip().lower() in (
    "1", "true", "yes", "on")
INBOX_DB = Path(os.environ.get("LO_CONSOLE_INBOX_DB", "/data/inbox.sqlite3"))
#: Where a link into the console starts. The summary route hands a reader an absolute
#: link, so it has to know the address the phone uses rather than the container's.
PUBLIC_URL = os.environ.get("LO_CONSOLE_PUBLIC_URL", "").strip().rstrip("/")
if PUBLIC_URL:
    _public = urlparse(PUBLIC_URL)
    if (_public.scheme not in ("http", "https") or not _public.hostname
            or _public.username or _public.password or _public.query
            or _public.fragment or _public.path not in ("", "/")):
        raise ValueError("LO_CONSOLE_PUBLIC_URL must name the console's origin, "
                         "for example https://console.example")
#: Whether a newly opened blocking question wakes the phone. On unless it is exactly
#: "0": one push per question, and the Chat notice is written either way.
INBOX_PUSH = os.environ.get("LO_CONSOLE_INBOX_PUSH", "").strip() != "0"
#: The reader credential for ``GET /api/inbox/summary``: one bearer token per
#: reader, stored as the sha256 of the token in a file of the same shape as the
#: chat's producers.json. Read on every request, so adding or removing a reader
#: needs no restart. A missing, unreadable or malformed file is NO reader — rather
#: than a reader of no tokens — and the route then answers 401.
INBOX_READERS_FILE = Path(os.environ.get("LO_CONSOLE_INBOX_READERS_FILE",
                                         "/run/console-chat/readers.json"))
READER_NAME = re.compile(r"[a-z][a-z0-9-]{1,31}")
READER_DIGEST = re.compile(r"[0-9a-f]{64}")
#: How many rows the read-only summary repeats. A list at the cap may have been cut,
#: so the answer says ``truncated`` rather than present the tail as the whole record.
SUMMARY_LIMIT = 200


def _inbox_seconds(name: str, default: float) -> float:
    """One positive seconds setting, refused at boot rather than mis-reported later."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return float(default)
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{name} must be a number of seconds") from None
    if value <= 0:
        raise ValueError(f"{name} must be greater than zero")
    return value


#: A run silent for longer than this is shown as having made no contact since its
#: last event, and — with no terminal event — as an unknown outcome.
INBOX_STALE_AFTER_S = _inbox_seconds("LO_CONSOLE_INBOX_STALE_AFTER_S", 1800)
#: A saved answer the original session has not acknowledged for longer than this is
#: shown as an unconfirmed delivery. There is still no expiry: the request and the
#: answer stay readable and answerable for as long as the record exists.
INBOX_UNCONFIRMED_AFTER_S = _inbox_seconds("LO_CONSOLE_INBOX_UNCONFIRMED_AFTER_S", 600)
#: Optional file holding a mint token, read on every request so rotating it needs no
#: restart. It grants one thing — minting a job's run token — and nothing else.
INBOX_ADMIN_TOKEN_FILE = Path(os.environ.get("LO_CONSOLE_INBOX_ADMIN_TOKEN_FILE", "")) \
    if os.environ.get("LO_CONSOLE_INBOX_ADMIN_TOKEN_FILE", "").strip() else None
INBOX = inbox.Inbox(INBOX_DB, stale_after_s=INBOX_STALE_AFTER_S,
                    unconfirmed_after_s=INBOX_UNCONFIRMED_AFTER_S) if INBOX_ENABLED else None


def _push_card(card: dict) -> dict:
    """Send one card to every enrolled device, through the same send /api/send uses.

    A refused or failing device is counted, never raised: the thing being notified is
    already stored, and a push service having a bad minute must not undo it. Both of the
    app's own notifications go through here and carry nothing of their own: the chat one
    says a message arrived, and the inbox one says something needs the operator.
    """
    if not SUBJECT:
        # No push contact is configured, so nothing may be signed. The item is stored and
        # shows in the console; only the wake-up is missing.
        return {"sent": 0, "failed": 0}
    plaintext = _b64_json(card)
    sent = failed = 0
    for device in subs.ids():
        sub = subs.get(device)
        try:
            webpush.send_push(sub["endpoint"], sub["p256dh"], sub["auth"], plaintext,
                              VAPID_PRIVATE, VAPID_PUBLIC, SUBJECT)
            sent += 1
        except Exception:  # noqa: BLE001 - a push failure must not fail the caller
            failed += 1
    return {"sent": sent, "failed": failed}


def _push_chat_approval(approval: dict) -> dict:
    """One notification when the assistant asks to run a command: no command text on the lock screen."""
    return _push_card({"tag": "chat-approval", "title": naming.display_name(),
                       "body": [f"{naming.display_name()} is asking to run a command"],
                       "url": "/?chat=" + str(approval.get("message_id") or "")})

def _push_inbox_notice(message: dict) -> dict:
    """One notification for a newly opened blocking question.

    Title, one line of body and the link only: no request text and no job title, so the
    lock screen says nothing the operator has to be told twice when the question is opened.
    """
    return _push_card({"tag": "inbox", "title": naming.display_name(), "body": ["Something needs you"],
                       "url": str(message.get("link") or "/")})

# ── the chat: the conversation with the assistant ────────────────────────────
# OFF by default, and off means absent: with the switch unset every chat route is a
# 404, /chat.js and /chat.css answer 404 and static/index.html is served byte for byte
# as it is in the image, exactly as the inbox switch behaves. On, the Chat tab stores
# the conversation in its own SQLite file on the same /data volume, behind the
# operator's existing sign-in, and one background thread carries each message to the
# assistant through the relay in its own network namespace. Chat on needs the inbox
# on: the tab is one of the console's tabs.
CHAT_ENABLED = os.environ.get("LO_CONSOLE_CHAT_ENABLED", "").strip().lower() in (
    "1", "true", "yes", "on")
if CHAT_ENABLED and not INBOX_ENABLED:
    raise ValueError(
        "LO_CONSOLE_CHAT_ENABLED needs LO_CONSOLE_INBOX_ENABLED: the Chat tab is one of the console's "
        "tabs, so chat on with the inbox off would leave a conversation with no console. "
        "Turn LO_CONSOLE_INBOX_ENABLED on as well.")
CHAT_DB = Path(os.environ.get("LO_CONSOLE_CHAT_DB", "/data/chat.sqlite3"))
#: Where the chat relay listens. There is no default: an installation names its own relay.
CHAT_RELAY_URL = os.environ.get("LO_CONSOLE_CHAT_RELAY_URL", "").strip().rstrip("/")
CHAT_RELAY_TOKEN_FILE = Path(os.environ.get("LO_CONSOLE_CHAT_RELAY_TOKEN_FILE",
                                           "/run/console-chat/relay.token"))
CHAT_PRODUCERS_FILE = Path(os.environ.get("LO_CONSOLE_CHAT_PRODUCERS_FILE",
                                          "/run/console-chat/producers.json"))


def _chat_switch(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


#: Three optional Chat features, each off unless its switch is set, and absent when off: its
#: route answers 404 and the page shows no control for it. TRACE stores and shows the tool
#: calls of a turn; REASONING adds the model's own published reasoning to that record (it
#: needs TRACE); STEER lets the operator add text to a turn while the assistant works on it.
#: The relay has its own two switches (RELAY_EVENTS, RELAY_STEER): a switch on here with the
#: relay's off shows a control that reads nothing or an addition that is refused, never
#: something wider.
CHAT_FEATURES = {"trace": _chat_switch("LO_CONSOLE_CHAT_TRACE_ENABLED"),
                 "reasoning": _chat_switch("LO_CONSOLE_CHAT_REASONING_ENABLED"),
                 "steer": _chat_switch("LO_CONSOLE_CHAT_STEER_ENABLED")}
if CHAT_FEATURES["reasoning"] and not CHAT_FEATURES["trace"]:
    raise ValueError("LO_CONSOLE_CHAT_REASONING_ENABLED needs LO_CONSOLE_CHAT_TRACE_ENABLED: reasoning "
                     "is stored and shown as part of a turn's trace")

#: The chat module is imported only when the switch is on, exactly as the inbox assets
#: are served only when it is on: with chat off, a tree or image that has no chat.py
#: still serves the console page unchanged. On, the image must ship chat.py (the build
#: copies it), or this is a boot failure with a plain reason rather than a Chat tab
#: with nothing behind it.
#: None with Chat off, so shutdown and the chat routes can ask whether there is an engine.
CHAT_ENGINE = None
if CHAT_ENABLED:
    try:
        import chat
    except ImportError as missing:
        raise ValueError(
            "LO_CONSOLE_CHAT_ENABLED is on but this image does not ship chat.py; rebuild and "
            "deploy the image before turning chat on") from missing
    _relay_origin = urlparse(CHAT_RELAY_URL)
    if (_relay_origin.scheme not in ("http", "https") or not _relay_origin.hostname
            or _relay_origin.username or _relay_origin.password or _relay_origin.query
            or _relay_origin.fragment or _relay_origin.path not in ("", "/")):
        raise ValueError("LO_CONSOLE_CHAT_RELAY_URL must name the chat relay's origin, "
                         "for example http://relay.example:8643")

    #: Chat route shapes. Every id is minted in one shape, and a path that does not match
    #: is a 404 — never a broader handler that guesses.
    CHAT_THREADS = "/api/service-jobs/chat/threads"
    CHAT_THREAD_MESSAGES = re.compile(
        r"/api/service-jobs/chat/threads/(?P<thread>" + chat.THREAD_ID + r")/messages")
    CHAT_MESSAGE = re.compile(
        r"/api/service-jobs/chat/messages/(?P<message>" + chat.MESSAGE_ID + r")")
    CHAT_RETRY = re.compile(
        r"/api/service-jobs/chat/messages/(?P<message>" + chat.MESSAGE_ID + r")/retry")
    CHAT_ATTACHMENTS = "/api/service-jobs/chat/attachments"
    CHAT_ATTACHMENT = re.compile(
        r"/api/service-jobs/chat/attachments/(?P<attachment>" + chat.ATTACHMENT_ID + r")")
    CHAT_APPROVAL = re.compile(
        r"/api/service-jobs/chat/messages/(?P<message>" + chat.MESSAGE_ID + r")/approval")
    CHAT_STOP = re.compile(
        r"/api/service-jobs/chat/messages/(?P<message>" + chat.MESSAGE_ID + r")/stop")
    CHAT_TRACE = re.compile(
        r"/api/service-jobs/chat/messages/(?P<message>" + chat.MESSAGE_ID + r")/trace")
    CHAT_STEER = re.compile(
        r"/api/service-jobs/chat/messages/(?P<message>" + chat.MESSAGE_ID + r")/steer")
    CHAT_PRODUCER_MESSAGES = "/api/chat/producer/messages"
    CHAT_PRODUCER_REVISE = re.compile(
        r"/api/chat/producer/messages/(?P<message>" + chat.MESSAGE_ID + r")/revise")

    def _push_chat_message(message_id: str) -> dict:
        """One notification to every enrolled device, through the same send /api/send uses.

        The payload carries no message text, no producer name of the producer's own, and
        no link but the one that opens this message, so a producer can wake the phone
        without putting anything of its own on the lock screen. A failed send never fails
        the message: the counts are reported and the transcript keeps the message either way.
        """
        return _push_card({"tag": "chat", "title": naming.display_name(), "body": ["New message"],
                           "url": "/?chat=" + message_id})

    CHAT = chat.Chat(CHAT_DB, push=_push_chat_message,
                     notice_push=_push_inbox_notice if INBOX_PUSH else None,
                     approval_push=_push_chat_approval, features=CHAT_FEATURES)
    CHAT_PRODUCERS = chat.Producers(CHAT_PRODUCERS_FILE)
    # Once a minute, and at once after a start, the engine asks the relay whether the
    # assistant is there, so Chat does not say "state unknown" until the next send.
    CHAT_ENGINE = chat.Engine(CHAT, chat.Relay(CHAT_RELAY_URL, CHAT_RELAY_TOKEN_FILE),
                              health_every_s=60.0,
                              instructions=lambda: SETTINGS.instructions())

    def inject_chat_head(html: str) -> str:
        """The shell with chat's two assets, directly after the inbox's head markup.

        Chat adds no server-side markup of its own: ``chat.js`` builds the tab and the
        panel in the DOM at run time, and a shell that lost the inbox markup chat follows
        is a failure rather than a page with a tab and no code behind it.
        """
        if chat.HEAD_ANCHOR not in html:
            raise ValueError("the console shell lost the inbox head markup chat follows")
        return html.replace(chat.HEAD_ANCHOR,
                            chat.HEAD_ANCHOR + "\n  " + chat.HEAD_MARKUP, 1)


#: Where ``static/index.html`` receives the installation's page settings.
PRESENTATION_MARKER = "<!-- LO_CONSOLE_PRESENTATION -->"


def page_settings() -> dict:
    """What the page needs before sign-in: names, allowed link domains, push device names.

    Nothing here is secret: the assistant's display name is shown on the sign-in form, and
    the other two only narrow what the page offers. The server enforces both again.
    """
    domains = list(chat.link_domains()) if CHAT_ENABLED else []
    return {"product": naming.PRODUCT_NAME, "assistant": naming.display_name(),
            "assistant_id": naming.ASSISTANT_ID, "link_domains": domains,
            "devices": sorted(DEVICES),
            **({"evidence_url": os.environ["LO_CONSOLE_EVIDENCE_URL"]}
               if re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/?",
                               os.environ.get("LO_CONSOLE_EVIDENCE_URL", "")) else {})}


def inject_presentation(html: str) -> str:
    """The shell with one ``<meta name="lo-console">`` tag carrying ``page_settings()``.

    The JSON is HTML-escaped into the attribute, so a display name cannot close the tag. A
    shell without the marker is served as it is: the scripts then use their defaults.
    """
    settings = json.dumps(page_settings(), ensure_ascii=True, separators=(",", ":"))
    escaped = (settings.replace("&", "&amp;").replace('"', "&quot;")
               .replace("<", "&lt;").replace(">", "&gt;"))
    return html.replace(PRESENTATION_MARKER,
                        f'<meta name="lo-console" content="{escaped}" />', 1)


#: Route shapes. Every id is minted by inbox.py in one shape, and a path that does
#: not match is a 404 — never a broader handler that guesses.
INBOX_OWNER_GET = re.compile(
    r"/api/service-jobs/inbox/(needs|requests/" + inbox.REQUEST_ID + r")")
INBOX_OWNER_ANSWER = re.compile(
    r"/api/service-jobs/inbox/requests/(?P<request>" + inbox.REQUEST_ID + r")/answer")
INBOX_OWNER_REVOKE = re.compile(
    r"/api/service-jobs/inbox/tokens/(?P<token>" + inbox.TOKEN_ID + r")/revoke")
INBOX_JOB_RUNS = re.compile(r"/api/inbox/jobs/(?P<job>" + inbox.JOB_ID + r")/runs")
INBOX_RUN_EVENT = re.compile(
    r"/api/inbox/runs/(?P<run>" + inbox.RUN_ID + r")/(?P<what>events|requests)")
INBOX_RUN_ANSWERS = re.compile(
    r"/api/inbox/runs/(?P<run>" + inbox.RUN_ID + r")/answers")
INBOX_RUN_ACK = re.compile(
    r"/api/inbox/runs/(?P<run>" + inbox.RUN_ID + r")/answers/(?P<answer>"
    + inbox.ANSWER_ID + r")/ack")
INBOX_REQUEST_ACTION = re.compile(
    r"/api/inbox/requests/(?P<request>" + inbox.REQUEST_ID + r")/(?P<what>withdraw|supersede)")
#: The live view between a launcher and the app. The producer route is the agent's,
#: the two operator routes follow the inbox's own verifier; a run that publishes
#: nothing changes nothing.
INBOX_RUN_ACTIVITY = re.compile(
    r"/api/inbox/runs/(?P<run>" + inbox.RUN_ID + r")/activity")
INBOX_OWNER_LIVE = "/api/service-jobs/inbox/live"
#: Subscription usage and the per-provider comparison. The app has no route to the
#: metrics store and holds no credential for it: a timer on the console host writes
#: this one file and the app reads it. Unset, or a file that is not there, means the
#: page says usage is not available; it never shows numbers it did not read, and a
#: snapshot older than ``USAGE_STALE_S`` is shown as not current. Each plan names its
#: provider in ``vendor``, so the file is the installation's provider list: a provider
#: this app does not know is passed through and rendered like the others. A cost the
#: snapshot leaves out (null) is unknown, never zero.
INBOX_OWNER_USAGE = "/api/service-jobs/inbox/usage"
USAGE_FILE = os.environ.get("LO_CONSOLE_USAGE_FILE", "").strip()
USAGE_MAX_BYTES = 512 * 1024
#: The snapshot is written every five minutes; older than this it is shown as not current.
USAGE_STALE_S = 20 * 60


def read_usage(now: float | None = None) -> dict:
    """The usage snapshot as the page gets it, or why there is none. Never raises."""
    if not USAGE_FILE:
        return {"available": False, "reason": "usage is not set up on this app"}
    try:
        with open(USAGE_FILE, "rb") as handle:
            raw = handle.read(USAGE_MAX_BYTES + 1)
    except OSError:
        return {"available": False, "reason": "no usage reading has been written yet"}
    if len(raw) > USAGE_MAX_BYTES:
        return {"available": False, "reason": "the usage reading is larger than this app reads"}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {"available": False, "reason": "the usage reading could not be read"}
    if not isinstance(data, dict) or not isinstance(data.get("generated_at"), (int, float)):
        return {"available": False, "reason": "the usage reading could not be read"}
    age = max(0, int((time.time() if now is None else now) - float(data["generated_at"])))
    return {"available": True, "age_s": age, "stale": age > USAGE_STALE_S, "usage": data}
#: Terminals: tmux sessions on a destination host, shown in the Terminals tab. See
#: terminals.py. Every route is the operator's, behind the same sign-in as the inbox;
#: TERMINAL_TTY is the destination's web terminal (ttyd), which the app relays to only
#: after that sign-in, so nothing reaches a shell without it.
TERMINALS = terminals.Terminals.from_env()
TERMINALS_LIST = "/api/service-jobs/terminals"


#: Settings and the order of the terminal list. See settings.py.
#: Every route is the operator's, behind the same sign-in as the inbox. The file lives on the
#: /data volume beside the two databases, so the backup that covers them covers it.
def _server_view() -> list[dict]:
    """What this server was started with, as on/off facts and names. Read-only by design:
    each is a start-time switch, changed in the service's environment and applied by a
    restart. Never an address, a token or a file's
    content."""
    def row(name, label, value, where="the console's environment, then restart it"):
        return {"name": name, "label": label, "value": value, "where": where}

    relay = "the relay's environment, then restart the relay"
    return [
        row("LO_CONSOLE_INBOX_ENABLED", "Needs you, Running, Terminals and Usage tabs", INBOX_ENABLED),
        row("LO_CONSOLE_CHAT_ENABLED", "Chat tab", CHAT_ENABLED),
        row("LO_CONSOLE_CHAT_TRACE_ENABLED", "Chat: what the assistant's tools did, per turn",
            CHAT_ENABLED and CHAT_FEATURES["trace"]),
        row("LO_CONSOLE_CHAT_REASONING_ENABLED", "Chat: the model's thinking, per turn",
            CHAT_ENABLED and CHAT_FEATURES["reasoning"]),
        row("LO_CONSOLE_CHAT_STEER_ENABLED", "Chat: add to a turn while the assistant works",
            CHAT_ENABLED and CHAT_FEATURES["steer"]),
        row("LO_CONSOLE_INBOX_PUSH", "One notification when a blocking question opens", INBOX_PUSH),
        row("LO_CONSOLE_TERMINAL_HOSTS", "Terminal destinations",
            ", ".join(sorted(TERMINALS.hosts)) or "none"),
        row("RELAY_EVENTS / RELAY_STEER / RELAY_TRACE_DIR",
            "The relay's own switches for the three Chat rows above (both sides must be on)",
            "set on the relay", relay),
    ]


SETTINGS = settings.Settings(
    Path(os.environ.get("LO_CONSOLE_PREFERENCES_FILE", "/data/settings.json")), server=_server_view,
    memory_dir=os.environ.get("LO_CONSOLE_ASSISTANT_MEMORY_DIR", "/run/assistant-memory"),
    memory_limits={"MEMORY.md": int(os.environ.get("LO_CONSOLE_ASSISTANT_MEMORY_LIMIT", "4000")),
                   "USER.md": int(os.environ.get("LO_CONSOLE_ASSISTANT_USER_LIMIT", "1375"))})
SETTINGS_PATH = "/api/service-jobs/settings"
SETTINGS_PREFS = "/api/service-jobs/settings/prefs"
SETTINGS_ORDER = "/api/service-jobs/settings/terminal-order"
SETTINGS_REQUIREMENTS = "/api/service-jobs/settings/requirements"
SETTINGS_REQUIREMENT = re.compile(
    r"/api/service-jobs/settings/requirements/(?P<id>" + settings.REQUIREMENT_ID + r")")
#: Layout notes: add one, remove one, or clear the list.
SETTINGS_LAYOUT = "/api/service-jobs/settings/layout-notes"
SETTINGS_LAYOUT_NOTE = re.compile(
    r"/api/service-jobs/settings/layout-notes/(?P<id>" + settings.LAYOUT_NOTE_ID + r")")


def _terminals_overview() -> dict:
    """The Terminals tab's list, each destination's rows where the operator left them."""
    overview = TERMINALS.overview()
    settings.order_sessions(overview["destinations"], SETTINGS.terminal_order())
    return overview
TERMINAL_TTY = re.compile(
    r"/api/service-jobs/terminals/(?P<dest>[a-z0-9][a-z0-9-]{0,30})/tty/[A-Za-z0-9._/-]{0,120}")
TERMINAL_CREATE = re.compile(
    r"/api/service-jobs/terminals/(?P<dest>[a-z0-9][a-z0-9-]{0,30})/sessions")
TERMINAL_END = re.compile(
    r"/api/service-jobs/terminals/(?P<dest>[a-z0-9][a-z0-9-]{0,30})/sessions/"
    r"(?P<name>[a-z0-9][a-z0-9-]{0,30})/end")
TERMINAL_IMAGE = re.compile(
    r"/api/service-jobs/terminals/(?P<dest>[a-z0-9][a-z0-9-]{0,30})/sessions/"
    r"(?P<name>[a-z0-9][a-z0-9-]{0,30})/image")
TERMINAL_KEYS = re.compile(
    r"/api/service-jobs/terminals/(?P<dest>[a-z0-9][a-z0-9-]{0,30})/sessions/"
    r"(?P<name>[a-z0-9][a-z0-9-]{0,30})/keys")
INBOX_OWNER_RUN_ACTIVITY = re.compile(
    r"/api/service-jobs/inbox/runs/(?P<run>" + inbox.RUN_ID + r")/activity")
#: A run's own milestones and the operator's pins. The milestones are the record that
#: keeps one child's progress from replacing its sibling's; the pins are stored
#: server-side so the phone and the desktop show the same two runs at the top.
INBOX_OWNER_RUN_MILESTONES = re.compile(
    r"/api/service-jobs/inbox/runs/(?P<run>" + inbox.RUN_ID + r")/milestones")
INBOX_OWNER_RUN_PIN = re.compile(
    r"/api/service-jobs/inbox/runs/(?P<run>" + inbox.RUN_ID + r")/(?P<what>pin|unpin)")

# ── the remembered sign-in ────────────────────────────────────────────────────
# A phone that has proved the operator login once should not have to type it again
# for every press.
#
# What is remembered, and what is not: this container keeps the operator's own
# credential in process memory for a bounded number of sessions, so a phone that
# already proved the login once does not type it for every press. It is NOT a
# second, weaker credential and it changes nothing about WHO is approved — the
# tool server re-verifies the header against the native identity service on every
# request, so a rotated or revoked password stops the session at the next press
# (401 here, form again on the phone). The session id is a pointer into this
# table, never a capability an attacker can use without also having the cookie,
# which is HttpOnly + Secure + SameSite=Strict and scoped to the one path that
# reads it.
#
# Never on disk, on purpose: a session on disk would be a copy of a person's
# login surviving the thing that is supposed to forget it, and this container's
# /data volume is backed up. Nothing here is ever written to a log line, a
# response body, the subscriptions file or /data.
#
# The table may ALSO be kept in one root-only file in the host's memory-backed
# /run area (LO_CONSOLE_SESSION_FILE, off by default), so a restart or rebuild of
# this container does not sign every device out. That file lives in RAM, is in no
# backup, and is gone when the host reboots; it is written only when the directory
# really is memory-backed (`_memory_backed`), so a mis-set path degrades to
# "memory only", never to a login on a disk. The expiry is wall-clock for the same
# reason: it has to mean the same thing after a restart.
REVIEW_SESSION_COOKIE = "lo_console_session"
REVIEW_SESSION_PATH = "/api/service-jobs"


def _session_days() -> int:
    """How long a remembered device stays signed in without being used: ``LO_CONSOLE_SESSION_DAYS``,
    a whole number from 1 to 365, default 30. Anything else is the default."""
    raw = os.environ.get("LO_CONSOLE_SESSION_DAYS", "").strip()
    return int(raw) if raw.isdigit() and 1 <= int(raw) <= 365 else 30


#: The lifetime of a remembered device, and of its cookie. It slides: using the console moves
#: the expiry forward, so a device in regular use stays signed in and an unused one lapses.
REVIEW_SESSION_TTL_S = _session_days() * 24 * 3600
#: A session's expiry is moved forward at most this often, so an ordinary request writes nothing.
REVIEW_SESSION_SLIDE_S = 24 * 3600
REVIEW_SESSION_MAX = 8                       # one operator owns a handful of devices
_SESSION_ID = re.compile(r"[0-9a-f]{64}")    # 32 random bytes, hex
_review_sessions: dict[str, tuple[str, float]] = {}   # id -> (credential, expires_at)
#: What the operator is shown about each remembered device: when it signed in, when it was last
#: used and a short description of its browser. Holds no credential.
_session_meta: dict[str, dict] = {}
_review_session_lock = threading.Lock()
SESSION_FILE = os.environ.get("LO_CONSOLE_SESSION_FILE", "").strip()
_MEMORY_FILESYSTEMS = ("tmpfs", "ramfs")


def _memory_backed(directory: str) -> bool:
    """True only when ``directory`` sits on a memory filesystem of this kernel.

    Read from /proc/mounts: the longest mount point that contains the directory
    decides. Anything unreadable or unknown is "no": the caller then keeps the
    sessions in process memory only.
    """
    try:
        real = os.path.realpath(directory)
        best, kind = "", ""
        with open("/proc/mounts", encoding="utf-8") as mounts:
            for line in mounts:
                parts = line.split()
                if len(parts) < 3:
                    continue
                point = parts[1].replace("\\040", " ")
                if (real == point or real.startswith(point.rstrip("/") + "/")) and len(point) > len(best):
                    best, kind = point, parts[2]
        return kind in _MEMORY_FILESYSTEMS
    except OSError:
        return False


def _session_store() -> str | None:
    """The file the table is mirrored to, or None when it stays in process memory."""
    if not SESSION_FILE:
        return None
    directory = os.path.dirname(SESSION_FILE) or "."
    return SESSION_FILE if _session_store_problem(directory) is None else None


def _session_store_problem(directory: str) -> str | None:
    """Why remembered sign-ins cannot be mirrored to `directory`, or None when they can."""
    if not os.path.isdir(directory):
        return f"{directory} does not exist"
    if not _memory_backed(directory):
        return f"{directory} is not on a memory filesystem"
    if not os.access(directory, os.W_OK | os.X_OK):
        return f"{directory} is not writable by this account (uid {os.getuid() if hasattr(os, 'getuid') else '?'})"
    return None


def _mirror_sessions() -> None:
    """Mirror the table to the memory-backed file. Call with the lock held.

    Mode 0600 from the first byte (created with that mode, then renamed into place),
    so there is no moment at which another uid can read it. A failure is one log
    line and the table simply stays in memory: signing in still works.
    """
    target = _session_store()
    if target is None:
        return
    staged = target + ".new"
    try:
        handle = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            json.dump({key: [value[0], value[1], _session_meta.get(key, {})]
                       for key, value in _review_sessions.items()}, out)
        os.replace(staged, target)
    except OSError as exc:
        print(f"lo-console: remembered sign-ins not mirrored ({exc.strerror}); memory only",
              file=sys.stderr, flush=True)


def _restore_sessions() -> int:
    """Read the mirrored table back after a restart. Returns how many sessions live on."""
    target = _session_store()
    if target is None:
        return 0
    try:
        with open(target, encoding="utf-8") as handle:
            stored = json.load(handle)
    except (OSError, ValueError):
        return 0
    now = time.time()
    kept = {}
    described = {}
    if isinstance(stored, dict):
        for key, value in stored.items():
            # Two items is the table written before devices were described; it is still read.
            if (isinstance(key, str) and _SESSION_ID.fullmatch(key) and isinstance(value, list)
                    and len(value) in (2, 3) and isinstance(value[0], str)
                    and isinstance(value[1], (int, float)) and value[1] > now):
                kept[key] = (value[0], float(value[1]))
                described[key] = _clean_meta(value[2] if len(value) == 3 else None, now)
    with _review_session_lock:
        _review_sessions.update(dict(list(kept.items())[-REVIEW_SESSION_MAX:]))
        for key in _review_sessions:
            _session_meta[key] = described.get(key) or _clean_meta(None, now)
        return len(_review_sessions)


def _clean_meta(value, now: float) -> dict:
    """A device description read back from the mirror, bounded and typed."""
    value = value if isinstance(value, dict) else {}

    def stamp(key: str) -> float:
        raw = value.get(key)
        return float(raw) if isinstance(raw, (int, float)) and 0 < raw <= now else now

    label = value.get("label")
    return {"created": stamp("created"), "seen": stamp("seen"),
            "label": label[:80] if isinstance(label, str) else ""}


def device_label(user_agent) -> str:
    """A short description of a browser for the device list, from its ``User-Agent``.

    It only helps the operator tell their devices apart; it identifies nothing and is never
    used to decide anything. Unrecognised or missing values are "Unknown device".
    """
    agent = user_agent if isinstance(user_agent, str) else ""
    if not agent or len(agent) > 600:
        return "Unknown device"
    system = next((name for mark, name in (
        ("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"), ("Windows", "Windows"),
        ("Macintosh", "Mac"), ("CrOS", "ChromeOS"), ("Linux", "Linux")) if mark in agent), "")
    browser = next((name for mark, name in (
        ("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("FxiOS/", "Firefox"),
        ("CriOS/", "Chrome"), ("Chrome/", "Chrome"), ("Safari/", "Safari")) if mark in agent), "")
    return " · ".join(part for part in (system, browser) if part) or "Unknown device"


def _session_cookie_value(headers) -> str | None:
    """The session id this request offers, or None.

    Absent, empty, malformed or an id of the wrong shape is all the same answer:
    no remembered sign-in. More than one ``Cookie`` header is refused as ambiguous
    rather than resolved by taking whichever parses.
    """
    lines = headers.get_all("Cookie") or []
    if len(lines) != 1:
        return None
    for pair in lines[0].split(";"):
        name, _, value = pair.strip().partition("=")
        if name == REVIEW_SESSION_COOKIE:
            candidate = value.strip().strip('"')
            return candidate if _SESSION_ID.fullmatch(candidate) else None
    return None


def _remember_credential(authorization: str, label: str = "") -> str:
    """Store one verified credential under a fresh id; return the id to cookie it."""
    session_id = secrets.token_hex(32)
    with _review_session_lock:
        # Bounded, oldest-first: the table is a convenience for a few devices, and
        # an unbounded one is a slow leak of a person's login in a long-lived
        # process. Insertion order is the age order (a replacement re-inserts).
        while len(_review_sessions) >= REVIEW_SESSION_MAX:
            _session_meta.pop(next(iter(_review_sessions)), None)
            _review_sessions.pop(next(iter(_review_sessions)), None)
        now = time.time()
        _review_sessions[session_id] = (authorization, now + REVIEW_SESSION_TTL_S)
        _session_meta[session_id] = {"created": now, "seen": now, "label": label[:80]}
        _mirror_sessions()
    return session_id


def _forget_credential(session_id: str | None) -> None:
    _forget_verified()
    if not session_id:
        return
    with _review_session_lock:
        _session_meta.pop(session_id, None)
        if _review_sessions.pop(session_id, None) is not None:
            _mirror_sessions()


def _slide_session(session_id: str | None) -> bool:
    """Note that a remembered device was just used; move its expiry forward when it is due.

    True when the expiry moved, so the caller refreshes the browser's cookie to match. The
    expiry moves at most once per ``REVIEW_SESSION_SLIDE_S``.
    """
    if not session_id:
        return False
    with _review_session_lock:
        held = _review_sessions.get(session_id)
        if held is None:
            return False
        now = time.time()
        meta = _session_meta.setdefault(session_id, {"created": now, "seen": now, "label": ""})
        meta["seen"] = now
        if held[1] - now > REVIEW_SESSION_TTL_S - REVIEW_SESSION_SLIDE_S:
            return False
        _review_sessions[session_id] = (held[0], now + REVIEW_SESSION_TTL_S)
        _mirror_sessions()
        return True


def _session_handle(session_id: str) -> str:
    """The name the device list uses for one session. It cannot be turned back into the
    session id, so a page that shows the list holds nothing that signs anyone in."""
    return hashlib.sha256(b"lo-console-device:" + session_id.encode("ascii")).hexdigest()[:16]


def remembered_devices(current: str | None) -> list[dict]:
    """Every remembered device, newest sign-in first, without any credential or session id."""
    now = time.time()
    with _review_session_lock:
        rows = []
        for session_id, (_credential, expires_at) in _review_sessions.items():
            if expires_at <= now:
                continue
            meta = _session_meta.get(session_id, {})
            rows.append({"device": _session_handle(session_id),
                         "label": meta.get("label") or "Unknown device",
                         "signed_in_at": int(meta.get("created", now)),
                         "last_used_at": int(meta.get("seen", now)),
                         "expires_at": int(expires_at),
                         "this_device": bool(current) and hmac.compare_digest(session_id, current)})
    return sorted(rows, key=lambda row: row["signed_in_at"], reverse=True)


def forget_device(handle) -> bool:
    """Sign one remembered device out by the name the list gave it. False when it is not there."""
    if not isinstance(handle, str) or not re.fullmatch(r"[0-9a-f]{16}", handle):
        return False
    with _review_session_lock:
        found = next((session_id for session_id in _review_sessions
                      if hmac.compare_digest(_session_handle(session_id), handle)), None)
    if found is None:
        return False
    _forget_credential(found)
    return True


def _recall_credential(session_id: str | None) -> str | None:
    """The credential behind a session id, or None (unknown, expired, or gone).

    ``hmac.compare_digest`` over every id rather than a dict lookup: the answer
    must not depend on how close a guess is to a real id.
    """
    if not session_id or not _SESSION_ID.fullmatch(session_id):
        return None
    with _review_session_lock:
        for known, (authorization, expires_at) in list(_review_sessions.items()):
            if not hmac.compare_digest(known, session_id):
                continue
            if expires_at <= time.time():
                _review_sessions.pop(known, None)
                _mirror_sessions()
                return None
            return authorization
    return None


def _credential_still_owner(credential: str) -> bool:
    """Whether the identity service still accepts one credential as the operator's login, now.

    A login can be revoked upstream while a stream is open, and this container cannot know
    that except by asking the same verifier every other operator route asks. The service
    being busy or unreachable is not evidence of revocation: the next check asks again.
    """
    try:
        verify_human(credential)
    except HumanRefusal as refusal:
        return refusal.status != 401
    return True


def _owner_session_still_signed_in(session_id: str | None, reverify: bool = True) -> bool:
    """Whether one remembered sign-in still proves the operator: not signed out, expired or revoked.

    An open stream is not a credential. Signing out forgets the session, expiry takes it out
    of the table, and a login the identity service has revoked is refused by ``verify_human``;
    every one of those answers False, so the caller closes the stream instead of trusting the
    check it made when the stream was opened. ``reverify=False`` reads this container's own
    table only (signed out, expired) and asks the identity service nothing.
    """
    credential = _recall_credential(session_id)
    if credential is None:
        return False
    if not reverify or _credential_still_owner(credential):
        return True
    _forget_credential(session_id)
    return False


#: How often an open terminal stream asks the identity service about its login again.
#: Signing out and expiry are this container's own table and are read on every relay
#: check; a login revoked at the identity service is only visible by asking it, and
#: each question is a password check there (it runs two at a time). A terminal stays
#: open for hours, so the stream asks once a minute, the longest a revoked login keeps one open.
STREAM_REVERIFY_S = 60.0


def _stream_owner_check(session_id: str | None, credential: str | None):
    """The question an open stream asks about its operator, or None when it has nothing to ask.

    Bound to the session the browser holds when there is one, so signing out or expiry closes
    the stream at the next check. A handshake that signed in with a header and no cookie has
    no session to forget, so that stream can only re-verify its credential.
    """
    if session_id is None and credential is None:
        return None
    asked = [time.monotonic()]

    def still_owner() -> bool:
        due = time.monotonic() - asked[0] >= STREAM_REVERIFY_S
        if due:
            asked[0] = time.monotonic()
        if session_id is not None:
            return _owner_session_still_signed_in(session_id, reverify=due)
        return _credential_still_owner(credential) if due else True

    return still_owner


def _session_cookie(session_id: str) -> str:
    """The ``Set-Cookie`` value for a live session (the browser is the only holder)."""
    return (f"{REVIEW_SESSION_COOKIE}={session_id}; "
            f"Max-Age={REVIEW_SESSION_TTL_S}; Path={REVIEW_SESSION_PATH}; "
            "HttpOnly; Secure; SameSite=Strict")


def _cleared_session_cookie() -> str:
    """The same cookie with nothing in it, so the browser drops it."""
    return (f"{REVIEW_SESSION_COOKIE}=; Max-Age=0; Path={REVIEW_SESSION_PATH}; "
            "HttpOnly; Secure; SameSite=Strict")

# ── the push rail's human gate ───────────────────────────────────────────────
# The SAME native operator identity service the service-job rail uses: one HTTPS
# origin whose ``/v1/me`` answers 200 with exactly
# ``{"identity": <operator>, "role": "human"}`` for a valid operator login.
# This adds no second identity provider — it is one more consumer of the existing
# one, and it is what makes a pushed approval name a person. The shared
# webhook secret stays a transport credential: it says which process forwarded a
# press, never that a human pressed anything. Unset URL => these decisions refuse
# with 503; there is no "fall back to whoever holds the secret" path, and the
# origin must be https with a non-empty operator name.
HUMAN_IDENTITY_URL = os.environ.get("LO_CONSOLE_HUMAN_IDENTITY_URL", "").rstrip("/")
HUMAN_IDENTITY = os.environ.get("LO_CONSOLE_HUMAN_IDENTITY", "").strip()
if HUMAN_IDENTITY_URL:
    _identity = urlparse(HUMAN_IDENTITY_URL)
    if (_identity.scheme != "https" or not _identity.hostname or _identity.username
            or _identity.password or _identity.query or _identity.fragment
            or _identity.path != "/v1/me"
            or not HUMAN_IDENTITY or len(HUMAN_IDENTITY) > 128):
        raise ValueError(
            "LO_CONSOLE_HUMAN_IDENTITY_URL must be a trusted https /v1/me origin "
            "and LO_CONSOLE_HUMAN_IDENTITY a non-empty operator name")

#: The only decision inputs: the exact single-use token the rail rendered, and
#: the proof-of-review hash that review read returned for it. A device name, a
#: role or an identity claim in this body is not an input at all. The hash is not
#: re-derivable from the id — that is what makes a stale review unable to approve
#: an operation someone rewrote in between — so this container cannot invent it,
#: only relay the one the phone was given.
DECISION_ACTION = re.compile(r"(?:APPROVE|DENY):[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")

#: Same form the harness rail mints (sha256 hex). Format is checked here; validity
#: is the harness's call.
DECISION_PROOF = re.compile(r"[0-9a-f]{64}")


class HumanRefusal(Exception):
    """This request never established a verified human. Carries the answer."""

    def __init__(self, status: int, error: str) -> None:
        super().__init__(error)
        self.status = status
        self.error = error


class RailUnreachable(Exception):
    """The harness request produced no readable answer; its outcome may be unknown."""


class RailRedirected(Exception):
    """The harness answered a redirect, and following it is not an option.

    Carried as its own failure (not the harness's status) because the phone must never
    be handed a 3xx it could chase, and because a redirect says nothing about
    whether the press decided anything — the state has to be read back.
    """

    def __init__(self, code: int) -> None:
        super().__init__(f"the harness redirected with {code}")
        self.code = code


class _NoIdentityRedirect(urllib.request.HTTPRedirectHandler):
    """Follow nothing. urllib copies the original headers onto a redirected
    request, so a 3xx from the identity origin would carry the operator's
    credential to whichever host the ``Location`` names."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


def _identity_opener() -> urllib.request.OpenerDirector:
    """HTTPS-only, redirect-refusing client for the identity call.

    The EXPLICIT handler list is what keeps ``file://``/``ftp://`` out of a client
    that is handed a caller's credential, and ``HTTPDefaultErrorHandler`` is what
    makes a non-2xx raise instead of handing back None. This image ships ``app.py``
    + ``webpush.py`` alone, so the transport policy lives here rather than in a
    shared package.
    """
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(_NoIdentityRedirect())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    return opener


IDENTITY_OPENER = _identity_opener()


class _NoRailRedirect(urllib.request.HTTPRedirectHandler):
    """Follow nothing on the harness hop either.

    urllib re-sends the ORIGINAL request headers on a redirect, so one 3xx from
    the webhook origin would carry both the transport secret and — once a press
    is relayed with its operator's credential — that person's operator login to
    whatever host ``Location`` names. Turning the refused redirect into an
    ``HTTPError`` keeps it the explicit HTTP answer the caller sees instead of a
    silent second request.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


#: Hosts whose plain ``http://`` is still this machine (nothing hits a wire).
#: This bounds the harness webhook hop only (``LO_CONSOLE_WEBHOOK_BASE``, checked
#: by ``_credential_transport_ok``); service jobs use their own reviewed origin.
LOCAL_RELAY_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "::ffff:127.0.0.1"})


def _credential_transport_ok() -> bool:
    """Whether the configured harness hop may legally carry a human credential."""
    parsed = urlparse(LO_CONSOLE_WEBHOOK_BASE)
    if parsed.scheme == "https":
        return bool(parsed.hostname) and not parsed.username and not parsed.password
    return parsed.scheme == "http" and parsed.hostname in LOCAL_RELAY_HOSTS


def _rail_opener() -> urllib.request.OpenerDirector:
    """Explicit-handler client for the harness webhook hop.

    Plain HTTP is allowed (the rail is a LAN origin), but the handler list is
    written out so ``file://``/``ftp://`` are simply not installed, and
    ``HTTPDefaultErrorHandler`` makes every non-2xx raise rather than hand back
    None — the caller then reports the status the harness actually sent.
    """
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(_NoRailRedirect())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    return opener


RAIL_HTTP = _rail_opener()

#: An approval id as the queue mints one (``exec-<n>``), bounded and path-safe.
REVIEW_PATH = re.compile(r"/api/legacy-review/([A-Za-z0-9][A-Za-z0-9_.:-]{0,63})")


#: The identity service checks at most two passwords at once and answers a third with 503
#: ("busy, retry"). One page of this app makes several reads at the same moment, and every read
#: is verified, so the checks go to it one at a time and a check that just passed serves the reads
#: that were waiting behind it. A changed or revoked password therefore stops working within this
#: many seconds, not "at once"; a refusal is never reused, and signing out drops the reuse.
VERIFY_REUSE_S = 2.0
#: A "busy" answer is retried this many times before the request is told "could not check".
VERIFY_BUSY_RETRIES = 3
_verify_lock = threading.Lock()
_verified: dict[str, float] = {}             # sha256(credential) -> monotonic time it passed


def _verify_key(authorization) -> str:
    return hashlib.sha256(str(authorization).encode("utf-8", "replace")).hexdigest()


def _forget_verified() -> None:
    """Drop the short reuse, so the next read is checked by the identity service again."""
    _verified.clear()


def verify_human(authorization) -> str:
    """The verified operator identity behind one ``Authorization`` value.

    One check at a time, a short reuse of a check that passed, and a retry when the identity
    service says it is busy: see ``VERIFY_REUSE_S``. Every refusal is ``_verify_human_once``'s.
    """
    key = _verify_key(authorization)
    with _verify_lock:
        passed_at = _verified.get(key)
        if passed_at is not None and 0 <= time.monotonic() - passed_at < VERIFY_REUSE_S:
            return HUMAN_IDENTITY
        _verified.pop(key, None)
        attempt = 0
        while True:
            try:
                identity = _verify_human_once(authorization)
                break
            except HumanRefusal as refusal:
                attempt += 1
                if refusal.error != "native_identity_busy" or attempt > VERIFY_BUSY_RETRIES:
                    raise
                time.sleep(0.2 * attempt)
        _verified.clear()
        if VERIFY_REUSE_S > 0:
            _verified[key] = time.monotonic()
        return identity


def _verify_human_once(authorization) -> str:
    """One question to the identity service about one ``Authorization`` value.

    Raises ``HumanRefusal`` for anything that is not the native service naming
    this operator as a human: a missing or oddly shaped header, a non-200, a body
    that is not exactly ``{"identity": …, "role": "human"}`` — parsed with
    duplicate keys rejected, so ``{"role":"agent","role":"human"}`` cannot smuggle
    a role — or an identity origin that could not be reached (503: "could not
    check", never "checked and fine").

    Only the identity service's own 401 or 403 means "this login is not accepted". Any other
    status from it (its 503 "busy", a gateway's 502) is "could not check": the caller answers
    503 and keeps the remembered sign-in, so a busy identity service never signs the operator
    out.
    """
    if not HUMAN_IDENTITY_URL:
        raise HumanRefusal(503, "human_identity_not_configured")
    if (not isinstance(authorization, str) or len(authorization) > 8192
            or not authorization.startswith(("Basic ", "Bearer "))
            or any(ord(char) < 32 or ord(char) > 126 for char in authorization)):
        raise HumanRefusal(401, "human_authentication_required")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate field")
            result[key] = value
        return result

    request = urllib.request.Request(
        HUMAN_IDENTITY_URL, method="GET",
        headers={"Authorization": authorization, "Accept": "application/json"})
    try:
        with IDENTITY_OPENER.open(request, timeout=10) as response:
            if response.status != 200:
                raise HumanRefusal(503, "native_identity_unavailable")
            raw = response.read(65537)
            if len(raw) > 65536:
                raise ValueError("oversize identity claim")
            claim = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except HumanRefusal:
        raise
    except urllib.error.HTTPError as answered:
        if answered.code in (401, 403):
            raise HumanRefusal(401, "human_authentication_required") from None
        raise HumanRefusal(503, "native_identity_busy" if answered.code == 503
                           else "native_identity_unavailable") from None
    except (OSError, ValueError, urllib.error.URLError, http.client.HTTPException):
        # A status line that arrives broken is http.client's own exception class,
        # not an OSError: it still means "could not check", never "checked".
        raise HumanRefusal(503, "native_identity_unavailable") from None
    if claim != {"identity": HUMAN_IDENTITY, "role": "human"}:
        raise HumanRefusal(401, "human_authentication_required")
    return HUMAN_IDENTITY


class NoApprovalRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


APPROVAL_HTTP = urllib.request.build_opener(NoApprovalRedirect())


def _load_vapid() -> tuple[str, str]:
    """(public_b64url, private_pem) — generate + persist on first boot."""
    if VAPID_KEY_FILE.exists():
        data = json.loads(VAPID_KEY_FILE.read_text())
        return data["public"], data["private"]
    public, private = webpush.generate_vapid_keys()
    VAPID_KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    _write_private(VAPID_KEY_FILE, json.dumps({"public": public, "private": private}))
    return public, private


def _write_private(path: Path, content: str) -> None:
    """Create a secret file readable by this account only, from its first byte.

    The file is created exclusively with mode 0600, so the ambient umask cannot widen it and
    a file somebody else put there is never written into. A failure is raised, not hidden.
    """
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(handle, 0o600)
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            handle = None
            out.write(content)
    finally:
        if handle is not None:
            os.close(handle)


VAPID_PUBLIC, VAPID_PRIVATE = _load_vapid()


class Subscriptions:
    """Persistent device -> subscription registry (JSON file, /data volume)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._data: dict[str, dict] = {}

    def load(self) -> None:
        if self.path.exists():
            try:
                self._data = json.loads(self.path.read_text())
            except (ValueError, OSError):
                self._data = {}

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self._data, sort_keys=True, indent=2))

    def register(self, device: str, sub: dict) -> None:
        self._data[device] = sub
        self.save()

    def get(self, device: str) -> dict | None:
        return self._data.get(device)

    def ids(self) -> list[str]:
        return sorted(self._data)


subs = Subscriptions(SUBSCRIPTIONS_FILE)
subs.load()


class Readers:
    """The bearer tokens allowed to read the inbox summary, from one small JSON file.

    ``{"<name>": {"sha256": "<hex of the token>"}}``, with names ``[a-z][a-z0-9-]{1,31}``.
    Read on every call so rotation needs no restart, and only the digest of each token is
    held anywhere. A reader may do exactly one thing: read. It cannot answer, approve,
    withdraw or open a request, and every operator, agent, producer and chat route refuses
    it (it is not a run token, a producer token or an operator login).
    """

    def __init__(self, path: Path) -> None:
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
            if not isinstance(name, str) or not READER_NAME.fullmatch(name):
                continue
            if not isinstance(entry, dict):
                continue
            digest = entry.get("sha256")
            if isinstance(digest, str) and READER_DIGEST.fullmatch(digest):
                out[name] = digest
        return out

    def authenticate(self, token) -> str:
        """The reader name behind one bearer token, or a 401 that discloses nothing."""
        refusal = inbox.InboxError(401, "reader_token_required",
                                   "a reader token is required")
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


READERS = Readers(INBOX_READERS_FILE)


def _inbox_summary_answer() -> dict:
    """The inbox in one read: the waiting questions, the jobs, and the counts.

    Built from the inbox's existing ``needs()`` and ``running()`` reads, plus one
    read-only count per run, and it writes nothing: the reader route is a read of the
    record, not a visit to it.
    """
    needs = INBOX.needs()
    running = INBOX.running(limit=SUMMARY_LIMIT)
    waiting = _summary_needs(needs.get("requests") or [])
    jobs = _summary_running(running.get("jobs") or [], INBOX.open_request_counts())
    runs = [run for job in jobs for run in job["runs"]]
    answer = {
        "needs": waiting,
        "running": jobs,
        "counts": {
            "needs_blocking": sum(1 for item in waiting if item["blocking"]),
            "needs_optional": sum(1 for item in waiting if not item["blocking"]),
            "jobs": len(jobs),
            "runs_working": sum(1 for run in runs if run["state"] == "working"),
            "runs_waiting": sum(1 for run in runs if run["state"] == "waiting"),
            "runs_stale": sum(1 for run in runs if run["stale"]),
        },
        "checked_at": needs.get("checked_at", time.time()),
    }
    if needs.get("truncated") or len(jobs) >= SUMMARY_LIMIT:
        # Either list stops at its own cap, and a list AT the cap may have been cut: say
        # so rather than present the tail as the whole record.
        answer["truncated"] = True
    return answer


PLAN_LINK_ID = re.compile(r"[a-f0-9]{32}")


def _summary_link(request: dict) -> str:
    """Where one request is decided: its exact review for an approval, else the request."""
    provider = str(request.get("provider_request_id") or "")
    # The page opens an exact review only for the id shape it accepts there (32 lowercase
    # hex). An approval with any other provider id opens as its inbox request, which shows
    # the same decision.
    if request.get("kind") == "approval" and PLAN_LINK_ID.fullmatch(provider):
        return PUBLIC_URL + "/?service_job_plan=" + provider
    return PUBLIC_URL + "/?inbox=" + str(request.get("request_id") or "")


def _summary_needs(items: list) -> list[dict]:
    """The waiting questions, in the summary's shape, with a link for each."""
    out = []
    for item in items:
        job = item.get("job") if isinstance(item.get("job"), dict) else {}
        run = item.get("run") if isinstance(item.get("run"), dict) else {}
        out.append({
            "request_id": item.get("request_id", ""),
            "kind": item.get("kind", ""),
            "text": item.get("text", ""),
            "allowed_responses": item.get("allowed_responses", []),
            "recommendation": item.get("recommendation", ""),
            "recommendation_reason": item.get("recommendation_reason", ""),
            "blocked": item.get("blocked", ""),
            "blocking": bool(item.get("blocking")),
            "waited_s": item.get("waited_s", 0),
            "job": {"job_id": job.get("job_id", ""), "title": job.get("title", ""),
                    "host": job.get("host", ""), "card": job.get("card", ""),
                    "pr": job.get("pr", "")},
            "run": {"run_id": run.get("run_id", ""), "title": run.get("title", ""),
                    "agent_kind": run.get("agent_kind", ""), "host": run.get("host", ""),
                    "launch_mode": run.get("launch_mode", ""),
                    "state": run.get("state", ""),
                    "parent_run_id": run.get("parent_run_id")},
            "link": _summary_link(item),
        })
    return out


def _summary_running(entries: list, open_counts: dict) -> list[dict]:
    """The jobs and their runs, in the summary's shape."""
    out = []
    for entry in entries:
        job = entry.get("job") if isinstance(entry.get("job"), dict) else {}
        progress = job.get("progress") if isinstance(job.get("progress"), dict) else {}
        runs = []
        for run in entry.get("runs") or []:
            runs.append({
                "run_id": run.get("run_id", ""), "title": run.get("title", ""),
                "agent_kind": run.get("agent_kind", ""), "host": run.get("host", ""),
                "launch_mode": run.get("launch_mode", ""), "state": run.get("state", ""),
                "parent_run_id": run.get("parent_run_id"),
                "accepts_answers": bool(run.get("accepts_answers")),
                "last_contact": run.get("last_contact", 0),
                # Quiet AND unfinished: a run that reported completed, failed or cancelled
                # has a known ending however long ago it last made contact.
                "stale": bool(run.get("outcome_unknown")),
                "open_requests": int(open_counts.get(run.get("run_id", ""), 0)),
            })
        out.append({"job_id": job.get("job_id", ""), "title": job.get("title", ""),
                    "host": job.get("host", ""), "card": job.get("card", ""),
                    "pr": job.get("pr", ""),
                    "progress_text": progress.get("text", ""),
                    "progress_at": progress.get("at"), "runs": runs})
    return out



def _b64_json(obj) -> bytes:
    return json.dumps(obj).encode("utf-8")


def _bounded_json(read) -> dict:
    """One JSON object, read under a hard size cap.

    ``read`` is a response's ``read`` method, so the cap applies before the body
    is buffered. An oversize body, a malformed one or valid JSON that is not an
    object all answer ``{}``: the harness's HTTP status still crosses to the phone,
    but a rail that answers with nonsense has approved nothing and registered
    nothing — every caller here reads a success out of the BODY, so a body that
    cannot be read as one is a failure by construction.
    """
    raw = read(65537)
    if len(raw) > 65536:
        return {}
    try:
        loaded = json.loads(raw or b"{}")
    except (ValueError, UnicodeDecodeError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _rail_exchange(req) -> tuple[int, dict]:
    """Read a harness reply, including HTTPError bodies, under one transport boundary."""
    try:
        with RAIL_HTTP.open(req, timeout=10) as resp:
            return resp.status, _bounded_json(resp.read)
    except urllib.error.HTTPError as err:
        if 300 <= err.code < 400:
            # Not an answer about this request, and the hop it points at must
            # not be taken: urllib re-sends the original headers on a
            # redirect, which would put the transport secret and this
            # person's credential on the host ``Location`` names.
            raise RailRedirected(err.code) from err
        try:
            return err.code, _bounded_json(err.read)
        except (OSError, http.client.HTTPException) as broken:
            raise RailUnreachable(f"{type(broken).__name__} reading the harness's "
                                  f"{err.code} answer") from broken
    except (OSError, http.client.HTTPException) as exc:
        raise RailUnreachable(str(getattr(exc, "reason", None) or exc)) from exc


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # quieter default
        pass

    def _json(self, status: int, obj: dict, extra=()) -> None:
        """One JSON answer. ``extra`` is response headers this route must add.

        The only place a ``Set-Cookie`` for a review session is emitted, so the
        list of routes that can hand out (or clear) one is readable from here:
        a successful review, and the 401/logout that take it away.
        """
        body = _b64_json(obj)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _static(self) -> None:
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            path = "/index.html"
        if not INBOX_ENABLED and path in ("/inbox.js", "/inbox.css"):
            # The switch is off, so the tabs do not exist and neither does their code:
            # a 404 here keeps "off" one answer rather than a page with dead assets.
            self.send_error(404)
            return
        if not CHAT_ENABLED and path in ("/chat.js", "/chat.css"):
            # The same rule for the Chat tab: with chat off the code that builds it is
            # not served, so an installed phone keeps showing the console it has.
            self.send_error(404)
            return
        file = (STATIC / path.lstrip("/")).resolve()
        if not str(file).startswith(str(STATIC.resolve())) or not file.is_file():
            self.send_error(404)
            return
        ctype, _ = mimetypes.guess_type(str(file))
        body = file.read_bytes()
        if path == "/index.html":
            # Every page load carries the current display name, so a rename reaches each
            # device the next time it opens or refreshes the console.
            body = inject_presentation(body.decode("utf-8")).encode("utf-8")
        if INBOX_ENABLED and path == "/index.html":
            # The two tabs are part of the shell only when the record behind them is
            # on: the markers in static/index.html are replaced here, so with the
            # switch off the page a browser receives is the page shipped in the image.
            try:
                page = inbox.inject_index(body.decode("utf-8"))
                if CHAT_ENABLED:
                    # Chat adds its two assets directly after the inbox's, and no other
                    # markup: the tab and the panel are built by chat.js at run time.
                    page = inject_chat_head(page)
                body = page.encode("utf-8")
            except ValueError as broken:
                self._json(500, {"error": "inbox_shell_marker_missing",
                                 "detail": str(broken)})
                return
        self.send_response(200)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")  # service worker must refresh
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict | None:
        """The request body, or None when it is absent, malformed, or over 64 KiB.

        ``self._body_too_large`` says which of those it was. A body over the limit is a
        413 rather than a 400 (the inbox's live view says so in its contract), and the
        connection is closed after the answer, so the rest of the body is never read.
        """
        self._body_too_large = False
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 65536:
                self._body_too_large = True
                return None
            if length < 0:
                return None
            def unique(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError('duplicate field')
                    result[key] = value
                return result
            return json.loads(self.rfile.read(length) or b"{}", object_pairs_hook=unique,
                parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON')))
        except (ValueError, json.JSONDecodeError):
            return None

    def _forward_to_harness(self, path: str, body: dict | None, human_credential: str | None = None,
                          method: str = "POST") -> tuple[int, dict] | None:
        """Forward a press, a review read or a subscription to the harness webhook.

        Returns ``(status, body)``, or None when the rail is not wired.
        Non-2xx (replay, already-decided, unknown id) is surfaced, not
        swallowed — a silent 200 would hide a broken rail, and a complete
        non-2xx body is the harness's own verdict. Anything the hop leaves
        unread — refused socket, broken status line, a body that stops on the
        way in on either arm — raises ``RailUnreachable``: no answer must never
        be read as an answer. See ``_rail_exchange``.

        ``human_credential`` is the caller's OWN native operator login, relayed
        unchanged so the harness can verify a human for itself (it never trusts
        this container's conclusion about one). It rides only on this
        container's already-transport-authenticated hop, only to the configured
        origin, and never at all unless that hop is TLS or this same machine —
        see ``_credential_transport_ok``. No caller header is ever copied onto
        this request: the headers below are the only ones that leave, so a phone
        cannot name an approver, add a device, or claim a role from here.
        """
        if not LO_CONSOLE_WEBHOOK_BASE:
            return None
        headers = {
            "Content-Type": "application/json",
            "X-Console-Webhook-Secret": LO_CONSOLE_WEBHOOK_SECRET,
            "X-Ha-Source": LO_CONSOLE_WEBHOOK_SOURCE,
        }
        if human_credential is not None:
            if not _credential_transport_ok():
                # Refuse before the socket opens. Sending a person's login in
                # clear text to make a notification approval work is not a trade this
                # container gets to make on their behalf.
                raise HumanRefusal(503, "insecure_credential_transport")
            headers["X-Console-Human-Authorization"] = human_credential
        req = urllib.request.Request(LO_CONSOLE_WEBHOOK_BASE + path, data=(None if body is None
                                     else _b64_json(body)), method=method, headers=headers)
        return _rail_exchange(req)

    def _rail_refused(self, refused: Exception, *, decision: bool = False,
                      registration: bool = False) -> None:
        """Report transport uncertainty; only review reads and registration permit retry."""
        who = "harness" if registration else "rail"
        if isinstance(refused, RailRedirected):
            body = {"error": who + "_redirected", "retry_allowed": False,
                    "detail": f"the harness answered {refused.code}; read the "
                              f"review before pressing again"}
            status = 502
        elif decision:
            body = {"error": who + "_unreachable", "retry_allowed": False,
                    "detail": "the decision's outcome is unknown; "
                              "read the review before pressing again"}
            status = 503
        else:
            body = {"error": who + "_unreachable", "retry_allowed": True}
            status = 503
        if registration:
            body["ok"] = False
        self._json(status, body)

    def _human_credential(self) -> str:
        """The caller's one credential, after the native service named it human.

        The container's own door, in front of anything that could touch the harness:
        an unverified press costs the operator a 401 here and never reaches the
        approval queue at all. The harness re-verifies the same credential on the
        other side — this hop is transport, not identity.
        """
        values = self.headers.get_all("Authorization") or []
        if len(values) != 1:
            raise HumanRefusal(401, "human_authentication_required")
        verify_human(values[0])
        return values[0]

    def _legacy_review(self, request_id: str) -> None:
        """The harness's own record of one pending approval, for the phone to read.

        The review is what makes the press informed: the page shows the exact
        playbook, action, params and current state the harness holds (and whether
        the single-use token is still live) before it offers Approve/Deny.
        Read-only — nothing here decides, and a failed read leaves the phone with
        no controls at all.

        Gated like the decision: no verified credential, no read, so this is not
        a way to enumerate pending remediations while holding nothing.

        The body crosses unchanged, ``request_hash`` and ``expires_at`` included:
        that hash is the proof the phone must send back with its press, so this
        container neither strips it nor substitutes one — it never learns how to
        compute it, which is the point.
        """
        try:
            credential = self._human_credential()
            res = self._forward_to_harness(f"/webhook/webpush/review/{request_id}", None,
                                         human_credential=credential, method="GET")
        except HumanRefusal as refusal:
            self._json(refusal.status, {"error": refusal.error})
            return
        except (RailUnreachable, RailRedirected) as broken:
            self._rail_refused(broken)
            return
        if res is None:
            self._json(503, {"error": "rail_not_wired",
                             "detail": "LO_CONSOLE_WEBHOOK_BASE unset"})
            return
        status, body = res
        self._json(status, body)

    def _service_job_request(self, path, data=None):
        """Relay one human credential to the dedicated native-identity gate.

        A caller presents that credential one of two ways: its own
        ``Authorization`` header, or the session cookie this container minted from a
        header the gate already accepted. Either way what leaves here is the
        operator's login and nothing else — the gate verifies it against the native
        identity service on EVERY request, review and decision alike, so a changed
        or revoked password stops working at once and a remembered session is a
        convenience, never a second, weaker credential. A cookie is never forwarded
        upstream, and a session id never leaves as anything but its own cookie.

        A review that succeeds behind a header is what mints the session; a 401 on
        a request that rode a remembered credential ends that session and tells the
        browser to drop the cookie, which is how the page gets its form back.
        """
        headers = self.headers
        supplied = headers.get_all('Authorization') or []
        session_id = _session_cookie_value(headers)
        credential = None
        remembered = False
        if supplied:
            if (len(supplied) != 1 or len(supplied[0]) > 8192
                    or not supplied[0].startswith(('Basic ', 'Bearer '))):
                self._json(401, {'error': 'human_authentication_required'})
                return
            credential = supplied[0]
        elif session_id:
            credential = _recall_credential(session_id)
            if credential is None:
                # Unknown or expired: the cookie is dead weight in the browser, and the page
                # must see a form. Nothing is forwarded, so nothing here can have consumed a
                # decision.
                self._json(401, {'error': 'human_authentication_required'},
                           extra=[('Set-Cookie', _cleared_session_cookie())])
                return
            remembered = True
        if credential is None:
            self._json(401, {'error': 'human_authentication_required'})
            return
        if not SERVICE_JOBS_BASE:
            self._json(503, {'error': 'service_job_approval_not_configured'})
            return
        request = urllib.request.Request(SERVICE_JOBS_BASE + '/service-jobs/approvals/' + path,
            data=None if data is None else _b64_json(data),
            headers={'Authorization': credential, 'Content-Type': 'application/json'},
            method='GET' if data is None else 'POST')
        try:
            try:
                response = APPROVAL_HTTP.open(request, timeout=170)
            except urllib.error.HTTPError as exc:
                response = exc
            with response:
                raw = response.read(65537)
                if len(raw) > 65536:
                    raise ValueError('oversize')
                result = json.loads(raw.decode('utf-8'))
        except (OSError, ValueError, urllib.error.URLError, http.client.HTTPException):
            # The decision/dispatch may already have reached MCP. Never retry.
            self._json(503, {'error': 'approval_outcome_unknown', 'retry_allowed': False})
            return
        extra = []
        if response.status == 200 and data is None and path.startswith('review/') and not remembered:
            # A review read the gate accepted is the proof that this browser holds
            # the operator's login; it is the one event that earns a session. A
            # request carrying a header AND a cookie replaces that session rather
            # than adding to it, so signing in again cannot accumulate ids.
            _forget_credential(session_id)
            extra.append(('Set-Cookie', _session_cookie(_remember_credential(
                credential, device_label(self.headers.get("User-Agent"))))))
        elif response.status == 401 and remembered:
            # The remembered login is no longer a human's. Forget it now, so the
            # next press cannot ride a credential the identity service has refused.
            _forget_credential(session_id)
            extra.append(('Set-Cookie', _cleared_session_cookie()))
        self._json(response.status, result, extra=extra)

    def _service_job_session(self):
        """Whether this browser holds a live review session — and nothing more.

        Deliberately not an identity, a username or an expiry: the page only needs
        to know whether to show the sign-in form, and anything more would let an
        unauthenticated probe ask who is signed in, on a route the service worker
        does not cache but that needs no credential to call.
        """
        signed_in = _recall_credential(_session_cookie_value(self.headers)) is not None
        self._json(200, {'signed_in': signed_in})

    def _service_job_logout(self):
        """Drop this browser's session. Needs no credential: it can only cost the caller."""
        _forget_credential(_session_cookie_value(self.headers))
        self._json(200, {'ok': True, 'signed_in': False},
                   extra=[('Set-Cookie', _cleared_session_cookie())])

    # ── the inbox — Needs you / Running ──────────────────────────────────────────

    def _inbox_owner_credential(self) -> tuple[str, list[tuple[str, str]], str | None]:
        """The operator's credential after the native identity service named it human.

        The same door and the same verifier as the service-job review: a credential
        this container has not seen verified is never enough to read or answer the
        inbox. A ``Authorization`` header that verifies mints (or replaces) the same
        remembered session the review page uses, so a phone signs in once; a request
        riding that cookie has its credential verified AGAIN against the native
        service, because the inbox answers for the operator and a session must never
        become a second, weaker login. The session id is returned with the identity so
        a long-lived stream can be bound to the very session that opened it.
        """
        supplied = self.headers.get_all("Authorization") or []
        session_id = _session_cookie_value(self.headers)
        if supplied:
            if len(supplied) != 1:
                raise HumanRefusal(401, "human_authentication_required")
            identity = verify_human(supplied[0])
            _forget_credential(session_id)
            session_id = _remember_credential(supplied[0],
                                              device_label(self.headers.get("User-Agent")))
            return identity, [("Set-Cookie", _session_cookie(session_id))], session_id
        credential = _recall_credential(session_id)
        if credential is None:
            raise HumanRefusal(401, "human_authentication_required")
        identity = verify_human(credential)
        # A device in use stays signed in: when its expiry moves, its cookie moves with it.
        extra = [("Set-Cookie", _session_cookie(session_id))] if _slide_session(session_id) else []
        return identity, extra, session_id

    def _inbox_owner(self, work) -> None:
        """Run one operator action behind the human verifier, then answer as JSON."""
        session_id = _session_cookie_value(self.headers)
        try:
            identity, extra, _session = self._inbox_owner_credential()
        except HumanRefusal as refusal:
            extra = []
            if refusal.status == 401 and session_id:
                # A remembered login the native service no longer accepts is dead
                # weight in the browser: forget it and let the page show its form.
                _forget_credential(session_id)
                extra = [("Set-Cookie", _cleared_session_cookie())]
            self._json(refusal.status, {"error": refusal.error}, extra=extra)
            return
        try:
            result = work(identity)
        except inbox.InboxError as refused:
            self._json(refused.status, refused.body())
            return
        self._json(200, result, extra=extra)

    def _terminal_owner(self, work) -> None:
        """One Terminals action behind the operator's sign-in, with the module's own refusals."""
        def run(who):
            try:
                return work(who)
            except terminals.TerminalError as refused:
                raise inbox.InboxError(refused.status, refused.error, refused.detail) from None

        self._inbox_owner(run)

    def _terminal_tty(self, destination: str) -> None:
        """Join the signed-in operator's browser to the destination's web terminal.

        The sign-in is checked when the stream is set up and again for as long as it runs
        (the stream's own check): signing out or an expired sign-in closes the stream within
        a few seconds, and a login the identity service has revoked within
        ``STREAM_REVERIFY_S``, even while heartbeat traffic flows. The cookie and the
        credential stop here. Closing the stream ends nothing on the destination: the tmux
        session keeps running and a new sign-in attaches to it again.
        """
        self.close_connection = True
        supplied = self.headers.get_all("Authorization") or []
        try:
            _identity, _extra, session_id = self._inbox_owner_credential()
        except HumanRefusal as refusal:
            self._json(refusal.status, {"error": refusal.error})
            return
        if (self.headers.get("Upgrade") or "").lower() == "websocket" \
                and not terminals.same_origin(self.headers):
            self._json(403, {"error": "cross_origin_terminal"})
            return
        try:
            upstream = TERMINALS.tty_socket(destination)
        except terminals.TerminalError as refused:
            self._json(refused.status, refused.body())
            return
        owner = _stream_owner_check(session_id, supplied[0] if len(supplied) == 1 else None)
        try:
            upstream.settimeout(None)
            self.connection.settimeout(None)
            terminals.relay(self.connection, upstream, "GET", self.path, self.headers,
                            owner=owner, extra=TERMINALS.secret_headers())
        except OSError:
            pass
        finally:
            upstream.close()

    def _terminal_image(self, destination: str, name: str) -> None:
        """A pasted image for a terminal: the body is the image itself, under its own cap."""
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._json(411, {"error": "length_required"})
            return
        if not 0 < length <= terminals.IMAGE_MAX:
            self.close_connection = True
            self._json(413, {"error": "image_too_large",
                             "detail": "a pasted image is limited to 10 MB"})
            return
        # The body is read only after the operator's sign-in has verified: a caller
        # who is not signed in is refused with nothing allocated for them, and the
        # connection is closed because their unread body is still on it.
        keep_open = self.close_connection
        self.close_connection = True

        def send(_who):
            data = self.rfile.read(length)
            self.close_connection = keep_open
            return terminals.send_image(TERMINALS, destination, name, data)

        self._terminal_owner(send)

    def _terminal_get(self, path: str) -> bool:
        if (match := TERMINAL_TTY.fullmatch(path)):
            self._terminal_tty(match.group("dest"))
            return True
        if path == TERMINALS_LIST:
            self._terminal_owner(lambda _who: _terminals_overview())
            return True
        if path == SETTINGS_PATH:
            self._settings_owner(lambda: SETTINGS.view())
            return True
        if path == SETTINGS_PREFS:
            self._settings_owner(lambda: SETTINGS.light())
            return True
        return False

    def _settings_owner(self, work) -> None:
        """One Settings action behind the operator's sign-in, with the module's own refusals."""
        def run(_who):
            try:
                return work()
            except settings.SettingsError as refused:
                raise inbox.InboxError(refused.status, refused.error, refused.detail) from None

        self._inbox_owner(run)

    def _settings_post(self, path: str, data: dict) -> bool:
        if path == SETTINGS_PREFS:
            self._settings_owner(lambda: SETTINGS.set_prefs(data))
            return True
        if path == SETTINGS_ORDER:
            self._settings_owner(lambda: SETTINGS.set_terminal_order(data))
            return True
        if path == SETTINGS_REQUIREMENTS:
            self._settings_owner(lambda: SETTINGS.add_requirement(data))
            return True
        if (match := SETTINGS_REQUIREMENT.fullmatch(path)):
            self._settings_owner(lambda: SETTINGS.change_requirement(match.group("id"), data))
            return True
        if path == SETTINGS_LAYOUT:
            if isinstance(data, dict) and "clear" in data:
                self._settings_owner(lambda: SETTINGS.change_layout_notes(None, data))
            else:
                self._settings_owner(lambda: SETTINGS.add_layout_note(data))
            return True
        if (match := SETTINGS_LAYOUT_NOTE.fullmatch(path)):
            self._settings_owner(lambda: SETTINGS.change_layout_notes(match.group("id"), data))
            return True
        return False

    def _terminal_post(self, path: str, data: dict) -> bool:
        if (match := TERMINAL_CREATE.fullmatch(path)):
            self._terminal_owner(lambda _who: TERMINALS.create(match.group("dest"), data))
            return True
        if (match := TERMINAL_END.fullmatch(path)):
            self._terminal_owner(
                lambda _who: TERMINALS.end(match.group("dest"), match.group("name")))
            return True
        if (match := TERMINAL_KEYS.fullmatch(path)):
            self._terminal_owner(
                lambda _who: TERMINALS.keys(match.group("dest"), match.group("name"), data))
            return True
        return False

    def _inbox_owner_session(self) -> None:
        """Whether this browser holds a live sign-in, and the two derived-state periods.

        Nothing about who is signed in and nothing from the record: the page needs to
        know whether to ask for the login, and the periods it will be told about.
        """
        signed_in = _recall_credential(_session_cookie_value(self.headers)) is not None
        self._json(200, {"signed_in": signed_in, "enabled": True,
                         "stale_after_s": INBOX.stale_after_s,
                         "unconfirmed_after_s": INBOX.unconfirmed_after_s})

    def _inbox_admin_ok(self) -> bool:
        """Whether the mint header matches the admin file, read fresh on every call.

        The file grants one thing — minting a job's run token — and it is compared in
        constant time. Unset, unreadable or empty means no admin path at all.
        """
        if INBOX_ADMIN_TOKEN_FILE is None:
            return False
        values = self.headers.get_all("X-Console-Inbox-Admin") or []
        if len(values) != 1 or not values[0] or len(values[0]) > 512:
            return False
        try:
            expected = INBOX_ADMIN_TOKEN_FILE.read_text(encoding="utf-8").strip()
        except OSError:
            return False
        if not expected or len(expected) > 512:
            return False
        return hmac.compare_digest(expected, values[0].strip())

    #: The only fields a mint accepts; anything else in the body is ignored, because
    #: a token is scoped to one job and no other field can widen it.
    MINT_FIELDS = ("title", "host", "session", "card", "pr", "label")

    def _inbox_mint(self, data: dict) -> None:
        """Mint a job's run token: operator login, or the admin file, and nothing else."""
        fields = {name: (data or {}).get(name) for name in self.MINT_FIELDS}
        if self._inbox_admin_ok():
            try:
                self._json(200, INBOX.mint_token(**fields))
            except inbox.InboxError as refused:
                self._json(refused.status, refused.body())
            return
        self._inbox_owner(lambda _who: INBOX.mint_token(**fields))

    def _inbox_agent_token(self) -> str:
        """The one run token this request offers, or a refusal."""
        values = self.headers.get_all("Authorization") or []
        if len(values) != 1 or not values[0].startswith("Bearer "):
            raise inbox.InboxError(401, "run_token_required",
                                   "this route needs a run token")
        return values[0][len("Bearer "):]

    def _inbox_agent(self, work) -> None:
        """Run one agent action for the job this run token is scoped to."""
        try:
            job_id = INBOX.authenticate(self._inbox_agent_token())
            result = work(job_id)
        except inbox.InboxError as refused:
            self._json(refused.status, refused.body())
            return
        self._json(200, result)

    def _notice(self, *requests) -> None:
        """Mirror inbox changes into the Chat tab, and never fail the change itself.

        One line on any failure and nothing raised: the inbox operation that triggered
        this has already been committed, so a chat database or a push service must not be
        able to fail, or delay, an answer the operator gave. With chat off there is nothing
        to mirror and the inbox answers exactly as it does with chat switched off.
        """
        if not CHAT_ENABLED:
            return
        for request in requests:
            if not isinstance(request, dict) or not request.get("request_id"):
                continue
            try:
                answer = CHAT.notice(request, push=INBOX_PUSH)
            except Exception as exc:  # noqa: BLE001 - the inbox change is already stored
                print("lo-console inbox notice failed: "
                      + f"{type(exc).__name__}: {exc}"[:300], flush=True)
                continue
            if (answer.get("push") or {}).get("failed"):
                print("lo-console inbox notice: the notification was refused for "
                      + str(request.get("request_id")), flush=True)

    def _opened(self, result) -> dict:
        """An inbox result whose request is new or newly closed: mirror it, then answer."""
        self._notice(result.get("request"))
        return result

    def _replaced(self, result: dict) -> dict:
        """A supersede: the old notice says so, and the new request gets its own."""
        self._notice(result.get("superseded"), result.get("request"))
        return result

    def _inbox_summary(self) -> None:
        """The reader route: one bearer token of a reader, and no other credential.

        A reader may read and nothing else, so this route reads no cookie, no admin
        header and no producer token: the only credential it accepts is a reader's own.
        """
        values = self.headers.get_all("Authorization") or []
        try:
            if len(values) != 1 or not values[0].startswith("Bearer "):
                raise inbox.InboxError(401, "reader_token_required",
                                       "a reader token is required")
            READERS.authenticate(values[0][len("Bearer "):].strip())
            answer = _inbox_summary_answer()
        except inbox.InboxError as refused:
            self._json(refused.status, refused.body())
            return
        self._json(200, answer)

    def _inbox_get(self, path: str, query) -> bool:
        """Answer an inbox GET, or say this is not one."""
        if path == "/api/service-jobs/inbox/session":
            self._inbox_owner_session()
            return True
        if path == "/api/inbox/summary":
            self._inbox_summary()
            return True
        if path == "/api/service-jobs/inbox/running":
            # Every active job in full; finished history is a separate page reached with
            # the cursor the previous answer returned.
            raw_cursor = (query.get("cursor") or [""])[0]
            self._inbox_owner(lambda _who: INBOX.running(cursor=raw_cursor))
            return True
        if (match := INBOX_OWNER_GET.fullmatch(path)):
            what = match.group(1)
            if what == "needs":
                self._inbox_owner(lambda _who: INBOX.needs())
            else:
                request_id = what.rsplit("/", 1)[1]
                self._inbox_owner(lambda _who: INBOX.read_request(request_id))
            return True
        if (match := INBOX_OWNER_RUN_ACTIVITY.fullmatch(path)):
            raw = (query.get("after") or ["0"])[0]

            def activity(_who):
                if not re.fullmatch(r"[0-9]{1,18}", raw or ""):
                    raise inbox.InboxError(400, "invalid_cursor",
                                           "after must be a cursor from this endpoint")
                return INBOX.run_activity(match.group("run"), int(raw))

            self._inbox_owner(activity)
            return True
        if path == INBOX_OWNER_LIVE:
            self._inbox_owner(lambda _who: INBOX.live_runs())
            return True
        if path == INBOX_OWNER_USAGE:
            self._inbox_owner(lambda _who: read_usage())
            return True
        if (match := INBOX_OWNER_RUN_MILESTONES.fullmatch(path)):
            raw = (query.get("after") or ["0"])[0]

            def milestones(_who):
                if not re.fullmatch(r"[0-9]{1,18}", raw or ""):
                    raise inbox.InboxError(400, "invalid_cursor",
                                           "after must be a cursor from this endpoint")
                return INBOX.run_milestones(match.group("run"), int(raw))

            self._inbox_owner(milestones)
            return True
        if (match := INBOX_RUN_ANSWERS.fullmatch(path)):
            raw = (query.get("after") or ["0"])[0]

            def read(job_id):
                if not re.fullmatch(r"[0-9]{1,18}", raw or ""):
                    raise inbox.InboxError(400, "invalid_cursor",
                                           "after must be a cursor from this endpoint")
                return INBOX.run_answers(job_id, match.group("run"), int(raw))

            self._inbox_agent(read)
            return True
        return False

    def _inbox_post(self, path: str, data: dict) -> bool:
        """Answer an inbox POST, or say this is not one."""
        if (match := INBOX_JOB_RUNS.fullmatch(path)):
            self._inbox_agent(lambda job_id: INBOX.register_run(job_id, data))
            return True
        if (match := INBOX_RUN_EVENT.fullmatch(path)):
            if match.group("what") == "events":
                self._inbox_agent(
                    lambda job_id: INBOX.run_event(job_id, match.group("run"), data))
            else:
                self._inbox_agent(lambda job_id: self._opened(
                    INBOX.open_request(job_id, match.group("run"), data)))
            return True
        if (match := INBOX_RUN_ACTIVITY.fullmatch(path)):
            self._inbox_agent(lambda job_id: INBOX.publish_activity(
                job_id, match.group("run"), data))
            return True
        if (match := INBOX_RUN_ACK.fullmatch(path)):
            self._inbox_agent(lambda job_id: INBOX.acknowledge(
                job_id, match.group("run"), match.group("answer"), data))
            return True
        if (match := INBOX_REQUEST_ACTION.fullmatch(path)):
            if match.group("what") == "withdraw":
                self._inbox_agent(lambda job_id: self._opened(INBOX.withdraw_request(
                    job_id, match.group("request"))))
            else:
                self._inbox_agent(lambda job_id: self._replaced(INBOX.supersede_request(
                    job_id, match.group("request"), data)))
            return True
        if path == "/api/service-jobs/inbox/tokens":
            self._inbox_mint(data)
            return True
        if (match := INBOX_OWNER_ANSWER.fullmatch(path)):
            self._inbox_owner(lambda who: self._opened(INBOX.answer(
                match.group("request"), data, answered_by=who)))
            return True
        if (match := INBOX_OWNER_REVOKE.fullmatch(path)):
            self._inbox_owner(lambda _who: INBOX.revoke_token(match.group("token")))
            return True
        if (match := INBOX_OWNER_RUN_PIN.fullmatch(path)):
            if match.group("what") == "pin":
                self._inbox_owner(lambda _who: INBOX.pin_run(match.group("run")))
            else:
                self._inbox_owner(lambda _who: INBOX.unpin_run(match.group("run")))
            return True
        return False

    # ── the chat — the conversation with the assistant ─────────────────────────────

    def _chat_owner(self, work) -> None:
        """Run one operator chat action behind the inbox's verifier, then answer as JSON.

        The door, the cookie and the checks are the inbox's own, reused unchanged: one
        operator login serves Needs you, Running and the Chat tab alike, and a remembered
        session has its credential verified again on every request. Nothing here can
        reach an inbox request or an approval.
        """
        session_id = _session_cookie_value(self.headers)
        try:
            identity, extra, _session = self._inbox_owner_credential()
        except HumanRefusal as refusal:
            extra = []
            if refusal.status == 401 and session_id:
                _forget_credential(session_id)
                extra = [("Set-Cookie", _cleared_session_cookie())]
            self._json(refusal.status, {"error": refusal.error}, extra=extra)
            return
        try:
            result = work(identity)
        except (chat.ChatError, inbox.InboxError) as refused:
            self._json(refused.status, refused.body(), extra=extra)
            return
        self._json(200, result, extra=extra)

    def _chat_producer(self, work) -> None:
        """Run one producer action for the producer its own bearer token names.

        A producer token is not an operator login and never becomes one: the operator
        routes verify a human, and this route reaches nothing the operator acts on.
        """
        values = self.headers.get_all("Authorization") or []
        try:
            if (len(values) != 1 or not values[0].startswith("Bearer ")
                    or not values[0][len("Bearer "):].strip()):
                raise chat.ChatError(401, "producer_token_required",
                                     "a producer token is required")
            producer = CHAT_PRODUCERS.authenticate(values[0][len("Bearer "):].strip())
            result = work(producer)
        except chat.ChatError as refused:
            self._json(refused.status, refused.body())
            return
        self._json(200, result)

    @staticmethod
    def _chat_engine():
        if CHAT_ENGINE is None:
            raise chat.ChatError(503, "chat_engine_off", "the chat engine is not running")
        return CHAT_ENGINE

    def _chat_upload(self) -> None:
        """Store one attachment the operator picked or pasted: the body is the file itself.

        The type comes from ``Content-Type`` and the name from ``X-Attachment-Name``
        (percent-encoded); the chat module decides from the bytes what it really is. A body
        over the image limit is refused before it is read, and the connection is closed.
        Nothing of the body is read, kept or dropped, until the operator's sign-in has
        verified: a caller who is not signed in is refused and the connection is closed.
        """
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._json(411, {"error": "length_required"})
            return
        if length <= 0:
            self._json(400, {"error": "empty_attachment", "detail": "the file is empty"})
            return
        keep_open = self.close_connection
        self.close_connection = True

        def store(_who):
            if length > chat.ATTACHMENT_IMAGE_BYTES:
                # A browser that is still sending when the answer arrives reports a failed
                # connection, not the 413, so a body of a plausible size is read and dropped
                # first. A much larger one is not: the connection stays marked to close.
                if length <= 8 * chat.ATTACHMENT_IMAGE_BYTES:
                    left = length
                    while left > 0:
                        chunk = self.rfile.read(min(65536, left))
                        if not chunk:
                            break
                        left -= len(chunk)
                    if left == 0:
                        self.close_connection = keep_open
                raise chat.ChatError(413, "attachment_too_large",
                                     "an image is limited to 3 MB; a text file to 16 KB",
                                     limit=chat.ATTACHMENT_IMAGE_BYTES)
            data = self.rfile.read(length)
            self.close_connection = keep_open
            name = unquote(self.headers.get("X-Attachment-Name", ""))
            mime = self.headers.get("Content-Type", "")
            return CHAT.add_attachment(name, mime, data)

        self._chat_owner(store)

    def _chat_attachment(self, attachment_id: str) -> None:
        """The bytes of one attachment, for the operator's own page, and nothing that runs.

        Only the four image types and plain text are ever stored, the type is sent as
        stored with ``nosniff``, and the policy forbids the answer from loading anything, so
        a file cannot become a page.
        """
        session_id = _session_cookie_value(self.headers)
        try:
            self._inbox_owner_credential()
            held = CHAT.attachment(attachment_id)
        except HumanRefusal as refusal:
            extra = []
            if refusal.status == 401 and session_id:
                _forget_credential(session_id)
                extra = [("Set-Cookie", _cleared_session_cookie())]
            self._json(refusal.status, {"error": refusal.error}, extra=extra)
            return
        except chat.ChatError as refused:
            self._json(refused.status, refused.body())
            return
        body = held["data"]
        safe = re.sub(r'[^A-Za-z0-9._ -]', "_", held["name"])[:80] or "attachment"
        self.send_response(200)
        self.send_header("Content-Type", held["mime"] + ("; charset=utf-8"
                                                         if held["kind"] == "text" else ""))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Disposition", f'inline; filename="{safe}"')
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
        self.send_header("Cache-Control", "private, max-age=3600")
        self.end_headers()
        self.wfile.write(body)

    def _chat_get(self, path: str, query) -> bool:
        """Answer a chat GET, or say this is not one."""
        if (match := CHAT_ATTACHMENT.fullmatch(path)):
            self._chat_attachment(match.group("attachment"))
            return True
        if path == CHAT_THREADS:
            self._chat_owner(lambda _who: CHAT.threads())
            return True
        if (match := CHAT_THREAD_MESSAGES.fullmatch(path)):
            thread_id = match.group("thread")
            after = (query.get("after") or [""])[0]
            limit = (query.get("limit") or [""])[0]
            before = (query.get("before") or [""])[0]
            newest = (query.get("newest") or [""])[0]

            def read(_who):
                return CHAT.messages(thread_id, after=after, limit=limit,
                                     before=before, newest=newest)

            self._chat_owner(read)
            return True
        if (match := CHAT_MESSAGE.fullmatch(path)):
            message_id = match.group("message")
            self._chat_owner(lambda _who: CHAT.message(message_id))
            return True
        if CHAT_FEATURES["trace"] and (match := CHAT_TRACE.fullmatch(path)):
            message_id = match.group("message")
            self._chat_owner(lambda _who: CHAT.trace(message_id))
            return True
        return False

    def _chat_post(self, path: str, data: dict) -> bool:
        """Answer a chat POST, or say this is not one."""
        if (match := CHAT_THREAD_MESSAGES.fullmatch(path)):
            thread_id = match.group("thread")

            def send(_who):
                result = CHAT.submit_owner_message(thread_id, data)
                if CHAT_ENGINE is not None:
                    # The message is stored; this only saves the engine one idle sleep.
                    CHAT_ENGINE.wake()
                return result

            self._chat_owner(send)
            return True
        if (match := CHAT_RETRY.fullmatch(path)):
            message_id = match.group("message")

            def retry(_who):
                result = CHAT.retry_message(message_id, data)
                if CHAT_ENGINE is not None:
                    CHAT_ENGINE.wake()
                return result

            self._chat_owner(retry)
            return True
        if (match := CHAT_APPROVAL.fullmatch(path)):
            message_id = match.group("message")
            self._chat_owner(lambda _who: self._chat_engine().answer_approval(message_id, data))
            return True
        if (match := CHAT_STOP.fullmatch(path)):
            message_id = match.group("message")
            self._chat_owner(lambda _who: self._chat_engine().stop_turn(message_id))
            return True
        if CHAT_FEATURES["steer"] and (match := CHAT_STEER.fullmatch(path)):
            message_id = match.group("message")
            self._chat_owner(lambda _who: self._chat_engine().steer_turn(message_id, data))
            return True
        if path == CHAT_PRODUCER_MESSAGES:
            self._chat_producer(lambda producer: CHAT.producer_message(producer, data))
            return True
        if (match := CHAT_PRODUCER_REVISE.fullmatch(path)):
            message_id = match.group("message")
            self._chat_producer(
                lambda producer: CHAT.revise_message(producer, message_id, data))
            return True
        return False

    def do_GET(self):  # noqa: N802
        url = urlparse(self.path)
        path = url.path
        if path == "/vapid-public-key":
            self._json(200, {"publicKey": VAPID_PUBLIC})
        elif path == "/health":
            self._json(200, {"ok": True, "devices": subs.ids()})
        elif re.fullmatch(r'/api/service-jobs/review/[a-f0-9]{32}', path):
            self._service_job_request('review/' + path.rsplit('/', 1)[1])
        elif path == '/api/service-jobs/session':
            self._service_job_session()
        elif path == '/api/service-jobs/devices':
            # The operator's own remembered devices. No credential and no session id is in it.
            current = _session_cookie_value(self.headers)
            self._inbox_owner(lambda _who: {
                "devices": remembered_devices(current),
                "stays_signed_in_days": REVIEW_SESSION_TTL_S // 86400})
        elif INBOX_ENABLED and self._terminal_get(path):
            pass
        elif INBOX_ENABLED and self._inbox_get(path, parse_qs(url.query)):
            pass
        elif CHAT_ENABLED and self._chat_get(path, parse_qs(url.query)):
            pass
        elif (review := REVIEW_PATH.fullmatch(path)):
            self._legacy_review(review.group(1))
        else:
            self._static()

    def do_POST(self):  # noqa: N802
        path = urlparse(self.path).path
        if INBOX_ENABLED and (picture := TERMINAL_IMAGE.fullmatch(path)):
            self._terminal_image(picture.group("dest"), picture.group("name"))
            return
        if CHAT_ENABLED and path == CHAT_ATTACHMENTS:
            # The one POST whose body is a file's bytes, not JSON: read under its own cap.
            self._chat_upload()
            return
        data = self._read_json()
        if self._body_too_large:
            self._json(413, {"error": "too_large",
                             "detail": "a request body is limited to 64 KiB"})
            return
        data = data or {}

        if INBOX_ENABLED and self._terminal_post(path, data):
            return

        if INBOX_ENABLED and self._settings_post(path, data):
            return

        if INBOX_ENABLED and self._inbox_post(path, data):
            return

        if CHAT_ENABLED and self._chat_post(path, data):
            return

        if path == '/api/service-jobs/logout':
            self._service_job_logout()
            return

        if path == '/api/service-jobs/devices/sign-out':
            # The operator signs one of their own remembered devices out, from any of them.
            def sign_out(_who):
                if not isinstance(data, dict) or set(data) != {"device"}:
                    raise inbox.InboxError(400, "invalid_device", "send exactly device")
                if not forget_device(data["device"]):
                    raise inbox.InboxError(404, "unknown_device", "that device is not signed in")
                return {"ok": True}
            self._inbox_owner(sign_out)
            return

        if path == '/api/service-jobs/assistant-name':
            # Renaming is presentation only: the stored actor id, threads, messages and
            # pending decisions are untouched, so nothing else has to change with it.
            def rename(_who):
                if not isinstance(data, dict) or set(data) != {"display_name"}:
                    raise inbox.InboxError(400, "invalid_name", "send exactly display_name")
                try:
                    return {"assistant": naming.rename(data["display_name"]),
                            "assistant_id": naming.ASSISTANT_ID}
                except naming.NameRefused as refused:
                    raise inbox.InboxError(400, "invalid_name", str(refused)) from None
                except OSError:
                    raise inbox.InboxError(503, "settings_not_writable",
                                           "the console could not store the name") from None
            self._inbox_owner(rename)
            return

        if path == '/api/service-jobs/decision':
            if not isinstance(data, dict) or set(data) != {'plan_id', 'decision'}:
                self._json(400, {'error': 'invalid_decision_fields'})
                return
            self._service_job_request('decision', data)
            return

        if path == "/subscribe":
            device = data.get("device", "")
            if device not in DEVICES:
                self._json(403, {"error": "rejected", "reason": "device not allowlisted"})
                return
            if data.get("app_server_key") != VAPID_PUBLIC:
                self._json(403, {"error": "rejected", "reason": "vapid key mismatch"})
                return
            needed = ("endpoint", "p256dh", "auth")
            if not all(data.get(k) for k in needed):
                self._json(400, {"error": "validation_failed"})
                return
            sub = {k: data[k] for k in ("endpoint", "p256dh", "auth")}
            if not LO_CONSOLE_WEBHOOK_BASE:
                # Log-only mode: no harness to answer, so this container is
                # the only registry and keeping the subscription is honest.
                subs.register(device, sub)
                self._json(200, {"ok": True, "device": device})
                return
            # ⚠ The harness's answer IS the registration. Its rail refuses a
            # subscription its audit trail cannot vouch for, so nothing is stored
            # unless the harness accepted: a best-effort call whose result was
            # thrown away would let the console say "Push enabled" while the
            # harness held no device, and every approval push after it would 404
            # with nothing saying why. A refusal names itself and can be retried
            # once the harness's audit trail is repaired.
            try:
                res = self._forward_to_harness("/webhook/webpush/subscribe", data)
            except (RailUnreachable, RailRedirected) as broken:
                self._rail_refused(broken, registration=True)
                return
            status, body = res
            if not (200 <= status < 300 and isinstance(body, dict) and body.get("ok") is True):
                reason = body.get("error") if isinstance(body, dict) else None
                self._json(502, {"ok": False, "error": "harness_refused_registration",
                                 "reason": reason or f"the harness returned {status}",
                                 "retry_allowed": True})
                return
            subs.register(device, sub)
            self._json(200, {"ok": True, "device": device})
            return

        if path == "/api/send":
            device = data.get("device", "")
            sub = subs.get(device)
            if sub is None:
                self._json(404, {"error": "no_subscription", "device": device})
                return
            card = {
                "tag": (data.get("data") or {}).get("tag", ""),
                "title": data.get("title", ""),
                "body": (data.get("body_lines") or []),
                "actions": (data.get("data") or {}).get("actions", []),
            }
            review_url = (data.get('data') or {}).get('url')
            if isinstance(review_url, str):
                card['url'] = review_url
            plaintext = _b64_json(card)
            try:
                result = webpush.send_push(
                    sub["endpoint"], sub["p256dh"], sub["auth"], plaintext,
                    VAPID_PRIVATE, VAPID_PUBLIC, SUBJECT,
                )
            except Exception as exc:  # degraded send, never auto-approve
                self._json(502, {"error": "send_failed", "detail": f"{type(exc).__name__}: {exc}"})
                return
            self._json(200, {"ok": True, **result})
            return

        if path == "/api/decision":
            # The body is read first so this connection stays framed, then the
            # HUMAN is authenticated, then what they pressed is validated. The
            # body is never a credential: an unverified press reaches neither the
            # harness's transport secret nor the approval queue.
            try:
                credential = self._human_credential()
            except HumanRefusal as refusal:
                self._json(refusal.status, {"error": refusal.error})
                return
            if (not isinstance(data, dict)
                    or set(data) != {"action", "request_hash"}
                    or not isinstance(data["action"], str)
                    or not DECISION_ACTION.fullmatch(data["action"])
                    or not isinstance(data["request_hash"], str)
                    or not DECISION_PROOF.fullmatch(data["request_hash"])):
                # Both halves or neither. A press that carries only the id is the
                # defect this check closes, so it is refused here as well as at the
                # harness — the phone never gets to ask the harness to remember
                # what it was shown.
                self._json(400, {"error": "invalid_decision_fields"})
                return
            try:
                res = self._forward_to_harness(f"/webhook/webpush/{data['action']}",
                                             {"request_hash": data["request_hash"]},
                                             human_credential=credential)
            except (RailUnreachable, RailRedirected) as broken:
                # The harness unreachable, or answering a redirect, is NOT an
                # approval and not a refusal of the request either. The press may
                # have reached the harness, so nothing here claims to know the
                # outcome: the phone is told to read the review, which is the only
                # thing that can say whether the press decided. Hence
                # ``decision=True``, which is what withholds ``retry_allowed``.
                self._rail_refused(broken, decision=True)
                return
            except HumanRefusal as refusal:
                self._json(refusal.status, {"error": refusal.error, "retry_allowed": False})
                return
            if res is None:
                self._json(501, {"error": "rail_not_wired", "detail": "LO_CONSOLE_WEBHOOK_BASE unset"})
                return
            status, body = res
            if 200 <= status < 300 and body.get("outcome") not in ("approved", "denied"):
                # The harness said OK without saying what it decided — the same
                # defect registration refuses. A 200 the phone can read as
                # "approved" must name the outcome; if it cannot, the review read
                # is the only honest next step.
                self._json(502, {"error": "rail_answer_unreadable", "retry_allowed": False})
                return
            # A pressured replay / already-decided press surfaces its 4xx as-is.
            self._json(status, body)
            return

        if path == "/api/canary":
            # Daily liveness canary: encrypted test push to every subscribed
            # device. Proves VAPID + E2E + the endpoint all still work end-to-end.
            sent: list[str] = []
            failed: list[str] = []
            for device in subs.ids():
                sub = subs.get(device)
                try:
                    webpush.send_push(
                        sub["endpoint"], sub["p256dh"], sub["auth"],
                        _b64_json({"tag": "canary", "title": naming.PRODUCT_NAME, "body": ["Canary OK"]}),
                        VAPID_PRIVATE, VAPID_PUBLIC, SUBJECT,
                    )
                    sent.append(device)
                except Exception as exc:  # noqa: BLE001
                    failed.append(f"{device}: {type(exc).__name__}")
            self._json(200 if not failed else 502, {"sent": sent, "failed": failed})
            return

        self.send_error(404)


def main() -> None:
    os.makedirs(SUBSCRIPTIONS_FILE.parent, exist_ok=True)
    if SESSION_FILE:
        # A count and a place, never a credential. "memory only" here means the path is
        # set but is not on a memory filesystem, so nothing is written to it.
        store = _session_store()
        print("lo-console remembered sign-ins: " + (
            f"{_restore_sessions()} restored from {store}" if store
            else "memory only, so a restart of the console signs every device out ("
                 f"{_session_store_problem(os.path.dirname(SESSION_FILE) or '.')})"), flush=True)
    if INBOX_ENABLED:
        # Create or migrate the inbox database before the first request. A schema that
        # cannot be written is a boot failure, not a page that quietly reads nothing.
        INBOX.ensure_schema()
        print(f"lo-console inbox enabled: {INBOX_DB}", flush=True)
    if CHAT_ENABLED:
        # The conversation record is created (or migrated) before the first request, and
        # the engine starts with the server: a message stored before the engine existed
        # is still work it picks up, because the message and its turn are one transaction.
        CHAT.ensure_schema()
        print(f"lo-console chat enabled: {CHAT_DB} via {CHAT_RELAY_URL}; "
              + ", ".join(f"{name} {'on' if on else 'off'}"
                          for name, on in CHAT_FEATURES.items()), flush=True)
        CHAT_ENGINE.start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"lo-console listening on :{PORT}", flush=True)
    try:
        server.serve_forever()
    finally:
        if CHAT_ENGINE is not None:
            CHAT_ENGINE.stop()
        server.server_close()


if __name__ == "__main__":
    main()
