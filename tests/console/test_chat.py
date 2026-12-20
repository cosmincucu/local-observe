"""The Chat tab's server half: ``chat.py`` and its wiring in ``app.py``.

These tests load the shipped ``app.py``, ``chat.py`` and ``inbox.py`` with their
environment pointed at a temporary directory, bind the real ``Handler`` to an ephemeral
loopback port and drive the whole vertical slice over HTTP: the operator sends a message
from the phone, the engine submits it to a fake relay that behaves like a real one, the
assistant's answer lands in the transcript, and a producer posts and revises a progress
line.

The fake relay is a real ``ThreadingHTTPServer`` implementing ``GET /health``,
``POST /v1/runs`` and ``GET /v1/runs/{run_id}`` with that behaviour: the idempotency key
replays the same run, a different body under the same key is 409, the first run of a
conversation carries its own run id as the session, and the run goes ``queued`` ->
``running`` -> ``completed`` with the reply in ``output``. A run a restart lost reads
``unknown``, an id the fake does not know is 404, a cold start answers 503 and can be told
to hang up after creating a run (the response is lost).

The store is a real SQLite file (the container's /data volume, here in ``tmp_path``), so
the restart, the double tap and the online-backup cases are the real thing. ``webpush``
needs ``cryptography``, which the container ships and this product does not, so it is
replaced by a recording stand-in exactly as the inbox tests do.

``chat.js`` and ``chat.css`` are the browser side of the tab. These tests place placeholder
files in a temporary static directory for the "chat on" cases (app.py swaps ``STATIC`` for
it), so no test depends on the browser assets being present and nothing adds those files to
the tree. With chat off the check is the 404 that happens before any file is looked at.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import sys
import threading
import time
import types
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONSOLE_DIR = os.path.join(REPO, "local_observe", "console")
STATIC = os.path.join(CONSOLE_DIR, "static")

#: The synthetic operator login: the fixture credential the inbox tests use too, verified by
#: a stand-in for the native identity service.
HUMAN = "Basic Zml4dHVyZS1vd25lcjpmaXh0dXJlLXBhc3N3b3Jk"
IDENTITY = {"identity": "owner-operator", "role": "human"}
ADMIN = "admin-token-for-the-chat-test"
PRODUCER = "console-chat-fixture-producer"
RELAY_TOKEN = "relay-token-for-the-chat-test"
#: The assistant's own producer token and the reader token the summary route takes. Built
#: from pieces so no literal here is key-shaped.
ASSISTANT_TOKEN = "-".join(["fixture", "assistant", "producer"] + ["9876543210"] * 2)  # gitleaks:allow
READER = "-".join(["fixture", "reader"] + ["0123456789"] * 3)      # gitleaks:allow
PLAN = "0123456789abcdef0123456789abcdef"      # a service-job plan id: 32 hex digits

#: How many ticks the tests drive the engine with; one step is one tick, so the count is generous.
STEPS = 60


class _FakeWebPush(types.ModuleType):
    """A stand-in for ``webpush``: a keypair generator and one recording send seam."""

    def __init__(self) -> None:
        super().__init__("webpush")
        self.calls: list[dict] = []
        self.raise_with: Exception | None = None
        self.generated = 0

    def generate_vapid_keys(self):
        self.generated += 1
        return "PUB-%d" % self.generated, "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n"

    def send_push(self, endpoint, p256dh, auth, plaintext, private_pem, public_b64url,
                  subject="", **kw):
        self.calls.append({"endpoint": endpoint, "plaintext": plaintext, "subject": subject})
        if self.raise_with is not None:
            raise self.raise_with
        return {"status": 201, "reason": "Created"}


class _Reply(io.BytesIO):
    status = 200


class _NativeIdentity:
    """The ``/v1/me`` seam: a credential is named a human only when it is HUMAN."""

    def __init__(self) -> None:
        self.calls: list = []
        self.outage = False

    def open(self, request, timeout):
        assert request.full_url == "https://operator.example.test/v1/me"
        self.calls.append(request)
        if self.outage:
            raise urllib.error.URLError("synthetic native identity outage")
        claim = IDENTITY if request.get_header("Authorization") == HUMAN else \
            {"identity": "assistant", "role": "agent"}
        return _Reply(json.dumps(claim).encode())


# ── the fake relay ─────────────────────────────────────────────────────────────

class _FakeRelay:
    """The relay in the assistant's network namespace, with the behaviour a real relay shows.

    ``POST /v1/runs`` needs ``Idempotency-Key`` and ``{"input", "session_id"}``; the same
    key with the same body replays the same run, the same key with a different body is
    409. A run is ``completed`` with an echo of its input unless ``hold`` keeps it
    ``queued`` (the test then calls ``finish``, ``refuse``, ``unknown``...).

    A run's status carries the fields the agent harness sends: ``object``, ``run_id``,
    ``status``, ``session_id``, ``last_event``, the reply in ``output`` when it completed,
    and the harness's own ``error`` when it did not. ``interrupt`` is the status the
    assistant publishes when it restarts, with ``last_event`` overwritten as the harness
    does (``api_server_runs.py``: ``_mark_shutdown_interrupted_runs``).
    """

    def __init__(self) -> None:
        self.runs: dict[str, dict] = {}
        self.keys: dict[str, dict] = {}
        self.submits: list[dict] = []
        self.polls: list[str] = []
        self.controls: list[tuple] = []      # (control, run_id, body) as received
        self.cold = 0           # answer 503 this many times, as a cold start does
        self.lose = 0            # create the run, then drop the connection without answering
        self.hold = False        # new runs stay "queued" until the test moves them
        self.dead = False        # answer 502 for every submit (``assistant_unreachable``)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _relay_handler(self))
        self.port = self.server.server_address[1]
        self.url = "http://127.0.0.1:%d" % self.port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    # -- what the fake assistant does with a run ---------------------------------------
    def finish(self, run_id: str, output: str | None = None) -> None:
        run = self.runs[run_id]
        run["status"] = "completed"
        if output is not None:
            run["output"] = output

    def finish_all(self, output: str | None = None) -> None:
        for run_id in list(self.runs):
            self.finish(run_id, output)

    def mark(self, run_id: str, status: str, *, error: str = "",
             last_event: str = "") -> None:
        run = self.runs[run_id]
        run["status"] = status
        run["last_event"] = last_event or ("run." + status)
        if error:
            run["error"] = error

    def interrupt(self, run_id: str) -> None:
        """A restart of the assistant: the harness publishes ``interrupted`` and its own reason."""
        self.mark(run_id, "interrupted",
                  error="Gateway shutdown interrupted the run.",
                  last_event="run.interrupted")

    def run_ids(self) -> list[str]:
        return list(self.runs)

    def ask_approval(self, run_id: str, request_id: str, command: str) -> None:
        """The assistant's run stops on a flagged command, as the agent harness publishes it."""
        run = self.runs[run_id]
        run["status"] = "waiting_for_approval"
        # The control shape the harness publishes for a pending approval.
        run["pending_controls"] = [{"kind": "approval", "prompt_id": request_id,
                                    "execution_generation": 1, "command": command,
                                    "description": "sudo with a privilege flag",
                                    "choices": ["once", "deny", "session", "always"]}]


def _relay_handler(fake: _FakeRelay):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, status: int, body) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _authorised(self) -> bool:
            given = self.headers.get("Authorization", "")
            if given != "Bearer " + RELAY_TOKEN:
                self._send(401, {"error": "unauthorised"})
                return False
            return True

        def do_GET(self):  # noqa: N802
            path = urlparse(self.path).path
            if path == "/health":
                return self._send(200, {"relay": "ok", "assistant": "ok"})
            if not self._authorised():
                return
            if path.startswith("/v1/runs/"):
                run_id = path[len("/v1/runs/"):]
                fake.polls.append(run_id)
                run = fake.runs.get(run_id)
                if run is None:
                    return self._send(404, {"error": "no_such_run"})
                answer = {
                    "object": "hermes.run", "run_id": run_id, "status": run["status"],
                    "session_id": run["session_id"],
                    "last_event": run.get("last_event", ""),
                    "output": run["output"] if run["status"] == "completed" else ""}
                for extra in ("error", "tools", "tool_count", "pending_controls"):
                    if extra in run:
                        answer[extra] = run[extra]
                return self._send(200, answer)
            return self._send(404, {"error": "not_found"})

        def do_POST(self):  # noqa: N802
            path = urlparse(self.path).path
            control = re.fullmatch(r"/v1/runs/(run_[0-9a-f]{32})/(approval|stop)", path)
            if control:
                if not self._authorised():
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
                run = fake.runs.get(control.group(1))
                fake.controls.append((control.group(2), control.group(1), body))
                if run is None:
                    return self._send(404, {"error": "no_such_run"})
                if control.group(2) == "stop":
                    run["status"] = "cancelled"
                    run.pop("pending_controls", None)
                    return self._send(200, {"run_id": run["run_id"], "status": "stopping"})
                waiting = (run.get("pending_controls") or [None])[0]
                # The assistant's rule: exactly these three fields, or the request is refused.
                if set(body) != {"request_id", "execution_generation", "choice"}:
                    return self._send(400, {"error": "invalid_params"})
                if not waiting or waiting["prompt_id"] != body.get("request_id") \
                        or waiting["execution_generation"] != body.get("execution_generation"):
                    return self._send(409, {"error": "approval_not_pending"})
                run.pop("pending_controls")
                run["status"] = "running"
                return self._send(200, {"run_id": run["run_id"], "choice": body["choice"],
                                        "resolved": 1})
            if path != "/v1/runs":
                return self._send(404, {"error": "not_found"})
            if not self._authorised():
                return
            key = self.headers.get("Idempotency-Key", "")
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            if not 8 <= len(key) <= 128:
                return self._send(400, {"error": "idempotency_key_required"})
            if fake.cold > 0:
                fake.cold -= 1
                fake.submits.append({"key": key, "input": None, "session_id": None,
                                     "refused": True})
                return self._send(503, {"error": "assistant_starting"})
            if fake.dead:
                fake.submits.append({"key": key, "input": None, "session_id": None,
                                     "refused": True})
                return self._send(502, {"error": "assistant_unreachable"})
            body = json.loads(raw)
            fake.submits.append({"key": key, "input": body.get("input"),
                                 "session_id": body.get("session_id"),
                                 "images": body.get("images"),
                                 "fields": sorted(body),
                                 "instructions": body.get("instructions")})
            known = fake.keys.get(key)
            if known is not None:
                if known["body"] != raw:
                    return self._send(409, {"error": "idempotency_conflict"})
                return self._send(202, {"run_id": known["run_id"], "status": "started",
                                        "replayed": True})
            run_id = "run_" + secrets.token_hex(16)
            session = body.get("session_id") or run_id
            fake.runs[run_id] = {"run_id": run_id, "status": "queued" if fake.hold
                                 else "completed", "session_id": session,
                                 "input": body.get("input"),
                                 "output": "echo: " + str(body.get("input"))}
            fake.keys[key] = {"body": raw, "run_id": run_id}
            if fake.lose > 0:
                # The run exists, but the answer never arrives because the socket is dropped.
                fake.lose -= 1
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.connection.close()
                return
            self._send(202, {"run_id": run_id, "status": "started", "replayed": False})

    return Handler


def _closed_port() -> int:
    """A loopback port with no listener, so a connection is refused for real."""
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


# ── loading the shipped files ─────────────────────────────────────────────────

def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(CONSOLE_DIR, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _static_tree(tmp_path):
    """A copy of the console's static files plus placeholders for the chat tab's two assets.

    ``chat.js`` and ``chat.css`` are the browser side's files; these tests only need the
    server to serve them when chat is on, so they are created in the temporary directory and
    never in the tree.
    """
    dest = tmp_path / "static"
    dest.mkdir(exist_ok=True)
    for name in ("index.html", "inbox.js", "inbox.css"):
        if not (dest / name).exists():
            shutil.copy(os.path.join(STATIC, name), dest / name)
    for name in ("chat.js", "chat.css"):
        if (dest / name).exists():
            continue
        source = os.path.join(STATIC, name)
        if os.path.exists(source):
            shutil.copy(source, dest / name)
        elif name.endswith(".js"):
            (dest / name).write_text("/* placeholder: the browser worker's chat.js */\n",
                                     encoding="utf-8")
        else:
            (dest / name).write_text("/* placeholder: the browser worker's chat.css */\n",
                                     encoding="utf-8")
    return dest


def _load_app(monkeypatch, tmp_path, *, chat_on=True, relay_url=None, db=None, push=True):
    monkeypatch.setenv("LO_CONSOLE_DEVICES", "pixel,tablet")
    monkeypatch.setenv("LO_CONSOLE_STORE", str(tmp_path / "data" / "subscriptions.json"))
    monkeypatch.setenv("LO_CONSOLE_KEYS", str(tmp_path / "data" / "vapid.json"))
    monkeypatch.setenv("LO_CONSOLE_SUBJECT", "mailto:ops@console.example")
    monkeypatch.setenv("LO_CONSOLE_SETTINGS_FILE", str(tmp_path / "data" / "console.json"))
    monkeypatch.setenv("LO_CONSOLE_LINK_DOMAINS", "console.example")
    monkeypatch.setenv("LO_CONSOLE_PUBLIC_URL", "https://console.example")
    monkeypatch.setenv("LO_CONSOLE_WEBHOOK_BASE", "")
    monkeypatch.setenv("LO_CONSOLE_WEBHOOK_SECRET", "test-secret")
    monkeypatch.setenv("LO_CONSOLE_HUMAN_IDENTITY_URL", "https://operator.example.test/v1/me")
    monkeypatch.setenv("LO_CONSOLE_HUMAN_IDENTITY", "owner-operator")
    monkeypatch.setenv("LO_CONSOLE_INBOX_READERS_FILE", str(tmp_path / "readers.json"))
    monkeypatch.setenv("LO_CONSOLE_INBOX_PUSH", "1" if push else "0")
    monkeypatch.setenv("LO_CONSOLE_INBOX_ENABLED", "1")
    monkeypatch.setenv("LO_CONSOLE_INBOX_DB", str(tmp_path / "data" / "inbox.sqlite3"))
    monkeypatch.setenv("LO_CONSOLE_INBOX_ADMIN_TOKEN_FILE", str(tmp_path / "admin.token"))
    monkeypatch.setenv("LO_CONSOLE_INBOX_STALE_AFTER_S", "1800")
    monkeypatch.setenv("LO_CONSOLE_INBOX_UNCONFIRMED_AFTER_S", "600")
    monkeypatch.setenv("LO_CONSOLE_CHAT_ENABLED", "1" if chat_on else "")
    monkeypatch.setenv("LO_CONSOLE_CHAT_DB", str(db or tmp_path / "data" / "chat.sqlite3"))
    monkeypatch.setenv("LO_CONSOLE_CHAT_RELAY_URL", relay_url or "http://127.0.0.1:1")
    monkeypatch.setenv("LO_CONSOLE_CHAT_RELAY_TOKEN_FILE", str(tmp_path / "data" / "relay.token"))
    monkeypatch.setenv("LO_CONSOLE_CHAT_PRODUCERS_FILE", str(tmp_path / "data" / "producers.json"))
    monkeypatch.setitem(sys.modules, "webpush", _FakeWebPush())
    # app.py imports its sibling modules by name, exactly as it does in the container
    # (WORKDIR /srv/lo-console); these tests load them from the shipped files. chat is
    # imported only when its switch is on.
    monkeypatch.setitem(sys.modules, "inbox", _load("assistant_inbox_under_test", "inbox.py"))
    monkeypatch.setitem(sys.modules, "terminals", _load("console_terminals_under_test", "terminals.py"))
    monkeypatch.setitem(sys.modules, "settings", _load("lo_console_settings_under_test", "settings.py"))
    if chat_on:
        monkeypatch.setitem(sys.modules, "chat", _load("console_chat_under_test", "chat.py"))
    return _load("lo_console_chat_under_test", "app.py")


def _serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class _App:
    """A loaded app on a real loopback port, with its own temporary database and engine."""

    def __init__(self, monkeypatch, tmp_path, *, chat_on=True, db=None, relay_url=None,
                 push=True):
        self.tmp = tmp_path
        tmp_path.mkdir(parents=True, exist_ok=True)
        (tmp_path / "admin.token").write_text(ADMIN + "\n", encoding="utf-8")
        (tmp_path / "readers.json").write_text(json.dumps({
            "assistant": {"sha256": hashlib.sha256(READER.encode()).hexdigest()},
        }), encoding="utf-8")
        data = tmp_path / "data"
        data.mkdir(exist_ok=True)
        (data / "relay.token").write_text(RELAY_TOKEN + "\n", encoding="utf-8")
        (data / "producers.json").write_text(json.dumps({
            "relay": {"sha256": hashlib.sha256(PRODUCER.encode()).hexdigest()},
            "assistant": {"sha256": hashlib.sha256(ASSISTANT_TOKEN.encode()).hexdigest()},
        }), encoding="utf-8")
        if not (data / "subscriptions.json").exists():
            (data / "subscriptions.json").write_text(json.dumps({
                "pixel": {"endpoint": "https://push.example/send/pixel",
                          "p256dh": "BP256-pixel", "auth": "auth16"},
                "tablet": {"endpoint": "https://push.example/send/tablet",
                           "p256dh": "BP256-tablet", "auth": "auth16"},
            }), encoding="utf-8")
        self.app = _load_app(monkeypatch, tmp_path, chat_on=chat_on, db=db,
                             relay_url=relay_url, push=push)
        self.native = _NativeIdentity()
        monkeypatch.setattr(self.app, "IDENTITY_OPENER", self.native)
        monkeypatch.setattr(self.app, "VERIFY_REUSE_S", 0.0)    # every read is verified
        if chat_on:
            monkeypatch.setattr(self.app, "STATIC", _static_tree(tmp_path))
        self.server = _serve(self.app.Handler)
        self.port = self.server.server_address[1]
        self.base = "http://127.0.0.1:%d" % self.port

    def engine_on(self, relay_url, *, retry_delays=(0.0,) * 8, token_file=None,
                  unfamiliar_wait_s=None, now=None):
        """Point the engine at a relay, with every retry and poll interval set to zero."""
        extra = {} if now is None else {"now": now}
        if unfamiliar_wait_s is not None:
            extra["unfamiliar_wait_s"] = unfamiliar_wait_s
        self.app.CHAT_ENGINE = self.app.chat.Engine(
            self.app.CHAT,
            self.app.chat.Relay(relay_url, token_file or (self.tmp / "data" / "relay.token")),
            retry_delays=retry_delays, poll_fast_s=0.0, poll_slow_s=0.0,
            poll_fast_window_s=0.0, idle_sleep_s=0.01,
            # As app.py wires it: the operator's requirements, asked per turn.
            instructions=lambda: self.app.SETTINGS.instructions(), **extra)
        self.engine = self.app.CHAT_ENGINE
        return self.engine

    def stop(self):
        if getattr(self, "engine", None) is not None:
            self.engine.stop()
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def pwa(monkeypatch, tmp_path):
    relay = _FakeRelay()
    app = _App(monkeypatch, tmp_path)
    app.engine_on(relay.url)
    app.relay = relay
    yield app
    app.stop()
    relay.stop()


# ── HTTP helpers ──────────────────────────────────────────────────────────────

def _call(ns, method, path, body=None, *, auth=None, headers=None, cookie=None):
    """One request; ``path`` is sent verbatim, so any route shape can be probed."""
    conn = http.client.HTTPConnection("127.0.0.1", ns.port, timeout=10)
    data = None if body is None else (
        body if isinstance(body, bytes) else json.dumps(body).encode())
    sent = {"Content-Type": "application/json"} if data else {}
    if auth:
        sent["Authorization"] = auth
    if cookie:
        sent["Cookie"] = cookie
    sent.update(headers or {})
    conn.request(method, path, body=data, headers=sent)
    response = conn.getresponse()
    payload = response.read()
    fields = response.getheaders()
    conn.close()
    try:
        decoded = json.loads(payload) if payload else None
    except ValueError:
        decoded = payload.decode("utf-8", "replace")
    return response.status, decoded, fields


def _raw(ns, method, path, *, cookie=None):
    """One request whose answer is bytes rather than JSON: (status, body, header fields)."""
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", ns.port, timeout=10)
    conn.request(method, path, headers={"Cookie": cookie} if cookie else {})
    response = conn.getresponse()
    try:
        return response.status, response.read(), response.getheaders()
    finally:
        conn.close()


def _header(fields, name):
    for key, value in fields:
        if key.lower() == name.lower():
            return value
    return None


def _cookie(ns) -> str:
    status, _, fields = _call(ns, "GET", "/api/service-jobs/chat/threads", auth=HUMAN)
    assert status == 200
    value = _header(fields, "Set-Cookie")
    assert value and value.startswith("lo_console_session=")
    return value.split(";", 1)[0]


MAIN = "thr_main000000000000"


def _threads(ns, *, auth=HUMAN, cookie=None):
    status, answer, _ = _call(ns, "GET", "/api/service-jobs/chat/threads",
                              auth=None if cookie else auth, cookie=cookie)
    assert status == 200, answer
    return answer


def _messages(ns, *, after=0, limit=None, thread=MAIN, cookie=None):
    path = "/api/service-jobs/chat/threads/%s/messages?after=%s" % (thread, after)
    if limit is not None:
        path += "&limit=%s" % limit
    status, answer, _ = _call(ns, "GET", path, auth=None if cookie else HUMAN, cookie=cookie)
    assert status == 200, answer
    return answer


def _send(ns, text, client_id=None, *, thread=MAIN, reply_to="", cookie=None):
    return _call(ns, "POST", "/api/service-jobs/chat/threads/%s/messages" % thread,
                 {"client_message_id": client_id or ("tap-" + secrets.token_hex(8)),
                  "text": text, "reply_to": reply_to},
                 auth=None if cookie else HUMAN, cookie=cookie)


def _send_ok(ns, text, client_id=None, **kw) -> dict:
    status, answer, _ = _send(ns, text, client_id, **kw)
    assert status == 200, answer
    return answer


def _status_of(ns, message_id) -> str:
    status, answer, _ = _call(ns, "GET", "/api/service-jobs/chat/messages/%s" % message_id,
                              auth=HUMAN)
    assert status == 200, answer
    return answer["message"]["status"]


def _drive(ns, *, steps=STEPS, until=None):
    """Tick the engine, stopping early once ``until`` says the work is done."""
    for _ in range(steps):
        ns.app.CHAT_ENGINE.step()
        if until is not None and until():
            return
    if until is not None:
        raise AssertionError("the engine did not reach the expected state")


def _producer(ns, body, *, token=PRODUCER):
    return _call(ns, "POST", "/api/chat/producer/messages", body,
                 auth="Bearer " + token)


def _transcript(ns) -> list[dict]:
    """The conversation in the order the page shows it: by seq, not by change."""
    return sorted(_messages(ns)["messages"], key=lambda item: item["seq"])


# ── the assistant's state without a message ──────────────────────────────────────────

def test_the_engine_learns_the_assistants_state_from_the_relays_health(pwa):
    """Chat reports the assistant's state from the relay's ``/health``, without a message.

    Every restart of the app leaves the state unknown until something asks the relay, so the
    engine probes ``GET /health`` and records ``ok`` or ``unreachable``.
    """
    assert pwa.app.CHAT.relay_state == "unknown"
    assert pwa.engine.probe() is None                 # off until the app turns it on
    assert pwa.engine.probe(force=True) == "ok"
    assert pwa.app.CHAT.relay_state == "ok"
    assert pwa.relay.submits == [] and pwa.relay.polls == []   # nothing is sent to the assistant
    # A relay that is gone reads as unreachable, never as unknown.
    gone = pwa.engine_on("http://127.0.0.1:9")
    assert gone.probe(force=True) == "unreachable"
    assert pwa.app.CHAT.relay_state == "unreachable"
    # Asked no more than once per interval.
    gone.health_every_s = 60.0
    assert gone.probe() is None


def test_the_assistants_approval_request_comes_to_chat_and_is_answered_there(pwa):
    """An approval the assistant asks for under a chat run is shown in Chat and answered there.

    A flagged command stops the run in ``waiting_for_approval``; the request becomes the
    conversation's one pending approval and is answered over the chat route, so it cannot
    expire unanswered.
    """
    pwa.relay.hold = True
    message = _send_ok(pwa, "Ask Astra for a fact", "tap-approval-0001")["message"]
    mid = message["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, mid) == "working")
    assert _messages(pwa)["approval"] is None
    run_id = pwa.relay.run_ids()[0]
    request_id = "ad98840c9cd045f88b0275f4fd18286f"
    pwa.relay.ask_approval(run_id, request_id, "ssh host-b sudo -n console-launcher start")
    _drive(pwa, until=lambda: _messages(pwa)["approval"] is not None)
    waiting = _messages(pwa)["approval"]
    assert waiting["message_id"] == mid and waiting["request_id"] == request_id
    assert waiting["command"] == "ssh host-b sudo -n console-launcher start"
    assert waiting["choices"] == ["once", "session", "always", "deny"]   # the choices offered
    assert _status_of(pwa, mid) == "working"            # waiting is not an ended turn
    # One notification per request, carrying no command text and not repeated on every poll.
    first = len([p for p in _push_payloads() if p.get("tag") == "chat-approval"])
    _drive(pwa, steps=6)
    told = [p for p in _push_payloads() if p.get("tag") == "chat-approval"]
    assert first >= 1 and len(told) == first            # once for each enrolled device
    assert "ssh" not in json.dumps(told)
    assert told[0]["url"] == "/?chat=" + mid

    path = "/api/service-jobs/chat/messages/%s/approval" % mid
    cookie = _cookie(pwa)
    # Refused shapes: no sign-in, a wider grant, and a different request id.
    assert _call(pwa, "POST", path, {"choice": "once", "request_id": request_id})[0] == 401
    status, body, _ = _call(pwa, "POST", path, {"choice": "everything", "request_id": request_id},
                            cookie=cookie)
    assert status == 400 and body["error"] == "invalid_choice"
    status, body, _ = _call(pwa, "POST", path, {"choice": "once", "request_id": "f" * 32},
                            cookie=cookie)
    assert status == 409 and body["error"] == "approval_not_pending"
    assert pwa.relay.controls == []                     # none of those reached the assistant
    # The assistant offers a session-wide grant as well as a single approval; either is accepted.
    status, body, _ = _call(pwa, "POST", path, {"choice": "session", "request_id": request_id},
                            cookie=cookie)
    assert status == 200 and body == {"answered": True, "choice": "session",
                                      "request_id": request_id}
    assert pwa.relay.controls == [("approval", run_id,
                                   {"choice": "session", "request_id": request_id,
                                    "execution_generation": 1})]
    assert _messages(pwa)["approval"] is None
    # A second answer changes nothing and is refused as no longer pending.
    status, body, _ = _call(pwa, "POST", path, {"choice": "once", "request_id": request_id},
                            cookie=cookie)
    assert status == 409 and body["error"] == "approval_not_pending"
    pwa.relay.finish(run_id, "Rome had concrete.")
    _drive(pwa, until=lambda: _status_of(pwa, mid) == "replied")


def test_the_owner_can_stop_the_assistants_run_from_chat(pwa):
    """A run the assistant is still working on can be stopped from Chat.

    Stopping sends the relay's stop control and ends the turn, so a call that hangs does not
    hold the conversation.
    """
    pwa.relay.hold = True
    mid = _send_ok(pwa, "Start a session", "tap-stop-0001")["message"]["message_id"]
    path = "/api/service-jobs/chat/messages/%s/stop" % mid
    cookie = _cookie(pwa)
    status, body, _ = _call(pwa, "POST", path, {}, cookie=cookie)
    assert status == 409 and body["error"] == "not_running"      # not taken by the assistant yet
    _drive(pwa, until=lambda: _status_of(pwa, mid) == "working")
    run_id = pwa.relay.run_ids()[0]
    pwa.relay.ask_approval(run_id, "c52a7fa58b1d4090a6c2d310f35e882d", "ssh host-b true")
    _drive(pwa, until=lambda: _messages(pwa)["approval"] is not None)
    assert _call(pwa, "POST", path, {})[0] == 401
    status, body, _ = _call(pwa, "POST", path, {}, cookie=cookie)
    assert status == 200 and body == {"stopping": True}
    assert pwa.relay.controls == [("stop", run_id, {})]
    _drive(pwa, until=lambda: _status_of(pwa, mid) == "unknown")
    assert _messages(pwa)["approval"] is None                    # the request is gone with the run
    status, body, _ = _call(pwa, "POST", path, {}, cookie=cookie)
    assert status == 409 and body["error"] == "not_running"

    # Sending a stopped message again is a NEW run: replaying the old idempotency key would
    # hand back the run that was stopped and end the message interrupted again at once. A
    # stop says nothing about what the run did before it, so the outcome is ``unknown`` and
    # the resend is deliberate.
    pwa.relay.hold = False
    retry = "/api/service-jobs/chat/messages/%s/retry" % mid
    status, body, _ = _call(pwa, "POST", retry, {}, cookie=cookie)
    assert status == 200 and body["queued"] is True
    _drive(pwa, until=lambda: _status_of(pwa, mid) == "replied")
    assert len(pwa.relay.run_ids()) == 2 and pwa.relay.run_ids()[1] != run_id
    keys = [sent["key"] for sent in pwa.relay.submits]
    assert keys[-1] != keys[0] and keys[-1].endswith("-2")


# ── attachments: an image pasted or picked, a text file ──────────────────────

#: A real 1x1 PNG, reused below with a JPEG's first three bytes in front of it.
_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000d49444154789c6360000002000001e221bc330000000049454e44ae426082")


def _upload(ns, data, mime, name="snip.png", cookie=None, auth=None):
    return _call(ns, "POST", "/api/service-jobs/chat/attachments", data, cookie=cookie, auth=auth,
                 headers={"Content-Type": mime, "X-Attachment-Name": name})


def test_an_image_and_a_text_file_ride_a_message_to_the_assistant(pwa):
    """An image or a text file attached to a message reaches the assistant with it.

    The page may paste or pick a file; the message carries the attachments, the assistant
    receives images inline and text files appended to the input, and the transcript keeps
    the typed text.
    """
    cookie = _cookie(pwa)
    assert _upload(pwa, _PNG, "image/png")[0] == 401                       # the operator only
    status, body, _ = _upload(pwa, _PNG, "image/png", "Screenshot one.png", cookie=cookie)
    assert status == 200, body
    image = body["attachment"]
    assert image["kind"] == "image" and image["mime"] == "image/png" and image["size"] == len(_PNG)
    assert image["name"] == "Screenshot one.png"
    status, body, _ = _upload(pwa, b"line one\nline two\n", "text/x-log", "run.log", cookie=cookie)
    assert status == 200 and body["attachment"]["kind"] == "text"
    note = body["attachment"]

    status, sent, _ = _call(pwa, "POST", "/api/service-jobs/chat/threads/%s/messages" % MAIN,
                            {"client_message_id": "tap-attach-0001", "text": "What is this?",
                             "reply_to": "",
                             "attachments": [image["attachment_id"], note["attachment_id"]]},
                            cookie=cookie)
    assert status == 200, sent
    message = sent["message"]
    assert [item["attachment_id"] for item in message["attachments"]] == [
        image["attachment_id"], note["attachment_id"]]
    assert message["attachments"][0] == image          # the page is told what it carries
    _drive(pwa, until=lambda: _status_of(pwa, message["message_id"]) == "replied")
    submit = pwa.relay.submits[-1]
    assert submit["images"] == ["data:image/png;base64," + base64.b64encode(_PNG).decode()]
    assert submit["input"] == ("What is this?\n\n[Attached file: run.log]\n```\n"
                               "line one\nline two\n\n```")
    # The transcript still shows the typed text, not the file's contents.
    assert _transcript(pwa)[0]["text"] == "What is this?"

    # The operator's page reads the bytes back; nobody else does, and the answer cannot run.
    path = "/api/service-jobs/chat/attachments/" + image["attachment_id"]
    assert _call(pwa, "GET", path)[0] == 401
    status, raw, fields = _raw(pwa, "GET", path, cookie=cookie)
    assert status == 200 and raw == _PNG
    assert _header(fields, "Content-Type") == "image/png"
    assert _header(fields, "X-Content-Type-Options") == "nosniff"
    assert "sandbox" in _header(fields, "Content-Security-Policy")
    assert _call(pwa, "GET", "/api/service-jobs/chat/attachments/att_" + "0" * 16,
                 cookie=cookie)[0] == 404

    # An upload belongs to a single message and cannot be attached again.
    status, again, _ = _call(pwa, "POST", "/api/service-jobs/chat/threads/%s/messages" % MAIN,
                             {"client_message_id": "tap-attach-0002", "text": "Again",
                              "reply_to": "", "attachments": [image["attachment_id"]]},
                             cookie=cookie)
    assert status == 400 and again["field"] == "attachments"
    # A message with no attachments is submitted unchanged.
    plain = _send_ok(pwa, "No files here", "tap-attach-0003")["message"]
    assert plain["attachments"] == []
    _drive(pwa, until=lambda: _status_of(pwa, plain["message_id"]) == "replied")
    assert pwa.relay.submits[-1]["images"] is None and pwa.relay.submits[-1]["input"] == "No files here"


def test_what_cannot_be_attached_is_refused_with_a_sentence(pwa):
    cookie = _cookie(pwa)
    # Not the image its type says it is; an image type the assistant does not accept; a binary.
    status, body, _ = _upload(pwa, b"\xff\xd8\xff" + _PNG[3:], "image/png", cookie=cookie)
    assert status == 415 and body["error"] == "unsupported_attachment"
    status, body, _ = _upload(pwa, b"<svg xmlns='http://www.w3.org/2000/svg'/>", "image/svg+xml",
                              "x.svg", cookie=cookie)
    assert status == 200 and body["attachment"]["kind"] == "text"   # as text only
    status, body, _ = _upload(pwa, b"PK\x03\x04\x00\x00\xff\xfe", "application/zip", "a.zip",
                              cookie=cookie)
    assert status == 415 and "neither" in body["detail"]
    # Sizes: a text file over 16 KB or an image over 3 MB is refused before it is read.
    status, body, _ = _upload(pwa, b"a" * (16 * 1024 + 1), "text/plain", "big.txt", cookie=cookie)
    assert status == 413 and body["limit"] == 16 * 1024
    status, body, _ = _upload(pwa, _PNG + b"\x00" * (3 * 1024 * 1024), "image/png", cookie=cookie)
    assert status == 413 and body["error"] == "attachment_too_large"
    assert _upload(pwa, b"", "image/png", cookie=cookie)[0] == 400
    # More than four on one message, an id no upload produced, the same id twice.
    ids = [_upload(pwa, b"note %d" % n, "text/plain", "n%d.txt" % n, cookie=cookie)[1]
           ["attachment"]["attachment_id"] for n in range(5)]
    def send(wanted, key):
        return _call(
            pwa, "POST", "/api/service-jobs/chat/threads/%s/messages" % MAIN,
            {"client_message_id": key, "text": "x", "reply_to": "", "attachments": wanted},
            cookie=cookie)
    assert send(ids, "tap-attach-0010")[0] == 400
    assert send(["att_" + "f" * 16], "tap-attach-0011")[0] == 400
    assert send([ids[0], ids[0]], "tap-attach-0012")[0] == 400
    assert send("att", "tap-attach-0013")[0] == 400
    assert pwa.relay.submits == []                      # none of these reached the assistant
    assert send(ids[:4], "tap-attach-0014")[0] == 200   # four attachments are allowed


# ── one message, one run, one reply ───────────────────────────────────────────

def test_one_message_is_one_run_and_one_ordered_reply(pwa):
    """The phone's 200 arrives before the assistant is called, and the reply lands exactly once."""
    answer = _send_ok(pwa, "Where is the staging copy?", "tap-message-0001")
    message = answer["message"]
    assert answer["replayed"] is False
    assert message["author"] == "owner" and message["status"] == "saved"
    assert message["change"] == 1 and message["seq"] == 1
    # A 200 means stored, not sent: the assistant has not been called yet.
    assert pwa.relay.submits == []
    assert _messages(pwa)["assistant"] == "unknown"

    _drive(pwa, until=lambda: _status_of(pwa, message["message_id"]) == "replied")
    assert len(pwa.relay.submits) == 1
    submit = pwa.relay.submits[0]
    assert submit["input"] == "Where is the staging copy?"
    assert submit["session_id"] is None          # the first run opens the conversation
    assert submit["key"] == "chat-%s-1" % message["message_id"]

    transcript = _transcript(pwa)
    assert [item["seq"] for item in transcript] == [1, 2]
    reply = transcript[1]
    assert reply["author"] == "assistant" and reply["status"] == "posted"
    assert reply["reply_to"] == message["message_id"]
    assert reply["text"] == "echo: Where is the staging copy?"
    assert reply["change"] > message["change"]
    assert _messages(pwa)["assistant"] == "ok"
    # The thread carries the session id the assistant gave the first run.
    thread = _messages(pwa)["thread"]
    assert thread["agent_session_id"] == pwa.relay.run_ids()[0]


def test_the_same_message_from_a_double_tap_and_from_two_devices_is_one_message(pwa):
    first = _send_ok(pwa, "Same tap", "double-tap-0001")
    again = _send_ok(pwa, "Same tap", "double-tap-0001")
    assert again["replayed"] is True
    assert again["message"]["message_id"] == first["message"]["message_id"]
    # A second device with its own client id gets a second message and its own turn.
    other = _send_ok(pwa, "Second device", "device-two-0001")
    assert other["message"]["message_id"] != first["message"]["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, other["message"]["message_id"]) == "replied")
    # The double tap produced one run for one message; the two devices produced one each.
    assert len(pwa.relay.submits) == 2
    assert len([item for item in _transcript(pwa) if item["author"] == "owner"]) == 2

    # Reusing a client id with different text is refused and stores nothing.
    status, refused, _ = _send(pwa, "Different text", "double-tap-0001")
    assert status == 409 and refused["error"] == "client_message_id_conflict"


def test_two_messages_at_once_are_submitted_in_order_and_the_second_carries_the_session(pwa):
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda text: _send(pwa, text),
                                ["First question", "Second question"]))
    assert [status for status, _, _ in results] == [200, 200]
    owner = sorted((item for item in _transcript(pwa) if item["author"] == "owner"),
                   key=lambda item: item["seq"])
    # Both messages are stored; which one takes seq 1 depends on which request the server
    # handles first, and the transcript order is the order they are shown and submitted in.
    assert sorted(item["text"] for item in owner) == ["First question", "Second question"]

    _drive(pwa, until=lambda: _status_of(pwa, owner[1]["message_id"]) == "replied")
    assert [submit["input"] for submit in pwa.relay.submits] == \
        [item["text"] for item in owner]
    first_run = pwa.relay.run_ids()[0]
    # The follow-up is submitted after the earlier turn ends, with the session that turn made.
    assert pwa.relay.submits[1]["session_id"] == first_run
    assert pwa.relay.runs[pwa.relay.run_ids()[1]]["session_id"] == first_run
    settled = sorted((item for item in _transcript(pwa) if item["author"] == "owner"),
                     key=lambda item: item["seq"])
    assert [item["status"] for item in settled] == ["replied", "replied"]


def test_a_cold_start_503_then_success_is_one_run(pwa):
    pwa.relay.cold = 1
    message = _send_ok(pwa, "Are you awake?", "cold-start-0001")["message"]
    _drive(pwa, until=lambda: _status_of(pwa, message["message_id"]) == "replied")
    assert len(pwa.relay.run_ids()) == 1
    assert len(pwa.relay.submits) == 2          # the refused attempt plus one retry
    assert pwa.relay.submits[0]["refused"] is True
    assert pwa.relay.submits[0]["key"] == pwa.relay.submits[1]["key"]
    assert _messages(pwa)["assistant"] == "ok"


def test_an_answer_lost_after_the_run_was_created_retries_the_same_key(pwa):
    pwa.relay.lose = 1
    message = _send_ok(pwa, "Say the code word", "lost-answer-0001")["message"]
    _drive(pwa, until=lambda: _status_of(pwa, message["message_id"]) == "replied")
    # The first attempt created the run; the retry replays it, so only one run exists.
    assert len(pwa.relay.run_ids()) == 1
    assert len(pwa.relay.submits) == 2
    assert pwa.relay.submits[0]["key"] == pwa.relay.submits[1]["key"]
    assert [item["text"] for item in _transcript(pwa)][-1] == "echo: Say the code word"


# ── the assistant restarts, and what the operator may do about it ───────────────────

def test_a_run_the_assistant_reports_as_interrupted_after_a_restart_ends_the_turn(pwa):
    """``interrupted`` is terminal, so the queue moves on.

    The agent harness publishes ``interrupted`` for a run its shutdown cut short. The engine
    reads that as the end of the turn, not as work still going: otherwise the first message
    stays ``working`` and the second one the operator already sent is never submitted.
    """
    pwa.relay.hold = True
    first = _send_ok(pwa, "Read the relay log", "interrupt-first-0001")["message"]
    second = _send_ok(pwa, "Then summarise it", "interrupt-second-0002")["message"]
    _drive(pwa, until=lambda: _status_of(pwa, first["message_id"]) == "working")
    assert len(pwa.relay.submits) == 1

    pwa.relay.interrupt(pwa.relay.run_ids()[0])
    _drive(pwa, steps=30)

    seen = (_status_of(pwa, first["message_id"]),
            [submit["input"] for submit in pwa.relay.submits])
    assert seen == ("unknown", ["Read the relay log", "Then summarise it"]), seen
    assert _status_of(pwa, second["message_id"]) == "working"


def test_an_interrupted_run_that_says_a_tool_ran_is_unknown(pwa):
    """The record wins over the status word: a tool may have been applied before the restart."""
    pwa.relay.hold = True
    message = _send_ok(pwa, "Rewrite the file", "tool-ran-0001")["message"]
    message_id = message["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "working")
    pwa.relay.mark(pwa.relay.run_ids()[0], "interrupted",
                   error="Gateway shutdown interrupted the run.",
                   last_event="tool.completed")
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "unknown")
    read = _call(pwa, "GET", "/api/service-jobs/chat/messages/%s" % message_id,
                 auth=HUMAN)[1]
    assert read["message"]["status_detail"].endswith(
        "the run's record shows a tool ran")
    assert len(pwa.relay.submits) == 1


def test_an_interrupted_run_whose_record_says_no_tool_ran_is_interrupted(pwa):
    """Only a record that says no tool ran allows the status word that nothing was applied."""
    pwa.relay.hold = True
    message = _send_ok(pwa, "Just look", "no-tool-ran-0001")["message"]
    message_id = message["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "working")
    run = pwa.relay.runs[pwa.relay.run_ids()[0]]
    run["tool_count"] = 0                     # a harness reporting a tool count of zero
    pwa.relay.mark(pwa.relay.run_ids()[0], "interrupted",
                   error="Gateway shutdown interrupted the run.",
                   last_event="run.interrupted")
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "interrupted")
    read = _call(pwa, "GET", "/api/service-jobs/chat/messages/%s" % message_id,
                 auth=HUMAN)[1]
    assert read["message"]["status_detail"] == (
        "The run ended as interrupted: Gateway shutdown interrupted the run.")


@pytest.mark.parametrize("status", ["failed", "cancelled", "stopped"])
def test_each_terminal_status_with_no_effect_record_is_unknown(pwa, status):
    """The terminal word says why the run ended, and a record that says nothing about its
    effects may not promise that nothing was applied."""
    pwa.relay.hold = True
    message = _send_ok(pwa, "Try once", "terminal-%s-0001" % status)["message"]
    message_id = message["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "working")
    pwa.relay.mark(pwa.relay.run_ids()[0], status)
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "unknown")
    read = _call(pwa, "GET", "/api/service-jobs/chat/messages/%s" % message_id,
                 auth=HUMAN)[1]
    assert read["message"]["outcome"] == {"reason": status, "effects": "unknown"}
    assert len(pwa.relay.submits) == 1


def test_a_status_word_this_app_does_not_know_ends_as_unknown_after_the_bounded_wait(pwa):
    """A status word the engine has never seen may not hold the conversation for ever."""
    clock = [1000.0]
    pwa.engine_on(pwa.relay.url, unfamiliar_wait_s=120.0, now=lambda: clock[0])
    pwa.relay.hold = True
    message = _send_ok(pwa, "What is happening?", "unfamiliar-status-0001")["message"]
    message_id = message["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "working")
    pwa.relay.mark(pwa.relay.run_ids()[0], "paused")
    _drive(pwa)                               # 60 ticks, all within the wait
    assert _status_of(pwa, message_id) == "working"

    clock[0] += 121.0                         # past the wait, and not one tick before it
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "unknown")
    read = _call(pwa, "GET", "/api/service-jobs/chat/messages/%s" % message_id,
                 auth=HUMAN)[1]
    assert "paused" in read["message"]["status_detail"]
    assert len(pwa.relay.submits) == 1       # nothing is sent to the assistant again

    # Send again starts a new run, and the wait restarts from that run's first sighting.
    status, retried, _ = _call(pwa, "POST",
                               "/api/service-jobs/chat/messages/%s/retry" % message_id,
                               {}, auth=HUMAN)
    assert status == 200 and retried["message"]["status"] == "saved"
    with sqlite3.connect(str(pwa.tmp / "data" / "chat.sqlite3")) as conn:
        assert conn.execute("SELECT unfamiliar_since FROM turns WHERE message_id=?",
                            (message_id,)).fetchone()[0] is None


def test_a_known_status_word_clears_the_wait_for_an_unfamiliar_one(pwa):
    clock = [1000.0]
    pwa.engine_on(pwa.relay.url, unfamiliar_wait_s=120.0, now=lambda: clock[0])
    pwa.relay.hold = True
    message = _send_ok(pwa, "Is it running?", "known-status-0001")["message"]
    message_id = message["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "working")
    run = pwa.relay.runs[pwa.relay.run_ids()[0]]
    pwa.relay.mark(pwa.relay.run_ids()[0], "paused")
    _drive(pwa, steps=3)
    pwa.relay.mark(pwa.relay.run_ids()[0], "running")
    _drive(pwa, steps=3)
    with sqlite3.connect(str(pwa.tmp / "data" / "chat.sqlite3")) as conn:
        assert conn.execute("SELECT unfamiliar_since FROM turns WHERE message_id=?",
                            (message_id,)).fetchone()[0] is None
    clock[0] += 10_000.0
    _drive(pwa)
    assert _status_of(pwa, message_id) == "working"   # running is not a wait
    assert run["status"] == "running"


def test_the_wait_for_an_unfamiliar_status_survives_a_restart(pwa, monkeypatch):
    """The wait is stored on the turn, so a restart of this app does not begin it again."""
    clock = [1000.0]
    pwa.engine_on(pwa.relay.url, unfamiliar_wait_s=120.0, now=lambda: clock[0])
    pwa.relay.hold = True
    message = _send_ok(pwa, "Still there?", "unfamiliar-restart-0001")["message"]
    message_id = message["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "working")
    pwa.relay.mark(pwa.relay.run_ids()[0], "paused")
    _drive(pwa, steps=3)
    with sqlite3.connect(str(pwa.tmp / "data" / "chat.sqlite3")) as conn:
        first_seen = conn.execute("SELECT unfamiliar_since FROM turns WHERE message_id=?",
                                  (message_id,)).fetchone()[0]
    assert first_seen is not None
    pwa.stop()

    restarted = _App(monkeypatch, pwa.tmp)
    restarted.relay = pwa.relay
    try:
        restarted.engine_on(pwa.relay.url, unfamiliar_wait_s=120.0, now=lambda: clock[0])
        clock[0] = float(first_seen) + 121.0
        _drive(restarted, until=lambda: _status_of(restarted, message_id) == "unknown")
        assert len(pwa.relay.submits) == 1
    finally:
        restarted.stop()


def test_a_restart_in_the_middle_of_three_messages_submits_each_later_one_once(pwa):
    """The queue drains in order, and the engine never resends an interrupted message by itself."""
    pwa.relay.hold = True
    texts = ["First job", "Second job", "Third job"]
    messages = [_send_ok(pwa, text, "restart-queue-%04d" % index)["message"]
                for index, text in enumerate(texts)]
    ids = [message["message_id"] for message in messages]

    _drive(pwa, until=lambda: _status_of(pwa, ids[0]) == "working")
    pwa.relay.interrupt(pwa.relay.run_ids()[0])
    _drive(pwa, until=lambda: _status_of(pwa, ids[1]) == "working")
    pwa.relay.interrupt(pwa.relay.run_ids()[1])
    _drive(pwa, until=lambda: _status_of(pwa, ids[2]) == "working")

    assert [_status_of(pwa, message_id) for message_id in ids] == \
        ["unknown", "unknown", "working"]
    sent = [submit["input"] for submit in pwa.relay.submits]
    assert sent == texts
    assert all(sent.count(text) == 1 for text in texts)   # the engine never replays automatically
    # An unfinished run leaves no session behind, so the next message opens a new session.
    assert pwa.relay.submits[1]["session_id"] is None


def test_a_run_that_reads_unknown_is_not_sent_again_and_the_owner_retry_is_a_new_run(pwa):
    pwa.relay.hold = True
    message = _send_ok(pwa, "Long job please", "unknown-run-0001")["message"]
    message_id = message["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "working")
    pwa.relay.mark(pwa.relay.run_ids()[0], "unknown")
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "unknown")
    assert len(pwa.relay.run_ids()) == 1
    assert len(pwa.relay.submits) == 1          # the engine never submits on its own twice

    read = _call(pwa, "GET", "/api/service-jobs/chat/messages/%s" % message_id, auth=HUMAN)[1]
    assert read["message"]["status"] == "unknown"

    status, retried, _ = _call(pwa, "POST",
                              "/api/service-jobs/chat/messages/%s/retry" % message_id,
                              {}, auth=HUMAN)
    assert status == 200 and retried["message"]["status"] == "saved"
    pwa.relay.hold = False
    pwa.relay.finish_all("the second run answered")
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "replied")
    assert len(pwa.relay.run_ids()) == 2
    assert pwa.relay.submits[1]["key"] == "chat-%s-2" % message_id
    assert pwa.relay.submits[1]["key"] != pwa.relay.submits[0]["key"]

    # A replied message cannot be retried; an interrupted one keeps its idempotency key.
    status, refused, _ = _call(pwa, "POST",
                               "/api/service-jobs/chat/messages/%s/retry" % message_id,
                               {}, auth=HUMAN)
    assert status == 409 and refused["error"] == "not_retryable"


def test_eight_refused_attempts_are_interrupted_and_the_owner_retry_works(pwa):
    """The assistant never took it: the message is interrupted, not unknown, and can be resent."""
    pwa.app.CHAT_ENGINE = pwa.app.chat.Engine(
        pwa.app.CHAT, pwa.app.chat.Relay("http://127.0.0.1:%d" % _closed_port(),
                                         pwa.tmp / "data" / "relay.token"),
        retry_delays=(0.0,) * 8, poll_fast_s=0.0, poll_slow_s=0.0,
        poll_fast_window_s=0.0, idle_sleep_s=0.01)
    pwa.engine = pwa.app.CHAT_ENGINE
    message = _send_ok(pwa, "No listener yet", "refused-all-0001")["message"]
    message_id = message["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "interrupted")
    assert pwa.relay.run_ids() == []            # nothing reached the assistant at all
    with sqlite3.connect(str(pwa.tmp / "data" / "chat.sqlite3")) as conn:
        attempts = conn.execute("SELECT attempts FROM turns WHERE message_id=?",
                                (message_id,)).fetchone()[0]
        key = conn.execute("SELECT idempotency_key FROM turns WHERE message_id=?",
                           (message_id,)).fetchone()[0]
    assert attempts == 8
    assert key == "chat-%s-1" % message_id

    # The operator sends it again; interrupted means the same key, and it works now.
    pwa.engine_on(pwa.relay.url)
    status, retried, _ = _call(pwa, "POST",
                               "/api/service-jobs/chat/messages/%s/retry" % message_id,
                               {}, auth=HUMAN)
    assert status == 200 and retried["message"]["status"] == "saved"
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "replied")
    assert len(pwa.relay.run_ids()) == 1
    assert pwa.relay.submits[0]["key"] == "chat-%s-1" % message_id


def test_the_app_restarts_mid_turn_and_the_turn_finishes_once(pwa, monkeypatch):
    pwa.relay.hold = True
    message = _send_ok(pwa, "Long tool run", "restart-turn-0001")["message"]
    message_id = message["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "working")
    assert len(pwa.relay.run_ids()) == 1
    pwa.stop()

    restarted = _App(monkeypatch, pwa.tmp)
    restarted.relay = pwa.relay
    try:
        restarted.engine_on(pwa.relay.url)
        pwa.relay.finish_all("the tool finished")
        _drive(restarted, until=lambda: _status_of(restarted, message_id) == "replied")
        transcript = _transcript(restarted)
        assert [item["seq"] for item in transcript] == [1, 2]
        assert [item["author"] for item in transcript] == ["owner", "assistant"]
        assert transcript[1]["text"] == "the tool finished"
        assert len(pwa.relay.run_ids()) == 1
        assert len(pwa.relay.submits) == 1
    finally:
        restarted.stop()


def test_the_engine_starts_with_the_server_and_stops_cleanly(pwa):
    pwa.relay.hold = False
    engine = pwa.app.CHAT_ENGINE
    engine.start()
    try:
        message = _send_ok(pwa, "Engine please", "engine-live-0001")["message"]
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if _status_of(pwa, message["message_id"]) == "replied":
                break
            time.sleep(0.02)
        assert _status_of(pwa, message["message_id"]) == "replied"
    finally:
        engine.stop()
    assert engine._thread is None
    assert not [thread for thread in threading.enumerate()
                if thread.name == "console-chat-engine"]


# ── the cursor ───────────────────────────────────────────────────────────────

def test_the_cursor_delivers_a_message_a_status_change_and_a_revision_once_each(pwa):
    message = _send_ok(pwa, "Cursor test", "cursor-test-0001")["message"]
    message_id = message["message_id"]
    assert _messages(pwa, after=0)["cursor"] == message["change"]
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "replied")

    first = _producer(pwa, {"producer_message_id": "producer-msg-0001",
                            "text": "Reading the patch"})
    assert first[0] == 200, first[1]
    producer_message = first[1]["message"]
    revised = _call(pwa, "POST",
                    "/api/chat/producer/messages/%s/revise" % producer_message["message_id"],
                    {"text": "Reading the patch (half way)", "revision": 1},
                    auth="Bearer " + PRODUCER)
    assert revised[0] == 200, revised[1]

    seen = _messages(pwa, after=message["change"])
    changes = [item["change"] for item in seen["messages"]]
    assert changes == sorted(changes) and len(set(changes)) == len(changes)
    kinds = [(item["author"], item["text"]) for item in seen["messages"]]
    assert ("assistant", "echo: Cursor test") in kinds
    assert ("owner", "Cursor test") in kinds            # the status change that made it replied
    assert ("relay", "Reading the patch (half way)") in kinds
    replied = [item for item in seen["messages"]
               if item["message_id"] == message_id][0]
    assert replied["status"] == "replied"
    assert seen["cursor"] == max(changes)
    assert seen["more"] is False

    # A read from that cursor again delivers nothing a second time.
    assert _messages(pwa, after=seen["cursor"])["messages"] == []
    # A limit smaller than the backlog reports more and returns the cursor of its last row.
    limited = _messages(pwa, after=0, limit=2)
    assert len(limited["messages"]) == 2 and limited["more"] is True
    assert limited["cursor"] == limited["messages"][-1]["change"]


# ── a long conversation: the newest page, and older history on demand ─────────
#
# The phone must never open a long conversation at the oldest end. A read either follows
# changes (``after=<change>``, the forward cursor), starts at the true newest message
# (``newest=1``), or ends just before a message (``before=<seq>``), so a conversation of
# thousands of messages opens at its newest one instead of paging forward from cursor zero
# in batches of 200. ``more`` always means "more in the direction you asked".

HISTORY = 10000
PAGE = 200


def _seed_history(ns, count, *, first_seq=1):
    """Write ``count`` operator messages straight into the store, in one transaction.

    Ten thousand messages through the HTTP route would be ten thousand SQLite transactions
    and would dominate CI. This writes the rows that route writes, with the same counters, so
    the read routes see a real long conversation. No ``turns`` row is written: the
    conversation is history, not work for the assistant to send.
    """
    store = ns.app.CHAT
    store.ensure_schema()
    store.ensure_main_thread()      # the conversation that a first read creates
    conn = store.connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        base_change = int(conn.execute(
            "SELECT value FROM chat_counter WHERE id = 1").fetchone()[0])
        base_seq = int(conn.execute(
            "SELECT COALESCE(MAX(seq), 0) FROM messages").fetchone()[0])
        at = store.now()
        rows = []
        for index in range(count):
            seq = base_seq + index + 1
            rows.append(("msg_%016x" % seq, MAIN, seq, "owner", "text",
                         "message %d" % seq, 1, "", "", "replied", "", "", "", "",
                         at, at, base_change + index + 1))
        conn.executemany(
            "INSERT INTO messages (message_id, thread_id, seq, author, kind, text,"
            " revision, reply_to, client_message_id, status, status_detail, job_id,"
            " request_id, link, created, updated, change)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        conn.execute("UPDATE chat_counter SET value = ? WHERE id = 1",
                     (base_change + count,))
        conn.execute("UPDATE threads SET updated = ? WHERE thread_id = ?", (at, MAIN))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()
    return base_seq + count


def _page(ns, query, *, thread=MAIN):
    """One messages read, with the query string the phone would send."""
    status, answer, _ = _call(
        ns, "GET", "/api/service-jobs/chat/threads/%s/messages?%s" % (thread, query),
        auth=HUMAN)
    assert status == 200, answer
    return answer


def test_the_newest_page_of_a_long_conversation_is_its_true_newest(pwa):
    """With 10,000 messages the first read is the newest 200, in the order the page shows."""
    newest_seq = _seed_history(pwa, HISTORY)
    assert newest_seq == HISTORY
    page = _page(pwa, "newest=1&limit=%d" % PAGE)
    seqs = [item["seq"] for item in page["messages"]]
    assert seqs == list(range(HISTORY - PAGE + 1, HISTORY + 1)), seqs[:3] + seqs[-3:]
    assert seqs == sorted(seqs), "a page is in the order the conversation is shown"
    assert page["messages"][-1]["text"] == "message %d" % HISTORY
    assert page["oldest_seq"] == HISTORY - PAGE + 1
    assert page["newest_seq"] == HISTORY
    assert page["more"] is True, "there is older history behind the first page"
    assert page["cursor"] == page["messages"][-1]["change"]
    assert page["thread"]["thread_id"] == MAIN
    assert page["assistant"] in ("ok", "unreachable", "unknown")

    # Following the cursor: a message that arrives after the page is delivered alone and once.
    arrived = _send_ok(pwa, "and the newest now", "long-history-0001")["message"]
    assert arrived["seq"] == HISTORY + 1
    seen = _page(pwa, "after=%d&limit=%d" % (page["cursor"], PAGE))
    assert [item["message_id"] for item in seen["messages"]] == [arrived["message_id"]]
    assert _page(pwa, "after=%d" % seen["cursor"])["messages"] == []


def test_older_history_is_read_one_page_at_a_time_and_reaches_the_first(pwa):
    """Paging back from the newest page covers the whole conversation once, without gaps."""
    _seed_history(pwa, HISTORY)
    page = _page(pwa, "newest=1&limit=%d" % PAGE)
    collected = [item["seq"] for item in reversed(page["messages"])]
    reads = 1
    while page["more"]:
        page = _page(pwa, "before=%d&limit=%d" % (page["oldest_seq"], PAGE))
        seqs = [item["seq"] for item in page["messages"]]
        assert 0 < len(seqs) <= PAGE, len(seqs)
        assert seqs == sorted(seqs)
        assert seqs[-1] == collected[-1] - 1, (seqs[-1], collected[-1])
        collected.extend(reversed(seqs))
        reads += 1
        assert reads <= HISTORY // PAGE + 2, "a page is a page, not the whole history"
    assert reads == HISTORY // PAGE, reads
    assert collected == list(range(HISTORY, 0, -1))
    # The first message ends the history: one more read is empty rather than a repeat.
    assert _page(pwa, "before=1&limit=%d" % PAGE)["messages"] == []
    assert _page(pwa, "before=1&limit=%d" % PAGE)["more"] is False


def test_a_message_in_the_middle_is_in_the_page_that_ends_at_it(pwa):
    """A link to an old message reads the page that ends at it, not the whole conversation."""
    _seed_history(pwa, HISTORY)
    middle = HISTORY // 2
    message_id = "msg_%016x" % middle
    status, answer, _ = _call(
        pwa, "GET", "/api/service-jobs/chat/messages/%s" % message_id, auth=HUMAN)
    assert status == 200, answer
    assert answer["message"]["seq"] == middle
    page = _page(pwa, "before=%d&limit=%d" % (middle + 1, PAGE))
    seqs = [item["seq"] for item in page["messages"]]
    assert seqs[-1] == middle
    assert seqs[0] == middle - PAGE + 1
    assert seqs == list(range(middle - PAGE + 1, middle + 1))
    assert page["messages"][-1]["message_id"] == message_id
    assert page["more"] is True


def test_a_backwards_read_is_a_read_of_its_own_and_is_refused_when_mixed(pwa):
    """One meaning per read: ``after`` follows changes, ``before``/``newest`` page back."""
    _seed_history(pwa, HISTORY)
    for query in ("after=5&newest=1", "after=5&before=9", "newest=1&before=9",
                  "before=soon", "before=0", "newest=2", "newest=soon"):
        status, refused, _ = _call(
            pwa, "GET", "/api/service-jobs/chat/threads/%s/messages?%s" % (MAIN, query),
            auth=HUMAN)
        assert status == 400, (query, status, refused)
        assert refused["error"] in ("invalid_fields", "invalid_cursor"), (query, refused)
    # ``newest=0`` is the plain forward read, and a limit still bounds every read.
    first = _page(pwa, "newest=0")
    assert [item["seq"] for item in first["messages"]] == list(range(1, 101))
    assert first["more"] is True
    for limit in ("0", "201"):
        for query in ("newest=1", "before=50"):
            status, refused, _ = _call(
                pwa, "GET",
                "/api/service-jobs/chat/threads/%s/messages?%s&limit=%s"
                % (MAIN, query, limit), auth=HUMAN)
            assert status == 400 and refused["error"] == "invalid_limit", (query, limit)


# ── producers ────────────────────────────────────────────────────────────────

def test_a_producer_posts_replays_and_revises_its_own_message(pwa):
    body = {"producer_message_id": "producer-msg-0002", "text": "Starting the night batch",
            "kind": "progress", "link": "/?service_job_plan=" + PLAN,
            "job_id": "job_0123456789abcdef"}
    status, posted, _ = _producer(pwa, body)
    assert status == 200, posted
    message = posted["message"]
    assert message["author"] == "relay" and message["status"] == "posted"
    assert message["kind"] == "progress" and message["revision"] == 1
    assert message["link"] == "/?service_job_plan=" + PLAN
    assert posted["replayed"] is False

    status, replay, _ = _producer(pwa, body)
    assert status == 200 and replay["replayed"] is True
    assert replay["message"]["message_id"] == message["message_id"]
    assert replay["push"] == {"sent": 0, "failed": 0}

    # The current revision advances it; a stale revision is refused and told the current value.
    status, revised, _ = _call(
        pwa, "POST", "/api/chat/producer/messages/%s/revise" % message["message_id"],
        {"text": "Night batch half way", "revision": 1}, auth="Bearer " + PRODUCER)
    assert status == 200 and revised["message"]["revision"] == 2
    assert revised["message"]["message_id"] == message["message_id"]
    assert revised["message"]["seq"] == message["seq"]
    assert revised["message"]["change"] > message["change"]
    status, stale, _ = _call(
        pwa, "POST", "/api/chat/producer/messages/%s/revise" % message["message_id"],
        {"text": "Night batch done", "revision": 1}, auth="Bearer " + PRODUCER)
    assert status == 409 and stale["error"] == "stale_revision" and stale["revision"] == 2

    # Another producer cannot revise it, and its own token cannot reach the operator routes.
    status, refused, _ = _producer(
        pwa, {"producer_message_id": "producer-msg-0003", "text": "Someone else"})
    assert status == 200
    with sqlite3.connect(str(pwa.tmp / "data" / "chat.sqlite3")) as conn:
        conn.execute("UPDATE messages SET author='someone-else' WHERE message_id=?",
                     (message["message_id"],))
    status, refused, _ = _call(
        pwa, "POST", "/api/chat/producer/messages/%s/revise" % message["message_id"],
        {"text": "Not mine", "revision": 2}, auth="Bearer " + PRODUCER)
    assert status == 403 and refused["error"] == "not_your_message"


def test_a_bad_link_is_refused(pwa):
    for link in ("javascript:alert(1)", "https://example.com/x", "/?chat=msg_zzzz",
                 "//evil.example/x", "https://console.example.evil.example/x",
                 "/?inbox=req_0123456789abcdef0"):
        status, refused, _ = _producer(pwa, {"producer_message_id": "producer-msg-0004",
                                             "text": "with a link", "link": link})
        assert status == 400 and refused["error"] == "invalid_link", link
    for index, link in enumerate(("/?chat=msg_0123456789abcdef", "/?inbox=req_0123456789abcdef",
                                  "/?service_job_plan=" + PLAN,
                                  "https://console.example/x")):
        status, posted, _ = _producer(pwa, {"producer_message_id": "producer-link-%04d" % index,
                                            "text": "with a link", "link": link})
        assert status == 200, (link, posted)


def test_a_push_names_only_the_assistant_and_the_message_it_opens(pwa):
    body = {"producer_message_id": "producer-msg-0005",
            "text": "Secret: the staging copy is gone", "push": True,
            "link": "https://console.example/somewhere"}
    status, posted, _ = _producer(pwa, body)
    assert status == 200, posted
    assert posted["push"] == {"sent": 2, "failed": 0}
    calls = sys.modules["webpush"].calls
    assert len(calls) == 2
    for call in calls:
        payload = json.loads(call["plaintext"].decode())
        assert payload["title"] == "Assistant"
        assert payload["body"] == ["New message"]
        assert payload["url"] == "/?chat=" + posted["message"]["message_id"]
        text = call["plaintext"].decode()
        assert "Secret" not in text and "relay" not in text
        assert "somewhere" not in text

    # Without push nothing is notified, and a failing sender does not fail the message itself.
    sys.modules["webpush"].calls.clear()
    status, quiet, _ = _producer(pwa, {"producer_message_id": "producer-msg-0006",
                                       "text": "quiet"})
    assert status == 200 and "push" not in quiet
    assert sys.modules["webpush"].calls == []

    sys.modules["webpush"].raise_with = RuntimeError("push service said no")
    status, failed, _ = _producer(pwa, {"producer_message_id": "producer-msg-0007",
                                        "text": "still stored", "push": True})
    assert status == 200 and failed["push"] == {"sent": 0, "failed": 2}
    assert _call(pwa, "GET", "/api/service-jobs/chat/messages/%s"
                 % failed["message"]["message_id"], auth=HUMAN)[0] == 200


# ── authority ────────────────────────────────────────────────────────────────

def _mint(ns) -> dict:
    status, answer, _ = _call(ns, "POST", "/api/service-jobs/inbox/tokens",
                             {"title": "Chat fixture job"}, headers={"X-Console-Inbox-Admin": ADMIN})
    assert status == 200, answer
    return answer


def _inbox_request(ns, token, job_id) -> dict:
    status, run, _ = _call(ns, "POST", "/api/inbox/jobs/%s/runs" % job_id,
                           {"agent_kind": "pi"}, auth="Bearer " + token)
    assert status == 200, run
    status, item, _ = _call(ns, "POST", "/api/inbox/runs/%s/requests" % run["run"]["run_id"],
                           {"kind": "question", "text": "May I delete the staging copy?",
                            "allowed_responses": ["approve", "deny"]},
                           auth="Bearer " + token)
    assert status == 200, item
    status, approval, _ = _call(ns, "POST", "/api/inbox/runs/%s/requests" % run["run"]["run_id"],
                               {"kind": "approval", "text": "Pause the example source",
                                "allowed_responses": ["approve", "deny"],
                                "provider_request_id": PLAN},
                               auth="Bearer " + token)
    assert status == 200, approval
    return run["run"]


def test_nobody_unsigned_reads_or_writes_the_chat(pwa):
    message = _send_ok(pwa, "Mine", "authority-msg-0001")["message"]
    for method, path, body in (
            ("GET", "/api/service-jobs/chat/threads", None),
            ("GET", "/api/service-jobs/chat/threads/%s/messages" % MAIN, None),
            ("GET", "/api/service-jobs/chat/messages/%s" % message["message_id"], None),
            ("POST", "/api/service-jobs/chat/threads/%s/messages" % MAIN,
             {"client_message_id": "unsigned-0001", "text": "sneaky", "reply_to": ""}),
            ("POST", "/api/service-jobs/chat/messages/%s/retry" % message["message_id"], {}),
    ):
        status, answer, _ = _call(pwa, method, path, body)
        assert status == 401, (path, status, answer)
        assert answer["error"] == "human_authentication_required"
    # No refused attempt stores anything.
    assert [item["text"] for item in _transcript(pwa)] == ["Mine"]


def test_tokens_do_not_cross_between_the_owner_routes_producers_and_the_inbox(pwa):
    minted = _mint(pwa)
    run = _inbox_request(pwa, minted["token"], minted["job_id"])
    message = _send_ok(pwa, "Owner only", "authority-msg-0002")["message"]

    owner_paths = (
        ("GET", "/api/service-jobs/chat/threads", None),
        ("GET", "/api/service-jobs/chat/threads/%s/messages" % MAIN, None),
        ("POST", "/api/service-jobs/chat/threads/%s/messages" % MAIN,
         {"client_message_id": "token-0001", "text": "as a token", "reply_to": ""}),
        ("POST", "/api/service-jobs/chat/messages/%s/retry" % message["message_id"], {}),
    )
    for token in ("Bearer " + minted["token"], "Bearer " + PRODUCER):
        for method, path, body in owner_paths:
            status, answer, _ = _call(pwa, method, path, body, auth=token)
            assert status == 401, (token, path, status, answer)
            assert answer["error"] == "human_authentication_required"

    # Neither the inbox admin header nor a run token is a producer token.
    for headers in ({"X-Console-Inbox-Admin": ADMIN},
                    {"Authorization": "Bearer " + minted["token"]}):
        status, answer, _ = _call(pwa, "POST", "/api/chat/producer/messages",
                                  {"producer_message_id": "producer-msg-0010",
                                   "text": "not allowed"}, headers=headers)
        assert status == 401 and answer["error"] == "producer_token_required"

    # A producer token reaches no inbox route, and the operator login is not a producer one.
    status, answer, _ = _call(pwa, "GET", "/api/inbox/runs/%s/answers?after=0"
                              % run["run_id"], auth="Bearer " + PRODUCER)
    assert status == 401 and answer["error"] == "run_token_required"
    status, answer, _ = _call(pwa, "POST", "/api/chat/producer/messages",
                              {"producer_message_id": "producer-msg-0011", "text": "x"},
                              headers={"Authorization": HUMAN})
    assert status == 401 and answer["error"] == "producer_token_required"
    # No producer route answers an inbox request; the path does not exist.
    status, _, _ = _call(pwa, "POST", "/api/service-jobs/chat/producer/messages",
                         {}, auth="Bearer " + PRODUCER)
    assert status == 404


def test_a_message_that_says_yes_changes_nothing_in_the_inbox(pwa):
    minted = _mint(pwa)
    run = _inbox_request(pwa, minted["token"], minted["job_id"])
    before = _call(pwa, "GET", "/api/service-jobs/inbox/needs", auth=HUMAN)[1]
    assert len(before["requests"]) == 2
    for text in ("yes", "approve", "APPROVE:" + PLAN, "deny"):
        _send_ok(pwa, text)
    _drive(pwa, until=lambda: len(pwa.relay.run_ids()) == 4)
    after = _call(pwa, "GET", "/api/service-jobs/inbox/needs", auth=HUMAN)[1]
    # Everything that decides an item is unchanged: the same requests, open, at revision 1,
    # and none of them answered by a chat message.
    def state(items):
        return [(item["request_id"], item["kind"], item["state"], item["revision"],
                 item.get("answer"), item["allowed_responses"]) for item in items]
    assert state(after["requests"]) == state(before["requests"])
    # The approval is refused on the chat side, because chat has no such route.
    status, _, _ = _call(pwa, "POST", "/api/service-jobs/chat/messages/%s/answer"
                         % run["run_id"], {}, auth=HUMAN)
    assert status == 404


def test_the_browser_is_never_given_a_token_or_a_relay_passthrough(pwa):
    """A chat answer carries the conversation only: no token and no relay credential."""
    message = _send_ok(pwa, "Nothing secret comes back", "secret-check-0001")["message"]
    _drive(pwa, until=lambda: _status_of(pwa, message["message_id"]) == "replied")
    status, answer, _ = _call(pwa, "GET", "/api/service-jobs/chat/messages/%s"
                              % message["message_id"], auth=HUMAN)
    payload = json.dumps(answer)
    assert RELAY_TOKEN not in payload and "agent-api" not in payload
    assert "/run/console-chat/" not in payload
    for path in ("/api/chat/producer/forward", "/api/service-jobs/chat/relay", "/v1/runs"):
        assert _call(pwa, "GET", path, auth=HUMAN)[0] == 404, path


# ── the switch ───────────────────────────────────────────────────────────────

def test_the_switch_off_leaves_the_console_and_the_page_exactly_as_they_were(monkeypatch,
                                                                            tmp_path):
    off = _App(monkeypatch, tmp_path, chat_on=False)
    try:
        status, body, _ = _call(off, "GET", "/")
        assert status == 200
        with open(os.path.join(STATIC, "index.html"), "rb") as handle:
            shipped = handle.read().decode("utf-8")
        expected = off.app.inbox.inject_index(off.app.inject_presentation(shipped))
        assert body == expected, "with chat off the page is the inbox page it was"
        assert "/chat.js" not in body and "/chat.css" not in body
        assert "inbox-tab" in body             # the inbox itself is present
        for path in ("/chat.js", "/chat.css", "/api/service-jobs/chat/threads",
                     "/api/service-jobs/chat/threads/%s/messages" % MAIN,
                     "/api/service-jobs/chat/messages/msg_0123456789abcdef",
                     "/api/chat/producer/messages"):
            assert _call(off, "GET", path, auth=HUMAN)[0] == 404, path
        assert _call(off, "POST", "/api/service-jobs/chat/threads/%s/messages" % MAIN,
                     {"client_message_id": "off-0001", "text": "x", "reply_to": ""},
                     auth=HUMAN)[0] == 404
        assert _call(off, "POST", "/api/service-jobs/chat/messages/msg_0123456789abcdef/retry",
                     {}, auth=HUMAN)[0] == 404
        assert _call(off, "POST", "/api/chat/producer/messages",
                     {"producer_message_id": "producer-msg-0001", "text": "x"},
                     auth="Bearer " + PRODUCER)[0] == 404
        assert _call(off, "POST", "/api/chat/producer/messages/msg_0123456789abcdef/revise",
                     {"text": "x", "revision": 1}, auth="Bearer " + PRODUCER)[0] == 404
        # The app's own routes work as they do with chat on.
        assert _call(off, "GET", "/health")[0] == 200
        assert _call(off, "GET", "/api/service-jobs/inbox/needs", auth=HUMAN)[0] == 200
        assert getattr(off.app, "CHAT", None) is None
        assert getattr(off.app, "CHAT_ENGINE", None) is None
    finally:
        off.stop()


def test_chat_on_serves_its_assets_and_adds_them_after_the_inbox_head(pwa):
    status, body, _ = _call(pwa, "GET", "/")
    assert status == 200
    text = body if isinstance(body, str) else body.decode()
    assert text.index("/inbox.js") < text.index("/chat.js")
    assert '<link rel="stylesheet" href="/chat.css" />' in text
    assert "LO_CONSOLE_INBOX_HEAD" not in text
    status, asset, fields = _call(pwa, "GET", "/chat.js")
    assert status == 200
    assert _header(fields, "Content-Type").startswith("text/javascript")
    assert _call(pwa, "GET", "/chat.css")[0] == 200
    # The server adds no chat markup: the tab is built by chat.js.
    assert "inbox-tab" in text and "data-inbox-view=\"chat\"" not in text
    assert "inbox-view-chat" not in text


def test_chat_on_with_the_inbox_off_is_a_start_up_error(monkeypatch, tmp_path):
    monkeypatch.setenv("LO_CONSOLE_CHAT_ENABLED", "1")
    monkeypatch.setenv("LO_CONSOLE_INBOX_ENABLED", "")
    monkeypatch.setenv("LO_CONSOLE_STORE", str(tmp_path / "data" / "subscriptions.json"))
    monkeypatch.setenv("LO_CONSOLE_KEYS", str(tmp_path / "data" / "vapid.json"))
    monkeypatch.setenv("LO_CONSOLE_SUBJECT", "mailto:ops@console.example")
    monkeypatch.setenv("LO_CONSOLE_SETTINGS_FILE", str(tmp_path / "data" / "console.json"))
    monkeypatch.setenv("LO_CONSOLE_LINK_DOMAINS", "console.example")
    monkeypatch.setenv("LO_CONSOLE_PUBLIC_URL", "https://console.example")
    monkeypatch.setenv("LO_CONSOLE_WEBHOOK_BASE", "")
    monkeypatch.setenv("LO_CONSOLE_HUMAN_IDENTITY_URL", "")
    monkeypatch.setitem(sys.modules, "webpush", _FakeWebPush())
    monkeypatch.setitem(sys.modules, "inbox", _load("assistant_inbox_off_under_test", "inbox.py"))
    monkeypatch.setitem(sys.modules, "terminals", _load("console_terminals_off_under_test", "terminals.py"))
    monkeypatch.setitem(sys.modules, "settings", _load("lo_console_settings_off_under_test", "settings.py"))
    monkeypatch.setitem(sys.modules, "chat", _load("console_chat_off_under_test", "chat.py"))
    with pytest.raises(ValueError) as refusal:
        _load("lo_console_chat_conflict_under_test", "app.py")
    assert "LO_CONSOLE_INBOX_ENABLED" in str(refusal.value)
    assert "LO_CONSOLE_CHAT_ENABLED" in str(refusal.value)


# ── the database ─────────────────────────────────────────────────────────────

def test_the_database_is_versioned_and_an_online_backup_reads_back_identically(pwa,
                                                                             monkeypatch):
    message = _send_ok(pwa, "Back me up", "backup-test-0001")["message"]
    _drive(pwa, until=lambda: _status_of(pwa, message["message_id"]) == "replied")
    _producer(pwa, {"producer_message_id": "producer-msg-0020", "text": "A progress line"})
    path = str(pwa.tmp / "data" / "chat.sqlite3")
    with sqlite3.connect(path) as conn:
        # 2: the turn column that bounds the wait for a run status word this app does not
        # know. 3: attachments. 4: a run's reason and its effect record are stored apart.
        # 5: a turn keeps what the assistant did during it and the operator's additions to it.
        # 6: decisions acknowledged by the runtime survive a restart.
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 6
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"

    history = _messages(pwa, after=0)
    copy = str(pwa.tmp / "chat-backup.sqlite3")
    with sqlite3.connect(path) as source, sqlite3.connect(copy) as target:
        source.backup(target)
    with sqlite3.connect(copy) as restored:
        assert restored.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

    # A fresh app opened on the copy reads the same conversation and the same thread.
    restored_app = _App(monkeypatch, pwa.tmp / "restored", db=copy)
    try:
        rebuilt = _messages(restored_app, after=0)
        assert rebuilt["messages"] == history["messages"]
        assert rebuilt["thread"] == history["thread"]
    finally:
        restored_app.stop()


# ── what the assistant's answer becomes ─────────────────────────────────────────────

def test_schema_five_upgrade_does_not_invent_decisions(pwa, tmp_path):
    chat = pwa.app.chat
    path = tmp_path / "schema-five.sqlite3"
    with sqlite3.connect(path) as db:
        for version, statements in chat.MIGRATIONS:
            if version <= 5:
                for statement in statements:
                    db.execute(statement)
        db.execute("PRAGMA user_version = 5")
        db.execute("INSERT INTO threads (thread_id,title,created,updated) VALUES (?, 'Original', 1, 1)", (MAIN,))
    store = chat.Chat(path)
    store.ensure_schema()
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT title FROM threads").fetchone() == ("Original",)
        assert db.execute("SELECT count(*) FROM runtime_decisions").fetchone() == (0,)
    offer = dict(message_id="msg_a", run_id="run_b", request_id="request_c", generation=None)
    store.confirm_decision(store.begin_decision(offer, "deny"))
    reopened = chat.Chat(path)
    with pytest.raises(chat.ChatError):
        reopened.begin_decision(offer, "once")
    updated = dict(offer, generation=1)
    reopened.confirm_decision(reopened.begin_decision(updated, "once"))
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT choice, generation FROM runtime_decisions ORDER BY id").fetchall() == [
            ("deny", None), ("once", 1)]


def test_a_schema_one_transcript_gains_the_turn_column_and_keeps_its_turns(pwa, tmp_path):
    """The migration that adds the bounded wait upgrades the schema and keeps the transcript."""
    chat = pwa.app.chat
    path = str(tmp_path / "data" / "upgrade.sqlite3")
    with sqlite3.connect(path) as conn:
        for statement in chat.MIGRATIONS[0][1]:
            conn.execute(statement)
        conn.execute("PRAGMA user_version = 1")
        conn.execute("INSERT INTO threads (thread_id, title, created, updated)"
                     " VALUES (?, 'the assistant', 1.0, 1.0)", (MAIN,))
        conn.execute(
            "INSERT INTO messages (message_id, thread_id, seq, author, text, status,"
            " created, updated, change) VALUES ('msg_0123456789abcdef', ?, 1, 'owner',"
            " 'Before the upgrade', 'replied', 1.0, 1.0, 1)", (MAIN,))
        conn.execute(
            "INSERT INTO turns (message_id, thread_id, idempotency_key, run_id, state)"
            " VALUES ('msg_0123456789abcdef', ?, 'chat-msg_0123456789abcdef-1',"
            " 'run_' || ?, 'done')", (MAIN, "a" * 32))

    chat.Chat(path).ensure_schema()
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 6
        # Schema 3 (attachments): a row that predates the column carries none and reads as such.
        assert conn.execute("SELECT attachments FROM messages WHERE message_id="
                            "'msg_0123456789abcdef'").fetchone()[0] == "[]"
        assert conn.execute("SELECT count(*) FROM attachment_data").fetchone()[0] == 0
        # Schema 4: a row that predates the split has no stored outcome either way.
        assert conn.execute("SELECT outcome_reason, outcome_effects FROM messages"
                            " WHERE message_id='msg_0123456789abcdef'").fetchone() == ("", "")
        row = conn.execute("SELECT idempotency_key, state, unfamiliar_since FROM turns"
                           " WHERE message_id='msg_0123456789abcdef'").fetchone()
        assert row == ("chat-msg_0123456789abcdef-1", "done", None)
        assert conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 1

def test_a_long_reply_is_stored_in_consecutive_messages_in_order(pwa):
    pwa.relay.hold = True
    message = _send_ok(pwa, "Tell me everything", "long-reply-0001")["message"]
    message_id = message["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "working")
    long_reply = "x" * 20000
    pwa.relay.finish(pwa.relay.run_ids()[0], long_reply)
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "replied")

    replies = [item for item in _transcript(pwa) if item["author"] == "assistant"]
    assert [item["seq"] for item in replies] == [2, 3, 4]
    assert [len(item["text"]) for item in replies] == [8000, 8000, 4000]
    assert all(item["reply_to"] == message_id for item in replies)
    assert "".join(item["text"] for item in replies) == long_reply
    assert _messages(pwa)["thread"]["agent_session_id"] == pwa.relay.run_ids()[0]


def test_a_run_that_finished_with_nothing_to_say_still_says_so(pwa):
    pwa.relay.hold = True
    message = _send_ok(pwa, "Just do it", "empty-reply-0001")["message"]
    _drive(pwa, until=lambda: _status_of(pwa, message["message_id"]) == "working")
    pwa.relay.finish(pwa.relay.run_ids()[0], "")
    _drive(pwa, until=lambda: _status_of(pwa, message["message_id"]) == "replied")
    assert _transcript(pwa)[-1]["text"] == "(Finished without a reply.)"


def test_a_run_the_assistant_reports_as_failed_keeps_the_harnesss_own_reason(pwa):
    pwa.relay.hold = True
    message = _send_ok(pwa, "Please try", "failed-run-0001")["message"]
    message_id = message["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "working")
    run = pwa.relay.runs[pwa.relay.run_ids()[0]]
    run["tool_count"] = 0                    # zero tools: positive evidence that none ran
    pwa.relay.mark(pwa.relay.run_ids()[0], "failed",
                   error="the model gateway refused the call")
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "interrupted")
    read = _call(pwa, "GET", "/api/service-jobs/chat/messages/%s" % message_id,
                 auth=HUMAN)[1]
    # The harness's own reason is stored and shown, not just its status word.
    assert read["message"]["status_detail"] == (
        "The run ended as failed: the model gateway refused the call")
    assert read["message"]["outcome"] == {"reason": "failed", "effects": "none"}
    assert [item["author"] for item in _transcript(pwa)] == ["owner"]


def test_a_relay_token_this_process_cannot_read_never_reaches_the_assistant(pwa):
    """A local fault is not an action of the assistant's: the message is interrupted, not unknown.

    The token file is the container's own, so a missing one means the request never left
    this process. The operator sees a message that can be sent again once the file is there.
    """
    pwa.engine_on(pwa.relay.url, token_file=pwa.tmp / "data" / "no-such.token")
    message = _send_ok(pwa, "Token file missing", "no-token-0001")["message"]
    message_id = message["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "interrupted")
    assert pwa.relay.submits == []
    read = _call(pwa, "GET", "/api/service-jobs/chat/messages/%s" % message_id,
                 auth=HUMAN)[1]
    assert "no-such.token" in read["message"]["status_detail"]
    pwa.engine_on(pwa.relay.url)
    status, retried, _ = _call(pwa, "POST",
                               "/api/service-jobs/chat/messages/%s/retry" % message_id,
                               {}, auth=HUMAN)
    assert status == 200
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "replied")
    assert len(pwa.relay.run_ids()) == 1


def test_a_run_id_the_assistant_no_longer_knows_is_unknown(pwa):
    pwa.relay.hold = True
    message = _send_ok(pwa, "Which run?", "gone-run-0001")["message"]
    message_id = message["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "working")
    pwa.relay.runs.pop(pwa.relay.run_ids()[0])
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "unknown")
    assert len(pwa.relay.submits) == 1


# ── what is refused, and with what ──────────────────────────────────────────

def test_inputs_are_bounded_and_refused_with_their_reason(pwa):
    status, refused, _ = _send(pwa, "x" * 8001)
    assert status == 400 and refused["error"] == "too_long"
    assert refused["field"] == "text" and refused["limit"] == 8000
    status, refused, _ = _send(pwa, "")
    assert status == 400 and refused["field"] == "text"
    status, refused, _ = _send(pwa, "hi", "short")
    assert status == 400 and refused["field"] == "client_message_id"
    status, refused, _ = _call(pwa, "POST", "/api/service-jobs/chat/threads/%s/messages" % MAIN,
                              {"client_message_id": "extra-0001", "text": "x",
                               "reply_to": "", "role": "human"}, auth=HUMAN)
    assert status == 400 and refused["error"] == "invalid_fields"
    status, refused, _ = _send(pwa, "hi", "bad-reply-", reply_to="msg_0123456789abcdef")
    assert status == 400 and refused["field"] == "reply_to"

    for path in ("/api/service-jobs/chat/threads/thr_0000000000000000/messages",
                 "/api/service-jobs/chat/messages/msg_0000000000000000"):
        status, refused, _ = _call(pwa, "GET", path, auth=HUMAN)
        assert status == 404, path
    assert _call(pwa, "GET", "/api/service-jobs/chat/threads/nonsense/messages",
                 auth=HUMAN)[0] == 404
    status, refused, _ = _call(
        pwa, "GET", "/api/service-jobs/chat/threads/%s/messages?after=soon" % MAIN, auth=HUMAN)
    assert status == 400 and refused["error"] == "invalid_cursor"
    for limit in ("0", "201", "abc"):
        status, refused, _ = _call(
            pwa, "GET", "/api/service-jobs/chat/threads/%s/messages?limit=%s" % (MAIN, limit),
            auth=HUMAN)
        assert status == 400 and refused["error"] == "invalid_limit", limit
    assert len(_messages(pwa, limit=200)["messages"]) == 0


def test_retry_on_a_message_the_assistant_wrote_is_refused(pwa):
    message = _send_ok(pwa, "Mine", "retry-owner-0001")["message"]
    _drive(pwa, until=lambda: _status_of(pwa, message["message_id"]) == "replied")
    reply = [item for item in _transcript(pwa) if item["author"] == "assistant"][0]
    status, refused, _ = _call(pwa, "POST",
                               "/api/service-jobs/chat/messages/%s/retry"
                               % reply["message_id"], {}, auth=HUMAN)
    assert status == 409 and refused["error"] == "not_retryable"
    status, refused, _ = _call(pwa, "POST",
                               "/api/service-jobs/chat/messages/msg_0000000000000000/retry",
                               {}, auth=HUMAN)
    assert status == 404 and refused["error"] == "no_such_message"


def test_a_producer_may_be_the_assistant_but_not_the_owner_or_the_inbox(pwa):
    """``owner`` and ``inbox`` are reserved producer names; the assistant's own is allowed.

    A producer called ``owner`` would write rows the store treats as the operator's, and one
    called ``inbox`` would write into the console's own notices (and could then revise what
    it wrote there). The assistant's producer name is granted on purpose: its progress lines
    belong in the conversation under its name. The producers file cannot grant the other two,
    and the refusal discloses nothing.
    """
    for name in ("owner", "inbox"):
        assert _threads(pwa)["threads"][0]["thread_id"] == MAIN
        (pwa.tmp / "data" / "producers.json").write_text(json.dumps({
            name: {"sha256": hashlib.sha256(b"reserved-name-token").hexdigest()},
        }), encoding="utf-8")
        status, refused, _ = _producer(
            pwa, {"producer_message_id": "producer-msg-0040", "text": "x"},
            token="reserved-name-token")
        assert status == 401, name
        assert refused["error"] == "producer_token_required"
        assert _transcript(pwa) == []
    # The deployment's own producers post: ``relay``, and the assistant under its own name.
    (pwa.tmp / "data" / "producers.json").write_text(json.dumps({
        "relay": {"sha256": hashlib.sha256(PRODUCER.encode()).hexdigest()},
        "assistant": {"sha256": hashlib.sha256(ASSISTANT_TOKEN.encode()).hexdigest()},
    }), encoding="utf-8")
    assert _producer(pwa, {"producer_message_id": "producer-msg-0041",
                           "text": "back to normal"})[0] == 200
    status, posted, _ = _producer(pwa, {"producer_message_id": "producer-msg-0042",
                                        "text": "the assistant's own line"},
                                  token=ASSISTANT_TOKEN)
    assert status == 200, posted
    assert posted["message"]["author"] == "assistant"


def test_a_producer_message_is_validated(pwa):
    for body, field in (
            ({"producer_message_id": "p-1", "text": "x"}, "producer_message_id"),
            ({"producer_message_id": "producer-msg-0030", "text": ""}, "text"),
            ({"producer_message_id": "producer-msg-0031", "text": "x" * 8001}, "text"),
            ({"producer_message_id": "producer-msg-0032", "text": "x",
              "kind": "banner"}, "kind"),
            ({"producer_message_id": "producer-msg-0033", "text": "x",
              "job_id": "job_zz"}, "job_id"),
            ({"producer_message_id": "producer-msg-0034", "text": "x",
              "request_id": "req_zz"}, "request_id"),
            ({"producer_message_id": "producer-msg-0035", "text": "x",
              "thread_id": "thr_0000000000000000"}, None)):
        status, refused, _ = _producer(pwa, body)
        if field is None:
            assert status == 404, body
        else:
            assert status == 400, body
            assert refused["field"] == field, body
    # A repeated producer message id with different text is refused instead of overwritten.
    assert _producer(pwa, {"producer_message_id": "producer-msg-0036",
                           "text": "one"})[0] == 200
    status, refused, _ = _producer(pwa, {"producer_message_id": "producer-msg-0036",
                                         "text": "two"})
    assert status == 409 and refused["error"] == "producer_message_id_conflict"


# ── the remembered sign-in ──────────────────────────────────────────────────

def test_the_remembered_sign_in_reads_the_chat_and_is_checked_again(pwa):
    message = _send_ok(pwa, "Signed in once", "cookie-test-0001")["message"]
    cookie = _cookie(pwa)
    seen = _messages(pwa, cookie=cookie)
    assert [item["message_id"] for item in seen["messages"]] == [message["message_id"]]
    assert _threads(pwa, cookie=cookie)["threads"][0]["thread_id"] == MAIN
    # A login the native service cannot check is "could not check": the request gets a 503
    # while the session is kept for when the service answers again (the inbox does the same).
    pwa.native.outage = True
    status, refused, _ = _call(pwa, "GET", "/api/service-jobs/chat/threads", cookie=cookie)
    assert status == 503 and refused["error"] == "native_identity_unavailable"
    pwa.native.outage = False
    assert _call(pwa, "GET", "/api/service-jobs/chat/threads", cookie=cookie)[0] == 200



# ── inbox notices in the transcript ──────────────────────────────────────────
#
# The one point where the inbox and the conversation meet: a question opens and the Chat
# tab says so in a single message whose link opens that question where it is decided. The
# notice restates the question and decides nothing, and a failure while writing it is
# logged in one line rather than failing the inbox operation that triggered it.

BLOCKING_LINE = "Waiting for your answer."
OPTIONAL_LINE = "Optional; work continues."


def _job_and_run(ns):
    """A minted job, its token, and one run registered on it."""
    minted = _mint(ns)
    status, answer, _ = _call(ns, "POST", "/api/inbox/jobs/%s/runs" % minted["job_id"],
                              {"agent_kind": "pi"}, auth="Bearer " + minted["token"])
    assert status == 200, answer
    return minted, answer["run"]


def _question(ns, minted, run, **over):
    body = {"kind": "question", "text": "May I delete the staging copy?",
            "allowed_responses": ["approve", "deny"], "blocking": True}
    body.update(over)
    if "allowed_responses" in over and "recommendation" not in over:
        body["recommendation"] = ""
        body["recommendation_reason"] = ""
    status, answer, _ = _call(ns, "POST", "/api/inbox/runs/%s/requests" % run["run_id"],
                              body, auth="Bearer " + minted["token"])
    assert status == 200, answer
    return answer["request"]


def _notices(ns) -> list[dict]:
    return [item for item in _transcript(ns) if item["author"] == "inbox"]


def _push_payloads() -> list:
    return [json.loads(call["plaintext"].decode())
            for call in sys.modules["webpush"].calls]


def _answer_request(ns, request, response, key):
    return _call(ns, "POST",
                 "/api/service-jobs/inbox/requests/%s/answer" % request["request_id"],
                 {"revision": 1, "answer": response, "idempotency_key": key}, auth=HUMAN)


def test_an_opened_blocking_question_is_one_message_and_one_push(pwa):
    minted, run = _job_and_run(pwa)
    request = _question(pwa, minted, run)
    notices = _notices(pwa)
    assert len(notices) == 1
    message = notices[0]
    assert message["kind"] == "text" and message["status"] == "posted"
    assert message["request_id"] == request["request_id"]
    assert message["job_id"] == minted["job_id"]
    assert message["link"] == "/?inbox=" + request["request_id"]
    assert message["text"] == ("Chat fixture job: May I delete the staging copy?\n"
                              + BLOCKING_LINE)
    assert message["revision"] == 1
    assert message["client_message_id"] == ""

    # One notification per enrolled device, carrying nothing of the question.
    payloads = _push_payloads()
    assert len(payloads) == 2
    for payload in payloads:
        assert payload["title"] == "Assistant"
        assert payload["body"] == ["Something needs you"]
        assert payload["url"] == "/?inbox=" + request["request_id"]
    for call in sys.modules["webpush"].calls:
        sent = call["plaintext"].decode()
        assert "staging" not in sent and "Chat fixture job" not in sent


def test_an_opened_optional_question_is_a_message_and_no_push(pwa):
    minted, run = _job_and_run(pwa)
    _question(pwa, minted, run, blocking=False, text="Worth a changelog line?",
              allowed_responses=["yes", "no"])
    notices = _notices(pwa)
    assert len(notices) == 1
    assert notices[0]["text"] == ("Chat fixture job: Worth a changelog line?\n"
                                 + OPTIONAL_LINE)
    assert sys.modules["webpush"].calls == []


def test_a_long_question_is_cut_to_500_characters_and_an_ellipsis(pwa):
    minted, run = _job_and_run(pwa)
    _question(pwa, minted, run, text="x" * 900)
    notices = _notices(pwa)
    assert len(notices) == 1
    first_line, second_line = notices[0]["text"].split("\n")
    assert first_line == "Chat fixture job: " + "x" * 500 + "\u2026"
    assert second_line == BLOCKING_LINE
    # A question within the limit is repeated whole, without an ellipsis.
    _question(pwa, minted, run, text="y" * 500)
    assert _notices(pwa)[1]["text"].split("\n")[0] == "Chat fixture job: " + "y" * 500


def test_answering_withdrawing_and_superseding_revise_the_same_message(pwa):
    minted, run = _job_and_run(pwa)
    first = _question(pwa, minted, run)
    original = _notices(pwa)[0]
    pushes = len(sys.modules["webpush"].calls)

    status, answered, _ = _answer_request(pwa, first, "approve", "notice-key-1")
    assert status == 200 and answered["changed"] is True
    notices = _notices(pwa)
    assert len(notices) == 1
    revised = notices[0]
    assert (revised["message_id"], revised["seq"]) == (original["message_id"], original["seq"])
    assert revised["revision"] == 2
    assert revised["text"] == ("Chat fixture job: May I delete the staging copy?\n"
                              "Answered: approve.")
    # An answer sends no notification, and a second answer changes nothing.
    assert len(sys.modules["webpush"].calls) == pushes

    second = _question(pwa, minted, run, text="Second question")
    status, withdrawn, _ = _call(
        pwa, "POST", "/api/inbox/requests/%s/withdraw" % second["request_id"], {},
        auth="Bearer " + minted["token"])
    assert status == 200 and withdrawn["request"]["state"] == "withdrawn"
    second_notice = [item for item in _notices(pwa)
                     if item["request_id"] == second["request_id"]][0]
    assert second_notice["revision"] == 2
    assert second_notice["text"] == "Chat fixture job: Second question\nWithdrawn."

    third = _question(pwa, minted, run, text="Third question")
    status, replaced, _ = _call(
        pwa, "POST", "/api/inbox/requests/%s/supersede" % third["request_id"],
        {"text": "Third question, revised"}, auth="Bearer " + minted["token"])
    assert status == 200 and replaced["changed"] is True
    new = replaced["request"]
    old_notice = [item for item in _notices(pwa)
                  if item["request_id"] == third["request_id"]][0]
    assert old_notice["text"] == ("Chat fixture job: Third question\n"
                                 "Replaced by a newer question.")
    fresh = [item for item in _notices(pwa) if item["request_id"] == new["request_id"]]
    assert len(fresh) == 1
    assert fresh[0]["message_id"] != old_notice["message_id"]
    assert fresh[0]["revision"] == 1
    assert fresh[0]["text"] == "Chat fixture job: Third question, revised\n" + BLOCKING_LINE

    # Four notices, oldest first, and one notification per blocking question that opens: the
    # first, the second, the third, and the request that replaces it. The answer and the
    # withdrawal send none.
    assert [item["seq"] for item in _notices(pwa)] == sorted(
        item["seq"] for item in _notices(pwa))
    assert len(_notices(pwa)) == 4
    assert len(sys.modules["webpush"].calls) == pushes + 6


def test_replaying_an_open_and_an_answer_creates_nothing_new(pwa):
    minted, run = _job_and_run(pwa)
    request = _question(pwa, minted, run)
    read = _call(pwa, "GET", "/api/service-jobs/inbox/requests/%s"
                 % request["request_id"], auth=HUMAN)[1]["request"]
    before = _transcript(pwa)
    pushes = len(sys.modules["webpush"].calls)
    # Reconciling one open request twice keeps one message and sends no second push.
    pwa.app.CHAT.notice(read, push=True)
    pwa.app.CHAT.notice(read, push=True)
    assert _transcript(pwa) == before
    assert len(sys.modules["webpush"].calls) == pushes

    status, answered, _ = _answer_request(pwa, request, "deny", "replay-key-1")
    assert status == 200 and answered["changed"] is True
    settled = _transcript(pwa)
    assert _notices(pwa)[0]["text"].endswith("\nAnswered: deny.")
    status, replay, _ = _answer_request(pwa, request, "deny", "replay-key-1")
    assert status == 200 and replay["replayed"] is True and replay["changed"] is False
    assert _transcript(pwa) == settled
    assert len(_notices(pwa)) == 1
    # A different key on a closed request returns the winning answer and revises nothing.
    status, loser, _ = _answer_request(pwa, request, "approve", "replay-key-2")
    assert status == 200 and loser["changed"] is False
    assert _transcript(pwa) == settled


def test_the_push_switch_off_notices_without_waking_the_phone(monkeypatch, tmp_path):
    off = _App(monkeypatch, tmp_path, push=False)
    try:
        minted, run = _job_and_run(off)
        request = _question(off, minted, run)
        notices = _notices(off)
        assert len(notices) == 1
        assert notices[0]["request_id"] == request["request_id"]
        assert sys.modules["webpush"].calls == []
    finally:
        off.stop()


def test_a_refused_push_is_one_logged_line_and_the_notice_stays(pwa, capsys):
    sys.modules["webpush"].raise_with = RuntimeError("push service said no")
    minted, run = _job_and_run(pwa)
    request = _question(pwa, minted, run)
    assert len(_notices(pwa)) == 1
    lines = [line for line in capsys.readouterr().out.splitlines()
             if line.startswith("lo-console inbox notice")]
    assert len(lines) == 1
    assert request["request_id"] in lines[0]
    # The question itself is unaffected and can still be answered.
    needs = _call(pwa, "GET", "/api/service-jobs/inbox/needs", auth=HUMAN)[1]
    assert [item["request_id"] for item in needs["requests"]] == [request["request_id"]]
    assert _answer_request(pwa, request, "approve", "refused-push-key")[0] == 200


def test_a_chat_store_that_raises_does_not_fail_the_inbox(pwa, monkeypatch, capsys):
    minted, run = _job_and_run(pwa)

    def broken(*args, **kwargs):
        raise RuntimeError("database is locked")

    monkeypatch.setattr(pwa.app.CHAT, "notice", broken)
    request = _question(pwa, minted, run)
    assert request["state"] == "open" and request["revision"] == 1
    status, answered, _ = _answer_request(pwa, request, "approve", "broken-key-1")
    assert status == 200 and answered["changed"] is True
    # The inbox records its own answer, with nothing written to the conversation.
    needs = _call(pwa, "GET", "/api/service-jobs/inbox/needs", auth=HUMAN)[1]
    assert needs["requests"] == []
    # Nothing reaches the conversation: the store that refused is never asked twice.
    named = pwa.tmp / "data" / "chat.sqlite3"
    if named.exists():
        with sqlite3.connect(str(named)) as conn:
            assert conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line]
    assert len(lines) == 2
    assert all(line.startswith("lo-console inbox notice failed") for line in lines)
    assert all("database is locked" in line for line in lines)


def test_the_assistant_posts_as_a_producer_and_cannot_rewrite_a_reply_or_a_notice(pwa):
    status, posted, _ = _producer(
        pwa, {"producer_message_id": "assistant-progress-0001",
              "text": "Reading the patch", "kind": "progress"}, token=ASSISTANT_TOKEN)
    assert status == 200, posted
    message = posted["message"]
    assert message["author"] == "assistant" and message["status"] == "posted"
    assert message["kind"] == "progress"
    status, revised, _ = _call(
        pwa, "POST", "/api/chat/producer/messages/%s/revise" % message["message_id"],
        {"text": "Reading the patch, two files", "revision": 1},
        auth="Bearer " + ASSISTANT_TOKEN)
    assert status == 200 and revised["message"]["revision"] == 2
    assert revised["message"]["message_id"] == message["message_id"]

    # The assistant's engine replies are stored by the engine, with no producer message id.
    owner = _send_ok(pwa, "Which run?", "assistant-reply-0001")["message"]
    _drive(pwa, until=lambda: _status_of(pwa, owner["message_id"]) == "replied")
    reply = [item for item in _transcript(pwa)
             if item["author"] == "assistant" and item["reply_to"] == owner["message_id"]][0]
    status, refused, _ = _call(
        pwa, "POST", "/api/chat/producer/messages/%s/revise" % reply["message_id"],
        {"text": "not mine", "revision": 1}, auth="Bearer " + ASSISTANT_TOKEN)
    assert status == 403 and refused["error"] == "not_a_producer_message"

    # An inbox notice belongs to the console, so no producer revises it.
    minted, run = _job_and_run(pwa)
    _question(pwa, minted, run)
    notice = _notices(pwa)[0]
    status, refused, _ = _call(
        pwa, "POST", "/api/chat/producer/messages/%s/revise" % notice["message_id"],
        {"text": "not yours", "revision": 1}, auth="Bearer " + ASSISTANT_TOKEN)
    assert status == 403 and refused["error"] == "not_your_message"

    # An existing producer revises its own message.
    status, own, _ = _producer(pwa, {"producer_message_id": "relay-progress-0001",
                                     "text": "Night batch started", "kind": "progress"})
    assert status == 200, own
    status, revised, _ = _call(
        pwa, "POST", "/api/chat/producer/messages/%s/revise" % own["message"]["message_id"],
        {"text": "Night batch half way", "revision": 1}, auth="Bearer " + PRODUCER)
    assert status == 200 and revised["message"]["revision"] == 2


def test_with_chat_off_the_inbox_answers_exactly_as_before(monkeypatch, tmp_path):
    off = _App(monkeypatch, tmp_path, chat_on=False)
    try:
        assert getattr(off.app, "CHAT", None) is None
        minted, run = _job_and_run(off)
        request = _question(off, minted, run)
        assert request["state"] == "open" and request["revision"] == 1
        status, answer, _ = _call(off, "GET", "/api/service-jobs/inbox/needs", auth=HUMAN)
        assert status == 200
        assert set(answer) == {"requests", "total", "truncated", "checked_at"}
        assert [item["request_id"] for item in answer["requests"]] == [request["request_id"]]
        assert _answer_request(off, request, "approve", "chat-off-key")[0] == 200
        # No conversation, no notification, and no chat database exists.
        assert sys.modules["webpush"].calls == []
        assert not (off.tmp / "data" / "chat.sqlite3").exists()
    finally:
        off.stop()


def test_a_reader_token_reads_the_summary_and_nothing_else(pwa):
    minted, run = _job_and_run(pwa)
    request = _question(pwa, minted, run)
    owner_message = _send_ok(pwa, "Mine", "reader-scope-0001")["message"]
    auth = "Bearer " + READER
    status, summary, _ = _call(pwa, "GET", "/api/inbox/summary", auth=auth)
    assert status == 200, summary
    assert [item["request_id"] for item in summary["needs"]] == [request["request_id"]]
    assert summary["counts"]["needs_blocking"] == 1

    for method, path, body in (
            ("GET", "/api/service-jobs/inbox/needs", None),
            ("GET", "/api/service-jobs/inbox/running", None),
            ("GET", "/api/service-jobs/inbox/requests/%s" % request["request_id"], None),
            ("POST", "/api/service-jobs/inbox/requests/%s/answer" % request["request_id"],
             {"revision": 1, "answer": "approve", "idempotency_key": "reader-key"}),
            ("POST", "/api/service-jobs/inbox/tokens", {"title": "sneaky"}),
            ("POST", "/api/service-jobs/inbox/tokens/tok_0123456789abcdef/revoke", {}),
            ("POST", "/api/inbox/jobs/%s/runs" % minted["job_id"], {"agent_kind": "pi"}),
            ("POST", "/api/inbox/runs/%s/events" % run["run_id"], {"event": "progress"}),
            ("GET", "/api/inbox/runs/%s/answers?after=0" % run["run_id"], None),
            ("POST", "/api/inbox/runs/%s/requests" % run["run_id"],
             {"text": "sneaky", "allowed_responses": ["yes"]}),
            ("POST", "/api/inbox/runs/%s/answers/ans_0123456789abcdef/ack" % run["run_id"],
             {"status": "received"}),
            ("POST", "/api/inbox/requests/%s/withdraw" % request["request_id"], {}),
            ("POST", "/api/inbox/requests/%s/supersede" % request["request_id"], {}),
            ("GET", "/api/service-jobs/chat/threads", None),
            ("GET", "/api/service-jobs/chat/threads/%s/messages" % MAIN, None),
            ("GET", "/api/service-jobs/chat/messages/%s" % owner_message["message_id"], None),
            ("POST", "/api/service-jobs/chat/threads/%s/messages" % MAIN,
             {"client_message_id": "reader-0001", "text": "sneaky", "reply_to": ""}),
            ("POST", "/api/service-jobs/chat/messages/%s/retry"
             % owner_message["message_id"], {}),
            ("POST", "/api/chat/producer/messages",
             {"producer_message_id": "reader-msg-0001", "text": "sneaky"}),
            ("POST", "/api/chat/producer/messages/%s/revise" % owner_message["message_id"],
             {"text": "sneaky", "revision": 1}),
    ):
        status, refused, _ = _call(pwa, method, path, body, auth=auth)
        assert status in (401, 403), (path, status, refused)
        assert isinstance(refused, dict) and "error" in refused, (path, refused)
    # Nothing it tries changes the record, and nothing is written to the conversation.
    needs = _call(pwa, "GET", "/api/service-jobs/inbox/needs", auth=HUMAN)[1]
    assert [(item["request_id"], item["state"], item["revision"])
            for item in needs["requests"]] == [(request["request_id"], "open", 1)]
    assert [item["author"] for item in _transcript(pwa)] == ["inbox", "owner"]


# ── the assistant's display name ──────────────────────────────────────────────

def test_renaming_the_assistant_changes_what_is_shown_and_nothing_that_is_stored(pwa):
    """A rename is presentation only: the conversation, its authors, its links and the thread
    keep their identifiers, and every place that shows the name follows the new one."""
    message = _send_ok(pwa, "Before the rename", "tap-rename-0001")["message"]
    _drive(pwa, until=lambda: _status_of(pwa, message["message_id"]) == "replied")
    before = _transcript(pwa)
    assert _threads(pwa)["threads"][0]["title"] == "Assistant"
    _, page, _ = _call(pwa, "GET", "/")
    assert "&quot;assistant&quot;:&quot;Assistant&quot;" in page

    # Only the signed-in operator renames the assistant, and only to a safely displayable name.
    assert _call(pwa, "POST", "/api/service-jobs/assistant-name", {"display_name": "Ada"})[0] == 401
    status, refused, _ = _call(pwa, "POST", "/api/service-jobs/assistant-name",
                               {"display_name": "<b>Ada</b>"}, auth=HUMAN)
    assert (status, refused["error"]) == (400, "invalid_name")
    status, refused, _ = _call(pwa, "POST", "/api/service-jobs/assistant-name",
                               {"display_name": "Ada", "assistant_id": "other"}, auth=HUMAN)
    assert (status, refused["error"]) == (400, "invalid_name")
    status, renamed, _ = _call(pwa, "POST", "/api/service-jobs/assistant-name",
                               {"display_name": "Ada"}, auth=HUMAN)
    assert (status, renamed) == (200, {"assistant": "Ada", "assistant_id": "assistant"})

    # Stored records do not change: same ids, same authors, same order, same thread.
    assert _transcript(pwa) == before
    assert [item["author"] for item in before] == ["owner", "assistant"]
    threads = _threads(pwa)
    assert threads["threads"][0]["thread_id"] == MAIN
    assert threads["threads"][0]["title"] == "Ada"
    # The next page every device loads carries the new name, and so does the next push.
    _, page, _ = _call(pwa, "GET", "/")
    assert "&quot;assistant&quot;:&quot;Ada&quot;" in page
    assert "&quot;assistant_id&quot;:&quot;assistant&quot;" in page
    sent_before = len(_push_payloads())
    status, posted, _ = _producer(pwa, {"producer_message_id": "producer-rename-0001",
                                        "text": "After the rename", "push": True})
    assert status == 200, posted
    fresh = _push_payloads()[sent_before:]
    assert fresh and all(payload["title"] == "Ada" for payload in fresh)
    # A link to an earlier message opens that message.
    assert any(item["message_id"] == message["message_id"] for item in _transcript(pwa))
