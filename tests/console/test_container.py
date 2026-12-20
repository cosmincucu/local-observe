"""Tests for the console container: ``app.py`` together with ``canary.py``.

`app.py` is the container half of the Web Push approval rail: it serves the PWA,
registers push subscriptions (allowlist + VAPID-key check), sends the approval
card through `webpush.send_push`, forwards a phone's press to the assistant's guarded
webhook and runs the daily canary. These tests load the SHIPPED file with its
environment pointed at a temp dir, bind the real `Handler` to an ephemeral
loopback port and drive it over real HTTP; `canary.py` then runs against that
same server, so the two shipped files are exercised together.

`webpush.py` needs `cryptography` (the container's runtime dep, not the console's
stdlib-only floor), so it is replaced in `sys.modules` by a recording stand-in
here — the seam `app.py` calls is exactly its two functions. The real `webpush.py`
is covered by ``test_webpush.py``. No test here reaches a push service, the
assistant or a host.

A decision on the legacy rail also needs a human: `app.py` verifies the caller's credential
against the native identity endpoint (`LO_CONSOLE_HUMAN_IDENTITY_URL`) before it
adds its own webhook secret. `IDENTITY_OPENER` is that service's seam and is
replaced by `_NativeIdentity` here, exactly as the service-job tests replace
`HumanVerifier`'s opener. The composed test — real `WebPushRail` refusal and the
audit trail under it — belongs to the legacy approval-boundary suite.

The assistant hop can also fail without ever answering: no status line, a status line
that is not HTTP, a 2xx body or an error body that stops mid-read. Those are driven
here by `_LostHarness` over a real loopback socket, and by `_SeamRail`, which puts one
named exception on the seam so the classes a socket will not produce on request
(`http.client.BadStatusLine` above all) are covered too.
"""
from __future__ import annotations

import http.client
import importlib.util
import io
import json
import os
import re
import socket
import sys
import threading
import time
import types
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONSOLE_DIR = os.path.join(REPO, "local_observe", "console")
STATIC = os.path.join(CONSOLE_DIR, "static")

# The native identity seam: the PWA forwards a legacy decision only after this
# service names the caller's credential as a human. The same synthetic operator
# the service-job tests use; no real login is involved.
HUMAN = "Basic Zml4dHVyZS1vd25lcjpmaXh0dXJlLXBhc3N3b3Jk"
AGENT_BEARER = "Bearer fixture-agent-never-human-00000000"
IDENTITY = {"identity": "owner-operator", "role": "human"}

#: The proof of review the assistant hands out with a review read, and the PWA must send
#: back with the press. This container never learns how to compute one — it only relays
#: what the phone was shown — so the fake the assistant downstream can be handed any
#: sha256-shaped value.
PROOF = "a1b2c3d4e5f60718" * 4


def _press(action: str = "APPROVE:exec-1") -> dict:
    """A decision body in the only shape the container accepts: token + proof."""
    return {"action": action, "request_hash": PROOF}

SUB = {"device": "pixel", "app_server_key": "PUB-1", "endpoint": "https://push.example/send/abc",
       "p256dh": "BP256-receiver-key", "auth": "auth16"}


class _FakeWebPush(types.ModuleType):
    """`webpush` as app.py imports it: a keypair generator and one send seam, recorded."""

    def __init__(self):
        super().__init__("webpush")
        self.calls: list[dict] = []
        self.raise_with: Exception | None = None
        self.generated = 0

    def generate_vapid_keys(self):
        self.generated += 1
        return "PUB-%d" % self.generated, "-----BEGIN PRIVATE KEY-----\nfake-%d\n-----END PRIVATE KEY-----\n" % self.generated

    def send_push(self, endpoint, p256dh, auth, plaintext, private_pem, public_b64url, subject="", **kw):
        self.calls.append({"endpoint": endpoint, "p256dh": p256dh, "auth": auth, "plaintext": plaintext,
                           "private": private_pem, "public": public_b64url, "subject": subject})
        if self.raise_with is not None:
            raise self.raise_with
        return {"status": 201, "reason": "Created"}


def _load(monkeypatch, name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(CONSOLE_DIR, filename))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _load_app(monkeypatch, tmp_path, fake):
    # app.py imports its sibling modules by name, as it does in the container, where the
    # shipped modules sit together in the working directory. inbox.py is one of that set,
    # so the shipped directory is on the path here rather than a copy of the module being
    # injected.
    monkeypatch.syspath_prepend(CONSOLE_DIR)
    monkeypatch.setenv("LO_CONSOLE_DEVICES", "pixel, tablet")
    monkeypatch.setenv("LO_CONSOLE_STORE", str(tmp_path / "data" / "subscriptions.json"))
    monkeypatch.setenv("LO_CONSOLE_KEYS", str(tmp_path / "data" / "vapid.json"))
    monkeypatch.setenv("LO_CONSOLE_SUBJECT", "mailto:ops@console.example")
    monkeypatch.setenv("LO_CONSOLE_SETTINGS_FILE", str(tmp_path / "data" / "console.json"))
    monkeypatch.setenv("LO_CONSOLE_LINK_DOMAINS", "console.example")
    monkeypatch.setenv("LO_CONSOLE_PUBLIC_URL", "https://console.example")
    monkeypatch.setenv("LO_CONSOLE_WEBHOOK_BASE", "")            # rail not wired unless a test wires it
    monkeypatch.setenv("LO_CONSOLE_WEBHOOK_SECRET", "test-secret")
    monkeypatch.setenv("LO_CONSOLE_WEBHOOK_SOURCE", "lo-console")
    monkeypatch.setenv("LO_CONSOLE_HUMAN_IDENTITY_URL", "https://operator.example.test/v1/me")
    monkeypatch.setenv("LO_CONSOLE_HUMAN_IDENTITY", "owner-operator")
    monkeypatch.setitem(sys.modules, "webpush", fake)
    return _load(monkeypatch, "lo_console_app_under_test", "app.py")


class _NativeIdentity:
    """The `/v1/me` seam: answers like the identity service, records calls."""

    def __init__(self):
        self.calls: list = []
        self.answer: dict | None = None      # None => "the HUMAN credential works"
        self.outage = False                  # True => transport failure

    def open(self, request, timeout):
        assert request.full_url == "https://operator.example.test/v1/me"
        assert request.get_method() == "GET"
        self.calls.append(request)
        if self.outage:
            raise urllib.error.URLError("synthetic native identity outage")
        claim = IDENTITY if self.answer is None else self.answer
        if request.get_header("Authorization") != HUMAN:
            claim = {"identity": "assistant", "role": "agent"}
        body = json.dumps(claim).encode()
        return _Reply(body)


class _Reply(io.BytesIO):
    status = 200


class _SilentServer(ThreadingHTTPServer):
    """A harness that hangs up mid-answer raises inside its own handler thread.

    The default server prints that traceback to the test log; the failure being
    reproduced IS the handler giving up, so it stays quiet.
    """

    def handle_error(self, request, client_address):
        pass


class _LostHarness(BaseHTTPRequestHandler):
    """The harness, failing to answer four different ways over a real socket.

    `headers-timeout` never sends a status line, `body-timeout` sends 200 +
    Content-Length 1024 and stops at the first byte, `error-body-timeout` does
    the same behind a 500 — the read that fails there is the one inside the
    `except HTTPError` arm — and `disconnect` hangs up without answering.
    `_FastRail` turns the container's 10 s wait into 50 ms so the timeout path
    stays real and the test stays quick.
    """

    mode = "headers-timeout"
    hits: list[str] = []

    def _serve(self):
        _LostHarness.hits.append(self.path)
        if self.mode == "headers-timeout":
            time.sleep(.15)
            return
        if self.mode == "disconnect":
            return
        self.send_response(500 if self.mode == "error-body-timeout" else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "1024")
        self.end_headers()
        self.wfile.write(b"{")
        self.wfile.flush()
        time.sleep(.15)

    def do_GET(self):  # noqa: N802
        self._serve()

    def do_POST(self):  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self._serve()

    def log_message(self, *a):
        pass


class _FastRail:
    """The real rail opener, with its 10 s wait cut to 50 ms (fixture seam only)."""

    def __init__(self, app):
        self.inner = app._rail_opener()

    def open(self, request, timeout):
        return self.inner.open(request, timeout=.05)


class _SeamRail:
    """A `RAIL_HTTP` that replaces the socket with one named failure."""

    def __init__(self, raises=None, returns=None):
        self.raises, self.returns = raises, returns
        self.calls = 0

    def open(self, request, timeout):
        self.calls += 1
        if self.raises is not None:
            raise self.raises
        return self.returns


class _BrokenBody:
    """A response whose `read` raises — the read that sits inside the error arm."""

    def __init__(self, error):
        self.error = error

    def read(self, *args):
        raise self.error

    def readline(self, *args):
        raise self.error

    def close(self):
        pass


class _BrokenReply(_BrokenBody):
    """The harness's headers arrived, its body did not: a 200 that cannot be read."""

    def __init__(self, status, error):
        super().__init__(error)
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _error_from_the_assistant(code: int, body_error: Exception) -> urllib.error.HTTPError:
    """The `HTTPError` urllib raises for a non-2xx, with a body that breaks."""
    return urllib.error.HTTPError("http://127.0.0.1:8081/webhook/webpush/APPROVE:exec-1",
                                  code, "fixture", {}, _BrokenBody(body_error))


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture()
def pwa(monkeypatch, tmp_path):
    fake = _FakeWebPush()
    app = _load_app(monkeypatch, tmp_path, fake)
    native = _NativeIdentity()
    monkeypatch.setattr(app, "IDENTITY_OPENER", native)
    monkeypatch.setattr(app, "VERIFY_REUSE_S", 0.0)    # every read is checked here
    srv = _serve(app.Handler)
    port = srv.server_address[1]
    ns = types.SimpleNamespace(app=app, fake=fake, native=native, tmp=tmp_path, port=port,
                               base="http://127.0.0.1:%d" % port)
    yield ns
    srv.shutdown()
    srv.server_close()


def _call(ns, method, path, body=None, raw=False, auth=None, headers=None):
    """One request with the path sent verbatim (urllib would not let `/../` through)."""
    conn = http.client.HTTPConnection("127.0.0.1", ns.port, timeout=5)
    data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    sent = {"Content-Type": "application/json"} if data else {}
    if auth:
        sent["Authorization"] = auth
    sent.update(headers or {})
    conn.request(method, path, body=data, headers=sent)
    r = conn.getresponse()
    payload, headers_ = r.read(), dict(r.getheaders())
    conn.close()
    if raw:
        return r.status, payload, headers_
    return r.status, (json.loads(payload) if payload else None), headers_


def _subscribe(ns, **over):
    return _call(ns, "POST", "/subscribe", {**SUB, **over})


# ── boot: keys and the store ───────────────────────────────────────────────────

def test_vapid_keys_are_generated_once_and_persisted_across_restarts(monkeypatch, tmp_path):
    """Regenerating the key orphans every subscribed device, so a restart must reuse it."""
    fake = _FakeWebPush()
    app = _load_app(monkeypatch, tmp_path, fake)
    assert app.VAPID_PUBLIC == "PUB-1"
    on_disk = json.loads((tmp_path / "data" / "vapid.json").read_text())
    assert on_disk == {"public": "PUB-1", "private": app.VAPID_PRIVATE}
    again = _load_app(monkeypatch, tmp_path, fake)      # a second boot against the same /data
    assert (again.VAPID_PUBLIC, again.VAPID_PRIVATE) == (app.VAPID_PUBLIC, app.VAPID_PRIVATE)
    assert fake.generated == 1


def test_public_key_and_health_routes(pwa):
    assert _call(pwa, "GET", "/vapid-public-key")[:2] == (200, {"publicKey": "PUB-1"})
    assert _call(pwa, "GET", "/health")[:2] == (200, {"ok": True, "devices": []})


# ── the PWA itself ─────────────────────────────────────────────────────────────

def test_static_serves_the_installable_pwa_uncached_and_stays_inside_static(pwa):
    status, body, headers = _call(pwa, "GET", "/", raw=True)
    assert status == 200
    with open(os.path.join(STATIC, "index.html"), "rb") as fh:
        shipped = fh.read().decode("utf-8")
    # The shipped shell plus the one settings tag: nothing else is added to the page.
    assert body.decode("utf-8") == pwa.app.inject_presentation(shipped)
    assert '<meta name="lo-console" content="{&quot;product&quot;:' in body.decode("utf-8")
    assert pwa.app.PRESENTATION_MARKER not in body.decode("utf-8")
    assert headers["Content-Type"].startswith("text/html")
    assert headers["Cache-Control"] == "no-cache", "the service worker must be able to refresh"
    status, body, _ = _call(pwa, "GET", "/sw.js", raw=True)
    with open(os.path.join(STATIC, "sw.js"), "rb") as fh:
        assert (status, body) == (200, fh.read())
    # A traversal out of static/ is a 404, never the backend's own source
    status, body, _ = _call(pwa, "GET", "/../app.py", raw=True)
    assert status == 404 and b"ThreadingHTTPServer" not in body
    assert _call(pwa, "GET", "/no-such-file.html", raw=True)[0] == 404


# ── /subscribe ─────────────────────────────────────────────────────────────────

def test_subscribe_rejects_unlisted_devices_wrong_keys_and_incomplete_subscriptions(pwa):
    status, body, _ = _subscribe(pwa, device="stranger")
    assert (status, body["reason"]) == (403, "device not allowlisted")
    status, body, _ = _subscribe(pwa, app_server_key="PUB-from-someone-else")
    assert (status, body["reason"]) == (403, "vapid key mismatch")
    status, body, _ = _subscribe(pwa, auth="")
    assert (status, body["error"]) == (400, "validation_failed")
    assert _call(pwa, "POST", "/subscribe", b"not json at all")[0] == 403
    assert not (pwa.tmp / "data" / "subscriptions.json").exists(), "a rejected subscription must not be stored"
    assert _call(pwa, "GET", "/health")[1]["devices"] == []


def test_subscribe_persists_only_the_three_subscription_fields(pwa):
    assert _subscribe(pwa)[:2] == (200, {"ok": True, "device": "pixel"})
    stored = json.loads((pwa.tmp / "data" / "subscriptions.json").read_text())
    assert stored == {"pixel": {"endpoint": SUB["endpoint"], "p256dh": SUB["p256dh"], "auth": SUB["auth"]}}
    assert _call(pwa, "GET", "/health")[1] == {"ok": True, "devices": ["pixel"]}


# ── /api/send: the rail's production seam ──────────────────────────────────────

def test_send_encrypts_the_card_to_the_registered_subscription(pwa):
    status, body, _ = _call(pwa, "POST", "/api/send", {"device": "pixel", "title": "x"})
    assert (status, body) == (404, {"error": "no_subscription", "device": "pixel"})
    _subscribe(pwa)
    card = {"device": "pixel", "title": "Approve remediation?", "body_lines": ["restart lo-otel", "on host-a"],
            "data": {"tag": "apr-42", "actions": [{"action": "APPROVE:42", "title": "Approve"}]}}
    status, body, _ = _call(pwa, "POST", "/api/send", card)
    assert (status, body) == (200, {"ok": True, "status": 201, "reason": "Created"})
    (sent,) = pwa.fake.calls
    assert (sent["endpoint"], sent["p256dh"], sent["auth"]) == (SUB["endpoint"], SUB["p256dh"], SUB["auth"])
    assert (sent["private"], sent["public"]) == (pwa.app.VAPID_PRIVATE, "PUB-1")
    assert sent["subject"] == "mailto:ops@console.example"
    assert json.loads(sent["plaintext"]) == {"tag": "apr-42", "title": "Approve remediation?",
                                             "body": ["restart lo-otel", "on host-a"],
                                             "actions": [{"action": "APPROVE:42", "title": "Approve"}]}


def test_a_failed_send_is_a_502_never_a_quiet_200(pwa):
    """Failure path: the rail's contract is 'degraded send, never auto-approve'."""
    _subscribe(pwa)
    pwa.fake.raise_with = urllib.error.URLError("push service unreachable")
    status, body, _ = _call(pwa, "POST", "/api/send", {"device": "pixel", "title": "x", "body_lines": []})
    assert status == 502
    assert body["error"] == "send_failed" and body["detail"].startswith("URLError:")


# ── /api/decision: the press goes to the assistant, and the assistant's verdict comes back as-is ─

class _FakeHarness(BaseHTTPRequestHandler):
    seen: list[dict] = []
    answers = {"/webhook/webpush/APPROVE:exec-1": (200, {"ok": True, "outcome": "approved"}),
               "/webhook/webpush/DENY:exec-1": (409, {"error": "already_decided"})}
    redirect: dict[str, str] = {}
    #: path -> (status, raw bytes) for an answer that is not JSON at all.
    raw: dict[str, tuple[int, bytes]] = {}

    def _record(self):
        length = int(self.headers.get("Content-Length", "0"))
        _FakeHarness.seen.append({"path": self.path, "method": self.command,
                                "headers": dict(self.headers),
                                "body": self.rfile.read(length) if length else b""})

    def _answer(self, status, body, extra=()):
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)

    def _serve(self):
        self._record()
        if self.path in _FakeHarness.redirect:
            # A hop away — the shape that would drag the shared secret
            # (and, once a press is relayed, a person's login) to another host.
            self._answer(302, {}, [("Location", _FakeHarness.redirect[self.path])])
            return
        if self.path in _FakeHarness.raw:
            status, payload = _FakeHarness.raw[self.path]
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        status, body = self.answers.get(self.path, (200, {"ok": True}))
        self._answer(status, body)

    def do_POST(self):  # noqa: N802
        self._serve()

    def do_GET(self):  # noqa: N802
        self._serve()

    def log_message(self, *a):
        pass


@pytest.fixture()
def harness(monkeypatch, pwa):
    _FakeHarness.seen = []
    _FakeHarness.redirect = {}
    _FakeHarness.raw = {}
    answers = dict(_FakeHarness.answers)
    srv = _serve(_FakeHarness)
    monkeypatch.setattr(pwa.app, "LO_CONSOLE_WEBHOOK_BASE", "http://127.0.0.1:%d" % srv.server_address[1])
    yield _FakeHarness
    _FakeHarness.answers = answers
    _FakeHarness.redirect = {}
    _FakeHarness.raw = {}
    srv.shutdown()
    srv.server_close()


@pytest.fixture()
def lost(monkeypatch, pwa):
    """The assistant is up, receives the request, and never gets an answer back to it."""
    _LostHarness.hits = []
    srv = _SilentServer(("127.0.0.1", 0), _LostHarness)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(pwa.app, "LO_CONSOLE_WEBHOOK_BASE", "http://127.0.0.1:%d" % srv.server_address[1])
    monkeypatch.setattr(pwa.app, "RAIL_HTTP", _FastRail(pwa.app))
    yield pwa
    srv.shutdown()
    srv.server_close()


def test_a_decision_is_501_while_the_rail_is_not_wired(pwa):
    """Unwired, the refusal is still reported, but only to a caller that proved human."""
    status, body, _ = _call(pwa, "POST", "/api/decision", _press(), auth=HUMAN)
    assert status == 501 and body["error"] == "rail_not_wired"
    assert len(pwa.native.calls) == 1, "the human is verified first, then the rail is reported"


def test_an_unverified_decision_never_reaches_the_assistant(pwa, harness):
    """The press alone is never enough: the credential must prove a human first."""
    for auth in (None, AGENT_BEARER, "Basic Zml4dHVyZTppbnZhbGlk", "Bearer fixture-invalid", "human"):
        status, body, _ = _call(pwa, "POST", "/api/decision", _press(), auth=auth)
        assert status in (401, 503), (auth, status, body)
    assert harness.seen == [], "an unverified press must never carry the private secret"
    assert pwa.native.calls, "the credential that looked plausible was actually checked"
    # A spoofed device or a claimed role is a body field, not a credential: it is
    # refused outright, and only after the human behind the request is known.
    status, body, _ = _call(pwa, "POST", "/api/decision",
                            dict(_press(), role="human", identity="owner-operator"),
                            auth=HUMAN)
    assert (status, body) == (400, {"error": "invalid_decision_fields"})
    status, body, _ = _call(pwa, "POST", "/api/decision",
                            dict(_press(), device="never-enrolled"), auth=HUMAN)
    assert (status, body) == (400, {"error": "invalid_decision_fields"})
    assert harness.seen == []
    # The token alone is not a decision either: a press with no proof is refused
    # by the container, and the assistant is never asked to remember what it showed.
    status, body, _ = _call(pwa, "POST", "/api/decision", {"action": "APPROVE:exec-1"}, auth=HUMAN)
    assert (status, body) == (400, {"error": "invalid_decision_fields"})
    # A proof that is not a sha256 hex is the same refusal (it is not a format
    # the assistant would accept, and forwarding it would only muddle the answer).
    status, body, _ = _call(pwa, "POST", "/api/decision",
                            {"action": "APPROVE:exec-1", "request_hash": "stale"}, auth=HUMAN)
    assert (status, body) == (400, {"error": "invalid_decision_fields"})
    assert harness.seen == []


def test_a_decision_is_forwarded_with_the_shared_secret_and_the_assistants_status_is_surfaced(pwa, harness):
    status, body, _ = _call(pwa, "POST", "/api/decision", _press(), auth=HUMAN)
    assert (status, body) == (200, {"ok": True, "outcome": "approved"})
    (fwd,) = harness.seen
    assert fwd["path"] == "/webhook/webpush/APPROVE:exec-1"
    # the proof crosses to the assistant unchanged, as the ONLY body field: this container
    # neither drops it (which would hand the assistant an id-only press) nor edits it.
    assert json.loads(fwd["body"]) == {"request_hash": PROOF}
    assert fwd["headers"]["X-Console-Webhook-Secret"] == "test-secret"
    assert fwd["headers"]["X-Ha-Source"] == "lo-console"
    # What names the approver is the caller's own credential, handed to the assistant so
    # it can verify it. The container does not send its conclusion, and a claimed
    # principal header has no place on this request at all.
    assert fwd["headers"]["X-Console-Human-Authorization"] == HUMAN
    assert "X-Console-Human-Principal" not in fwd["headers"]
    assert "device" not in fwd["path"]
    # A replayed / already-decided press keeps the assistant's 4xx — a 200 here would hide a broken rail
    status, body, _ = _call(pwa, "POST", "/api/decision", _press("DENY:exec-1"), auth=HUMAN)
    assert (status, body) == (409, {"error": "already_decided"})
    # and a subscription tells the assistant the rail is live
    _subscribe(pwa)
    assert harness.seen[-1]["path"] == "/webhook/webpush/subscribe"
    assert json.loads(harness.seen[-1]["body"])["device"] == "pixel"
    # a subscription carries no person's credential: it is not a decision
    assert "X-Console-Human-Authorization" not in harness.seen[-1]["headers"]


def test_a_forged_principal_header_on_the_phone_request_is_not_forwarded(pwa, harness):
    """The browser's own headers never ride onto the webhook call."""
    status, body, _ = _call(pwa, "POST", "/api/decision", _press(),
                            auth=HUMAN, headers={"X-Console-Human-Principal": "someone-else",
                                                 "X-Console-Webhook-Secret": "guessed"})
    assert status == 200
    (fwd,) = harness.seen
    assert "X-Console-Human-Principal" not in fwd["headers"]
    # the real secret, not the caller's guess: the caller's headers are dropped,
    # not merged
    assert fwd["headers"]["X-Console-Webhook-Secret"] == "test-secret"
    assert fwd["headers"]["X-Console-Human-Authorization"] == HUMAN


def test_a_200_from_the_assistant_that_names_no_outcome_is_not_relayed_as_a_decision(pwa, harness):
    """OK without a verdict is not OK: the assistant's 200 must name an outcome."""
    harness.answers["/webhook/webpush/APPROVE:exec-1"] = (200, {"ok": True})

    status, body, _ = _call(pwa, "POST", "/api/decision", _press(), auth=HUMAN)

    assert status == 502 and body["error"] == "rail_answer_unreadable"
    assert body["retry_allowed"] is False


def test_a_persons_credential_is_never_relayed_over_a_plain_http_hop(pwa, harness, monkeypatch):
    """The webhook base is an operator setting, but the console must not put the
    caller's credential on a wire in the clear, so an unencrypted non-local hop refuses —
    before any socket opens (198.51.100.0/24 is TEST-NET-2 and is never contacted).
    """
    monkeypatch.setattr(pwa.app, "LO_CONSOLE_WEBHOOK_BASE", "http://198.51.100.1:8081")

    status, body, _ = _call(pwa, "POST", "/api/decision", _press(), auth=HUMAN)

    assert status == 503 and body["error"] == "insecure_credential_transport"
    assert body["retry_allowed"] is False
    assert harness.seen == []
    # The human was verified first: the refusal is about the hop, not the login.
    assert len(pwa.native.calls) == 1


@pytest.mark.parametrize("base,allowed", [
    ("https://harness.example.internal", True),
    ("https://192.0.2.31:8081", True),
    ("http://127.0.0.1:8081", True),
    ("http://localhost:8081", True),
    ("http://[::1]:8081", True),
    ("http://harness.example.internal:8081", False),
    ("http://192.0.2.31:8081", False),
    ("ftp://harness.example.internal", False),
    ("https://user@harness.example.internal", False),
    ("", False),
])
def test_only_a_local_or_tls_hop_may_carry_a_credential(pwa, monkeypatch, base, allowed):
    monkeypatch.setattr(pwa.app, "LO_CONSOLE_WEBHOOK_BASE", base)
    assert pwa.app._credential_transport_ok() is allowed


def test_a_redirect_from_the_assistant_is_refused_and_never_followed(pwa, harness):
    """urllib re-sends the original headers on a redirect, so following one would
    hand the shared secret and the operator login to whatever host `Location`
    names. The hop is refused, and the press is reported as unknown."""
    harness.redirect = {"/webhook/webpush/APPROVE:exec-1": "/elsewhere"}

    status, body, _ = _call(pwa, "POST", "/api/decision", _press(), auth=HUMAN)

    assert status == 502 and body["error"] == "rail_redirected"
    assert body["retry_allowed"] is False
    assert [f["path"] for f in harness.seen] == ["/webhook/webpush/APPROVE:exec-1"], \
        "nothing followed the Location header"


def test_the_phone_reads_the_exact_pending_request_from_the_assistant(pwa, harness):
    harness.answers["/webhook/webpush/review/exec-1"] = (
        200, {"request_id": "exec-1", "playbook": "restart-nginx", "decidable": True})

    status, body, _ = _call(pwa, "GET", "/api/legacy-review/exec-1", auth=HUMAN)

    assert status == 200 and body["playbook"] == "restart-nginx"
    (fwd,) = harness.seen
    assert fwd["method"] == "GET" and fwd["path"] == "/webhook/webpush/review/exec-1"
    assert fwd["body"] == b"", "a read asks for nothing"
    assert fwd["headers"]["X-Console-Human-Authorization"] == HUMAN
    assert fwd["headers"]["X-Console-Webhook-Secret"] == "test-secret"


@pytest.mark.parametrize("auth", [None, AGENT_BEARER, "Basic Zml4dHVyZTppbnZhbGlkd"])
def test_an_unverified_phone_cannot_read_the_review(pwa, harness, auth):
    """The review is gated like the decision: it is not a directory of pending
    remediations for anyone who can reach a port."""
    status, body, _ = _call(pwa, "GET", "/api/legacy-review/exec-1", auth=auth)

    assert status == 401 and body["error"] == "human_authentication_required"
    assert harness.seen == [] and len(pwa.native.calls) <= 1


def test_the_assistants_honest_503_is_not_invented_as_an_empty_review(pwa, harness):
    """A review the assistant could not answer stays an error, so no controls appear."""
    harness.answers["/webhook/webpush/review/exec-1"] = (503, {"error": "native_identity_unavailable"})

    status, body, _ = _call(pwa, "GET", "/api/legacy-review/exec-1", auth=HUMAN)

    assert status == 503 and body["error"] == "native_identity_unavailable"


def test_a_review_body_that_is_not_json_is_not_rendered_as_a_request(pwa, harness):
    """An unparseable or oversized answer from the assistant must not become a card."""
    harness.answers["/webhook/webpush/review/exec-1"] = (200, ["not", "an", "object"])

    status, body, _ = _call(pwa, "GET", "/api/legacy-review/exec-1", auth=HUMAN)

    assert status == 200 and body == {}


def test_a_review_path_that_is_not_an_id_stays_on_the_phone(pwa, harness):
    status, _body, _ = _call(pwa, "GET", "/api/legacy-review/../admin", raw=True)

    assert status == 404
    assert harness.seen == []


# ── the hop that never answers: no reply is not a verdict, and not a retry either ─

#: Every route answers with an HTTP status the phone can render, whatever the assistant did.
_LOST_CASES = ["headers-timeout", "body-timeout", "error-body-timeout", "disconnect"]


@pytest.mark.parametrize("mode", _LOST_CASES)
def test_a_lost_the_assistant_answer_leaves_the_phone_an_answer_and_the_press_unretried(lost, mode):
    """The connection dies between the assistant and this container — that is the bug class.

    All three routes must answer with a status the phone can render: urllib's own
    exceptions are not `URLError` (a broken status line and a body that stops are
    `http.client`/`OSError`), so a raise out of the handler would leave the phone a
    dead socket and no JSON, and `retry_allowed: true` on a press would be a guess
    about state this container cannot see.
    """
    _LostHarness.mode = mode

    review = _call(lost, "GET", "/api/legacy-review/exec-1", auth=HUMAN)
    registration = _subscribe(lost)
    decision = _call(lost, "POST", "/api/decision", _press(), auth=HUMAN)

    for status, body, _ in (review, registration, decision):
        assert status in (502, 503), (mode, status, body)
        assert body and "error" in body
    # A review read and a registration are repeatable: they keep their retry.
    assert review[1] == {"error": "rail_unreachable", "retry_allowed": True}
    assert registration[1] == {"error": "harness_unreachable", "retry_allowed": True, "ok": False}
    # A press is not: it was already written to the assistant, so its outcome is unknown
    # and only the review read can say what it decided.
    assert decision[0] == 503 and decision[1]["error"] == "rail_unreachable"
    assert decision[1]["retry_allowed"] is False
    assert "read the review" in decision[1]["detail"]
    # one attempt each: nothing retried an answer that merely went missing
    assert sorted(_LostHarness.hits) == sorted(set(_LostHarness.hits)) == sorted(
        ["/webhook/webpush/APPROVE:exec-1", "/webhook/webpush/subscribe",
         "/webhook/webpush/review/exec-1"])
    assert not (lost.tmp / "data" / "subscriptions.json").exists(), \
        "an unacknowledged registration is never stored"
    assert _call(lost, "GET", "/health")[1]["devices"] == []


@pytest.mark.parametrize("broken", [
    ConnectionResetError("synthetic: reset mid-body"),
    TimeoutError("synthetic: timed out mid-body"),
    http.client.IncompleteRead(b"{"),
])
def test_an_error_answer_whose_body_breaks_is_the_same_failure_as_a_dead_socket(lost, monkeypatch,
                                                                               broken):
    """`err.read` runs inside `except HTTPError`, so no sibling clause can cover it.

    A 500 whose body never lands is not the assistant refusing the press, and is not a
    200 either: the press went out and its answer did not arrive.
    """
    monkeypatch.setattr(lost.app, "RAIL_HTTP", _SeamRail(raises=_error_from_the_assistant(500, broken)))

    status, body, _ = _call(lost, "POST", "/api/decision", _press(), auth=HUMAN)
    assert status == 503 and body["error"] == "rail_unreachable"
    assert body["retry_allowed"] is False and "read the review" in body["detail"]

    status, body, _ = _call(lost, "GET", "/api/legacy-review/exec-1", auth=HUMAN)
    assert (status, body["retry_allowed"]) == (503, True), "a read may be asked again"

    status, body, _ = _subscribe(lost)
    assert (status, body["ok"], body["retry_allowed"]) == (503, False, True)
    assert lost.app.subs.ids() == []


@pytest.mark.parametrize("broken", [
    ConnectionResetError("synthetic: reset mid-body"),
    TimeoutError("synthetic: timed out mid-body"),
    http.client.IncompleteRead(b'{"outcome": "app'),
])
def test_a_200_whose_body_breaks_on_the_way_in_decides_nothing(lost, monkeypatch, broken):
    """Headers said OK, the body never arrived: that is an unread answer, not a verdict."""
    monkeypatch.setattr(lost.app, "RAIL_HTTP", _SeamRail(returns=_BrokenReply(200, broken)))

    status, body, _ = _call(lost, "POST", "/api/decision", _press(), auth=HUMAN)

    assert status == 503 and body["error"] == "rail_unreachable"
    assert body["retry_allowed"] is False


@pytest.mark.parametrize("failure", [
    http.client.BadStatusLine("synthetic: harness sent no status line"),
    http.client.RemoteDisconnected("synthetic: harness hung up"),
    ConnectionResetError("synthetic: reset after the press was written"),
    TimeoutError("synthetic: the answer never came"),
    urllib.error.URLError("synthetic: answer lost after send"),
])
def test_a_press_that_got_no_answer_says_unknown_outcome_not_retry(lost, monkeypatch, failure):
    """`BadStatusLine` is an `http.client` error and not an `OSError`, and would
    escape the handler entirely; so it is caught here with every other failure that
    leaves the press unproven."""
    seam = _SeamRail(raises=failure)
    monkeypatch.setattr(lost.app, "RAIL_HTTP", seam)

    status, body, _ = _call(lost, "POST", "/api/decision", _press(), auth=HUMAN)

    assert status == 503 and body["error"] == "rail_unreachable"
    assert body["retry_allowed"] is False and "read the review" in body["detail"]
    assert "synthetic:" not in json.dumps(body), "raw transport input is not response text"
    assert seam.calls == 1, "a lost answer is never retried against the approval queue"


# ── answers that DID arrive keep crossing unchanged ──────────────────────────

def test_complete_the_assistant_answers_still_cross_unchanged(pwa, harness):
    """The success path must keep working: the failure handling must not eat a good answer."""
    status, body, _ = _call(pwa, "POST", "/api/decision", _press(), auth=HUMAN)
    assert (status, body) == (200, {"ok": True, "outcome": "approved"})
    assert "retry_allowed" not in body, "a verdict is not an unknown outcome"

    harness.answers["/webhook/webpush/APPROVE:exec-1"] = (409, {"error": "already_decided"})
    status, body, _ = _call(pwa, "POST", "/api/decision", _press(), auth=HUMAN)
    assert (status, body) == (409, {"error": "already_decided"}), "the assistant's own refusal, kept"
    assert "retry_allowed" not in body

    # A complete answer that is not a JSON object: the status is the assistant's and
    # crosses, the unreadable body becomes no card rather than a invented one.
    harness.raw["/webhook/webpush/APPROVE:exec-1"] = (409, b"already decided")
    status, body, _ = _call(pwa, "POST", "/api/decision", _press(), auth=HUMAN)
    assert (status, body) == (409, {})

    harness.raw["/webhook/webpush/APPROVE:exec-1"] = (200, b"<html>502 from a proxy</html>")
    status, body, _ = _call(pwa, "POST", "/api/decision", _press(), auth=HUMAN)
    assert status == 502 and body["error"] == "rail_answer_unreadable"
    assert body["retry_allowed"] is False, "an OK nobody can read is not an approval"

    harness.raw["/webhook/webpush/review/exec-1"] = (200, b"not json at all")
    status, body, _ = _call(pwa, "GET", "/api/legacy-review/exec-1", auth=HUMAN)
    assert (status, body) == (200, {}), "no review, so the phone shows no controls"


@pytest.mark.parametrize("failure", [
    http.client.BadStatusLine("synthetic: /v1/me sent no status line"),
    ConnectionResetError("synthetic: the identity hop reset"),
])
def test_an_identity_origin_that_speaks_no_http_could_not_have_checked(pwa, monkeypatch, failure):
    """"Could not check" stays 503 `native_identity_unavailable`, never a dead socket."""
    monkeypatch.setattr(pwa.app, "IDENTITY_OPENER", _SeamRail(raises=failure))

    status, body, _ = _call(pwa, "POST", "/api/decision", _press(), auth=HUMAN)

    assert status == 503 and body["error"] == "native_identity_unavailable"


def test_a_service_job_answer_with_no_status_line_is_an_unknown_outcome(pwa, monkeypatch):
    """MCP may already have decided, so the relay already refuses to retry — a
    `http.client` protocol failure must land in that same answer, not escape."""
    monkeypatch.setattr(pwa.app, "SERVICE_JOBS_BASE", "https://mcp.example.test")
    monkeypatch.setattr(pwa.app, "APPROVAL_HTTP", _SeamRail(
        raises=http.client.BadStatusLine("synthetic: mcp sent no status line")))

    status, body, _ = _call(pwa, "POST", "/api/service-jobs/decision",
                            {"plan_id": "a" * 32, "decision": "approve"}, auth=HUMAN)

    assert status == 503 and body["error"] == "approval_outcome_unknown"
    assert body["retry_allowed"] is False


# ── the remembered sign-in ────────────────────────────────────────────────────
# Once a person has authenticated, the console remembers it instead of asking on
# every press. The container's half is a table in process memory that holds the
# operator's own credential behind a random id, and everything below is about what
# may reach that table, what may read it, and what must never see it (a log line, a
# file, the upstream's cookie jar, or a response body). `APPROVAL_HTTP` is the MCP
# hop, so the recorded `Authorization` per call is the evidence that a remembered
# request carries the RIGHT credential.

PLAN = "0123456789abcdef0123456789abcdef"
COOKIE_NAME = "lo_console_session"


class _GateReply(io.BytesIO):
    """A tool-server answer with a status of its own (urllib's own shape)."""

    def __init__(self, payload: bytes, status: int = 200) -> None:
        super().__init__(payload)
        self.status = status


class _GateRail:
    """MCP's approvals gate as the seam app.py calls, recording every header it gets.

    `answer_for` decides per call kind so one test can have the review accepted and
    the decision refused — the two events that mint and kill a session.
    """

    def __init__(self, status: int = 200, body: dict | None = None):
        self.calls: list[dict] = []
        self.status = status
        self.body = body
        self.raise_with: Exception | None = None

    def answer_for(self, path: str) -> dict:
        if self.body is not None:
            return self.body
        if "/review/" in path:
            return {"plan_id": path.rsplit("/", 1)[-1], "plan": {"service": "purchase-bot",
                    "operation": "pause", "method": "PATCH", "path": "/api/watches/w1",
                    "body": {"enabled": False}}, "requester": "agent:service-job-client",
                    "expires_at": time.time() + 3600, "status": "pending",
                    "delivery": "delivered", "approver": None}
        return {"plan_id": path.rsplit("/", 1)[-1], "decision": "approved",
                "decision_recorded": True}

    def open(self, request, timeout):
        self.calls.append({"method": request.get_method(), "path": request.full_url,
                           "authorization": request.get_header("Authorization"),
                           "cookie": request.get_header("Cookie"),
                           "body": request.data})
        if self.raise_with is not None:
            raise self.raise_with
        return _GateReply(json.dumps(self.answer_for(request.full_url)).encode(), self.status)


def _gate(pwa, monkeypatch, **over) -> _GateRail:
    """Point the service-job relay at a recording gate and hand the gate back."""
    rail = _GateRail(**over)
    monkeypatch.setattr(pwa.app, "SERVICE_JOBS_BASE", "https://mcp.example.test")
    monkeypatch.setattr(pwa.app, "APPROVAL_HTTP", rail)
    return rail


def _review(pwa, auth=HUMAN, headers=None):
    return _call(pwa, "GET", f"/api/service-jobs/review/{PLAN}", auth=auth,
                 headers=headers, raw=True)


def _decision(pwa, auth=None, headers=None):
    return _call(pwa, "POST", "/api/service-jobs/decision",
                 {"plan_id": PLAN, "decision": "approved"}, auth=auth, headers=headers)


def _set_cookie(headers) -> str:
    return headers.get("Set-Cookie", "")


def _issued_id(set_cookie: str) -> str:
    match = re.match(rf"^{COOKIE_NAME}=([0-9a-f]{{64}});", set_cookie)
    assert match, f"no session id in this cookie: {set_cookie!r}"
    return match.group(1)


def _with(session_id: str) -> dict:
    return {"Cookie": f"{COOKIE_NAME}={session_id}"}


def test_an_accepted_review_leaves_a_session_cookie_and_nothing_else(pwa, monkeypatch):
    """The cookie is the browser's only hold on the session: scoped, unreadable, and
    with the 30 days the session lasts. Every attribute is asserted, because the
    ones that are missing are the ones that leak a login."""
    gate = _gate(pwa, monkeypatch)
    status, _body, headers = _review(pwa)
    assert status == 200
    cookie = _set_cookie(headers)
    assert cookie.startswith(f"{COOKIE_NAME}="), cookie
    id_length = len(_issued_id(cookie))
    assert id_length == 64, "32 random bytes, hex: an id short enough to brute is a token, not a pointer"
    for attribute in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/api/service-jobs",
                      "Max-Age=2592000"):
        assert attribute in cookie, f"{attribute} missing from {cookie!r}"
    assert "Max-Age=2592000" in cookie and 30 * 24 * 3600 == 2592000
    # The remembered credential is the operator's, forwarded unchanged, and no cookie
    # of any kind travels upstream: MCP must see a login, never a browser's jar.
    assert gate.calls[0]["authorization"] == HUMAN
    assert gate.calls[0]["cookie"] is None


@pytest.mark.parametrize("kind,auth,status,crossed", [
    ("review", None, 401, 0),      # nothing proved: refused here, the gate never saw it
    ("review", HUMAN, 401, 1),     # the gate refused the login: no session to hand out
    ("review", HUMAN, 409, 1),     # a plan that cannot be reviewed is not a sign-in
    ("review", HUMAN, 503, 1),     # no answer at all is not an answer either
    ("decision", HUMAN, 200, 1),   # a press is not a login; only a review mints a session
])
def test_only_a_review_the_gate_accepted_mints_a_session(pwa, monkeypatch, kind, auth, status,
                                                        crossed):
    gate = _gate(pwa, monkeypatch, status=status)
    if kind == "review":
        got_status, _body, headers = _review(pwa, auth=auth)
    else:
        got_status, _body, headers = _decision(pwa, auth=auth)
    assert got_status == status
    assert _set_cookie(headers) == "", f"a {kind} answered {status} must not mint a session"
    assert pwa.app._review_sessions == {}, "a session was stored even though nothing was minted"
    assert len(gate.calls) == crossed, f"the gate saw {len(gate.calls)} call(s), expected {crossed}"


def test_a_later_request_with_only_the_cookie_is_forwarded_with_the_stored_login(pwa, monkeypatch):
    """The remembered press. The browser sends no Authorization header; MCP receives the
    operator's own and re-verifies it exactly as it would any login."""
    gate = _gate(pwa, monkeypatch)
    status, _body, headers = _review(pwa)
    session_id = _issued_id(_set_cookie(headers))

    decision_status, _body, decision_headers = _decision(pwa, headers=_with(session_id))
    assert decision_status == 200
    assert gate.calls[1]["authorization"] == HUMAN, "the remembered credential was not the stored one"
    assert gate.calls[1]["cookie"] is None, "the browser's cookie crossed to MCP"
    assert gate.calls[1]["body"] == json.dumps({"plan_id": PLAN,
                                               "decision": "approved"}).encode()
    # A decision that rode an existing session must not mint or replace one.
    assert _set_cookie(decision_headers) == ""

    # Neither may a second review: a remembered read refreshes nothing, so one sign-in
    # cannot grow a new id per press and leave the old one live beside it.
    before = len(pwa.app._review_sessions)
    _recheck_status, _body, recheck_headers = _review(pwa, auth=None, headers=_with(session_id))
    assert _recheck_status == 200 and _set_cookie(recheck_headers) == ""
    assert len(pwa.app._review_sessions) == before == 1
    assert gate.calls[-1]["authorization"] == HUMAN


def _code_slice(source: str, name: str) -> str:
    """The lines of one top-level function, docstrings and comments gone.

    Same reasoning as any source-level check: a substring test over a whole file is
    satisfied by PROSE, and this file explains its own security properties in
    docstrings — so `hmac.compare_digest` mentioned in a sentence would bless a lookup
    that stopped using it. A check that can be met by documentation is not a check.
    """
    lines = source.splitlines()
    try:
        start = next(i for i, line in enumerate(lines)
                     if line.startswith(f"def {name}(") or line.lstrip().startswith(f"def {name}("))
    except StopIteration:
        return ""
    body = [lines[start]]
    for line in lines[start + 1:]:
        if line.strip() and not line.startswith((" ", "\t")):
            break
        body.append(line)
    text = "\n".join(body)
    kept, in_doc = [], False
    for line in text.splitlines():
        quotes = line.count('"""') + line.count("'''")
        if in_doc:
            if quotes:
                in_doc = False
            continue
        if quotes % 2:
            in_doc = True
            continue
        if line.strip().startswith("#"):
            continue
        kept.append(line)
    return "\n".join(kept)


def test_ids_are_compared_in_constant_time_and_the_table_never_hits_disk():
    """A source-level pin for the two properties a behavioural test cannot see.

    `hmac.compare_digest` is required, and "in memory only" is a property of what
    the file does NOT contain: a serialising table would behave identically in every
    test above until someone backed up /data. So both are read out of the shipped
    source — of the CODE, not of the sentences around it — and a change that drops
    either fails here.

    The remembered login has a second store beside it: the operator inbox's SQLite
    file, which is deliberately persistent, documented and backed up, and holds no
    credential. The no-persistence ban therefore sits where the remembered login
    lives (the three functions that hold `_review_sessions`), and app.py keeps the
    separate pin that it opens no database of its own. The rule is narrower than a
    module-wide word ban but not weaker: a fourth function touching the table fails
    here too.
    """
    source = open(os.path.join(CONSOLE_DIR, "app.py"), encoding="utf-8").read()
    recalled = _code_slice(source, "_recall_credential")
    assert recalled, "_recall_credential is gone: nothing looks a session up anymore"
    assert "hmac.compare_digest(" in recalled, \
        "the session lookup no longer compares ids in constant time"
    assert "_review_sessions" in recalled
    # The table may be mirrored to ONE file, and only when its directory is a memory
    # filesystem. So the mirror is pinned too: it must ask `_session_store` (which asks
    # `_memory_backed`), create the file 0600, and be the only function that writes a
    # file for the session table.
    mirror = _code_slice(source, "_mirror_sessions")
    store = _code_slice(source, "_session_store")
    assert "_session_store()" in mirror and "0o600" in mirror, mirror
    # `_session_store` asks `_session_store_problem`, which is where the memory check now sits
    # beside the reasons a directory is refused.
    problem = _code_slice(source, "_session_store_problem")
    assert "_session_store_problem(" in store, store
    assert "_memory_backed(" in problem and "os.access(" in problem, problem
    assert "/data" not in mirror and "/data" not in store
    session_code = "\n".join(_code_slice(source, name) for name in (
        "_remember_credential", "_forget_credential", "_recall_credential"))
    for forbidden in ("pickle", "shelve", "dbm", "sqlite3", "redis", "write_text"):
        assert forbidden not in session_code, \
            f"the remembered session grew a way to persist itself: {forbidden}"
    # …and app.py opens no store of its own: the inbox record is inbox.py's.
    assert not re.search(r"^\s*(?:import|from)\s+sqlite3", source, re.M), \
        "app.py imports sqlite3 directly; the inbox record belongs in inbox.py"
    assert "sqlite3.connect" not in source
    for forbidden in ("pickle", "shelve", "dbm", "redis"):
        assert forbidden not in source, f"app.py grew a way to persist state: {forbidden}"
    # the credential is written to one place only: this table
    writes = [line.strip() for line in source.splitlines()
              if re.search(r"_review_sessions\s*(\[|=)", line) and "pop" not in line]
    # Two writes and no more: a sign-in stores a verified credential, and a device in use has
    # its expiry moved forward. The second re-stores the credential the table already holds
    # (``held[0]``) and can never introduce one.
    assert writes == [
        "_review_sessions[session_id] = (authorization, now + REVIEW_SESSION_TTL_S)",
        "_review_sessions[session_id] = (held[0], now + REVIEW_SESSION_TTL_S)"], writes
    slide = _code_slice(source, "_slide_session")
    assert "held = _review_sessions.get(session_id)" in slide and "authorization" not in slide
    # …and nothing logs it
    assert re.search(r"def log_message\(self[^\n]*\n\s*pass", source), \
        "the request log is no longer silenced, and a Cookie header is one log line from disk"


@pytest.mark.parametrize("where", ["review", "decision"])
def test_a_remembered_credential_reaches_no_log_and_no_file(pwa, monkeypatch, capsys, where):
    """Nothing a person typed may outlive the process in a log line or on the volume.

    `where` matters: the review is where the credential arrives and the decision is
    where the container replays it, and a leak is only proven absent on both legs.
    """
    _gate(pwa, monkeypatch)             # points the relay at a recording gate
    status, _body, headers = _review(pwa)
    session_id = _issued_id(_set_cookie(headers))
    if where == "review":
        assert status == 200
    else:
        assert _decision(pwa, headers=_with(session_id))[0] == 200
    captured = capsys.readouterr()
    for text in (captured.out, captured.err):
        assert HUMAN not in text
        assert session_id not in text, "the session id appeared on stdout/stderr"
    for path in sorted(pwa.tmp.rglob("*")):
        if path.is_file():
            content = path.read_bytes()
            assert HUMAN.encode() not in content, f"the login was written to {path.name}"
            assert session_id.encode() not in content, f"the session id was written to {path.name}"
    # The state is process memory, and it is the ONLY holder: prove the table is
    # non-empty while asserting nothing above could have found the value on disk.
    assert pwa.app._review_sessions, "the credential is nowhere, so what was forwarded?"
    assert pwa.app._review_sessions[session_id][0] == HUMAN


def test_a_401_from_the_gate_ends_the_remembered_session(pwa, monkeypatch):
    """A changed or revoked password is the case this exists for: the session goes, the
    cookie is cleared, and the refused credential is not replayed on the next press."""
    gate = _gate(pwa, monkeypatch)
    session_id = _issued_id(_set_cookie(_review(pwa)[2]))

    gate.status = 401
    gate.body = {"error": "human_authentication_required"}
    status, body, headers = _decision(pwa, headers=_with(session_id))
    assert status == 401 and body == {"error": "human_authentication_required"}
    cookie = _set_cookie(headers)
    assert f"{COOKIE_NAME}=" in cookie and "Max-Age=0" in cookie, cookie
    assert "HttpOnly" in cookie and "Secure" in cookie and "Path=/api/service-jobs" in cookie
    assert pwa.app._review_sessions == {}

    before = len(gate.calls)
    assert _decision(pwa, headers=_with(session_id))[0] == 401
    assert len(gate.calls) == before, "a dropped session still forwarded something"


def test_logout_deletes_the_session_and_clears_the_cookie(pwa, monkeypatch):
    gate = _gate(pwa, monkeypatch)
    session_id = _issued_id(_set_cookie(_review(pwa)[2]))
    before = len(gate.calls)

    status, body, headers = _call(pwa, "POST", "/api/service-jobs/logout", {},
                                  headers=_with(session_id))
    assert status == 200 and body == {"ok": True, "signed_in": False}
    assert "Max-Age=0" in _set_cookie(headers), _set_cookie(headers)
    assert pwa.app._review_sessions == {}
    assert _decision(pwa, headers=_with(session_id))[0] == 401
    assert len(gate.calls) == before, "logout must not reach the tool server at all"


def test_logout_without_a_session_is_still_a_clear_answer(pwa, monkeypatch):
    """An anonymous caller cannot learn anything here and cannot hurt anything: the
    only session it could delete is its own, which it does not have."""
    _gate(pwa, monkeypatch)
    status, body, headers = _call(pwa, "POST", "/api/service-jobs/logout", {})
    assert status == 200 and body == {"ok": True, "signed_in": False}
    assert "Max-Age=0" in _set_cookie(headers)


@pytest.mark.parametrize("cookie", [None, "lo_console_session=", "lo_console_session=zzzz",
                                    "other=1", 'lo_console_session="' + "0" * 63 + '"',
                                    "lo_console_session=" + "0" * 63,
                                    "lo_console_session=" + "0" * 64])
def test_the_session_route_says_only_whether_the_browser_is_signed_in(pwa, monkeypatch, cookie):
    """No identity, no username, no credential, no expiry — and an unknown, malformed or
    expired id is the same `false` as no cookie at all."""
    _gate(pwa, monkeypatch)
    headers = {"Cookie": cookie} if cookie else None
    status, body, response = _call(pwa, "GET", "/api/service-jobs/session", headers=headers)
    assert status == 200
    assert body == {"signed_in": False}, f"{cookie!r} was more informative than that"
    assert list(body) == ["signed_in"]
    assert _set_cookie(response) == "", "a status read must not mint or clear a session"

    session_id = _issued_id(_set_cookie(_review(pwa)[2]))
    status, signed, response = _call(pwa, "GET", "/api/service-jobs/session",
                                     headers=_with(session_id))
    assert (status, signed) == (200, {"signed_in": True})
    assert _set_cookie(response) == ""
    assert HUMAN not in json.dumps(signed)


def test_the_session_table_holds_eight_and_drops_the_oldest(pwa, monkeypatch):
    """Bounded on purpose: this is a handful of the operator's devices, and an
    unbounded table is a slow leak of one person's login inside a long-lived process."""
    gate = _gate(pwa, monkeypatch)
    issued = []
    for index in range(pwa.app.REVIEW_SESSION_MAX + 1):
        credential = "Basic %s" % ("%064x" % (index + 1))
        issued.append(_issued_id(_set_cookie(_review(pwa, auth=credential)[2])))
    assert len(pwa.app._review_sessions) == pwa.app.REVIEW_SESSION_MAX == 8
    assert issued[0] not in pwa.app._review_sessions, "the oldest session survived"
    assert issued[-1] in pwa.app._review_sessions

    before = len(gate.calls)
    assert _decision(pwa, headers=_with(issued[0]))[0] == 401
    assert len(gate.calls) == before, "an evicted session must forward nothing"
    assert _decision(pwa, headers=_with(issued[-1]))[0] == 200
    assert gate.calls[-1]["authorization"] == "Basic %s" % (
        "%064x" % (pwa.app.REVIEW_SESSION_MAX + 1))


def test_a_new_process_remembers_no_session(pwa, monkeypatch, tmp_path):
    """In memory only, so a container restart logs the phone out. The operator signs in
    once more; nobody who held the old cookie gets the old credential back."""
    first_gate = _gate(pwa, monkeypatch)
    session_id = _issued_id(_set_cookie(_review(pwa)[2]))
    assert _decision(pwa, headers=_with(session_id))[0] == 200

    restarted = _load_app(monkeypatch, tmp_path, _FakeWebPush())   # a fresh boot, same /data
    assert restarted._review_sessions == {}, "sessions survived into a new process"
    second_gate = _GateRail()
    monkeypatch.setattr(restarted, "SERVICE_JOBS_BASE", "https://mcp.example.test")
    monkeypatch.setattr(restarted, "APPROVAL_HTTP", second_gate)
    srv = _serve(restarted.Handler)
    try:
        status, _body, headers = _call(types.SimpleNamespace(port=srv.server_address[1]),
                                       "GET", f"/api/service-jobs/review/{PLAN}",
                                       headers=_with(session_id), raw=True)
        assert status == 401
        assert second_gate.calls == [], "a boot with no sessions forwarded a stranger's cookie"
        assert "Max-Age=0" in _set_cookie(headers), "the phone was left holding a dead cookie"
    finally:
        srv.shutdown()
        srv.server_close()
    assert first_gate.calls, "the first boot never saw a credential at all"


def test_a_header_and_a_cookie_use_the_header_and_replace_the_session(pwa, monkeypatch):
    """Re-signing in is one session, not two: the header wins, the old id is gone."""
    gate = _gate(pwa, monkeypatch)
    old_id = _issued_id(_set_cookie(_review(pwa)[2]))

    fresh = "Basic " + "Zm9yZ290LW93bmVyOm5ldy1wYXNzd29yZA=="
    status, _body, headers = _review(pwa, auth=fresh, headers=_with(old_id))
    assert status == 200
    new_id = _issued_id(_set_cookie(headers))
    assert new_id != old_id
    assert pwa.app._review_sessions[new_id][0] == fresh
    assert old_id not in pwa.app._review_sessions

    before = len(gate.calls)
    assert _decision(pwa, headers=_with(old_id))[0] == 401
    assert len(gate.calls) == before, "the replaced session could still be used"
    assert _decision(pwa, headers=_with(new_id))[0] == 200
    assert gate.calls[-1]["authorization"] == fresh


def test_a_second_authorization_header_is_refused_even_behind_a_session(pwa, monkeypatch):
    """Ambiguity is never resolved in favour of the caller, with or without a session.

    Two `Authorization` lines, with a live session cookie behind them: the container
    must refuse the pair rather than choose, and must forward nothing to the gate.
    """
    gate = _gate(pwa, monkeypatch)
    session_id = _issued_id(_set_cookie(_review(pwa)[2]))
    before = len(gate.calls)
    payload = json.dumps({"plan_id": PLAN, "decision": "approved"}).encode()
    conn = http.client.HTTPConnection("127.0.0.1", pwa.port, timeout=5)
    conn.putrequest("POST", "/api/service-jobs/decision")
    conn.putheader("Content-Type", "application/json")
    conn.putheader("Content-Length", str(len(payload)))
    conn.putheader("Authorization", HUMAN)
    conn.putheader("Authorization", AGENT_BEARER)
    conn.putheader("Cookie", f"{COOKIE_NAME}={session_id}")
    conn.endheaders(payload)
    response = conn.getresponse()
    body = json.loads(response.read() or b"{}")
    conn.close()

    assert (response.status, body) == (401, {"error": "human_authentication_required"})
    assert len(gate.calls) == before, "a request holding two credentials was forwarded anyway"
    # the session it tried to spend is untouched, and still works when asked for honestly
    assert _decision(pwa, headers=_with(session_id))[0] == 200


def test_a_remembered_session_opens_nothing_on_the_legacy_rail(pwa, monkeypatch):
    """The session belongs to /api/service-jobs only. The assistant's legacy review and
    decision still demand the header in the request that uses them."""
    gate = _gate(pwa, monkeypatch)
    session_id = _issued_id(_set_cookie(_review(pwa)[2]))

    status, body, _headers = _call(pwa, "GET", "/api/legacy-review/exec-1",
                                   headers=_with(session_id))
    assert status == 401 and body == {"error": "human_authentication_required"}
    status, body, _headers = _call(pwa, "POST", "/api/decision", _press(),
                                   headers=_with(session_id))
    assert status == 401 and body == {"error": "human_authentication_required"}
    assert len(gate.calls) == 1, "the legacy rail forwarded a remembered credential"


def test_an_expired_session_is_refused_and_forgotten(pwa, monkeypatch):
    """The cookie outlives the table entry if the clock moves: an id whose expiry has
    passed is gone, not renewed, and forwards nothing."""
    gate = _gate(pwa, monkeypatch)
    session_id = _issued_id(_set_cookie(_review(pwa)[2]))
    credential, _expiry = pwa.app._review_sessions[session_id]
    pwa.app._review_sessions[session_id] = (credential, pwa.app.time.monotonic() - 1)

    before = len(gate.calls)
    status, _body, headers = _decision(pwa, headers=_with(session_id))
    assert status == 401
    assert len(gate.calls) == before
    assert "Max-Age=0" in _set_cookie(headers)
    assert session_id not in pwa.app._review_sessions


# ── /api/canary and the canary script that drives it ───────────────────────────

def test_canary_route_pushes_to_every_device_and_reports_each_failure(pwa):
    assert _call(pwa, "POST", "/api/canary")[:2] == (200, {"sent": [], "failed": []})
    _subscribe(pwa)
    _subscribe(pwa, device="tablet", endpoint="https://push.example/send/tablet")
    status, body, _ = _call(pwa, "POST", "/api/canary")
    assert (status, body) == (200, {"sent": ["pixel", "tablet"], "failed": []})
    assert {c["endpoint"] for c in pwa.fake.calls} == {SUB["endpoint"], "https://push.example/send/tablet"}
    assert json.loads(pwa.fake.calls[0]["plaintext"]) == {"tag": "canary", "title": "local-observe Console", "body": ["Canary OK"]}
    pwa.fake.raise_with = RuntimeError("boom")
    status, body, _ = _call(pwa, "POST", "/api/canary")
    assert (status, body) == (502, {"sent": [], "failed": ["pixel: RuntimeError", "tablet: RuntimeError"]})


def _load_canary(monkeypatch, base):
    monkeypatch.setenv("LO_CONSOLE_BASE", base)
    return _load(monkeypatch, "lo_console_canary_under_test", "canary.py")


def test_canary_script_is_red_with_nothing_to_canary_and_green_after_a_delivered_push(monkeypatch, pwa, capsys):
    canary = _load_canary(monkeypatch, pwa.base)
    assert canary.main() == 1
    assert "CANARY FAIL: no devices subscribed" in capsys.readouterr().out
    _subscribe(pwa)
    assert canary.main() == 0
    assert "CANARY OK: 1 device(s) received an E2E-encrypted test push (['pixel'])" in capsys.readouterr().out
    # A failed push: /api/canary answers 502, and the shipped canary lets urlopen's HTTPError
    # propagate — the timer still gets a non-zero exit (a traceback), which is what alerts
    # someone. Its own "CANARY FAIL: push delivery failed" branch is unreachable as written;
    # what matters here is that a failed delivery can never be a green run.
    pwa.fake.raise_with = RuntimeError("boom")
    with pytest.raises(urllib.error.HTTPError) as e:
        canary.main()
    assert e.value.code == 502
    assert json.loads(e.value.read()) == {"sent": [], "failed": ["pixel: RuntimeError"]}


def test_canary_script_does_not_pass_when_the_container_is_down(monkeypatch):
    """Failure path: a dead backend must surface as a non-zero timer run, not a quiet exit."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead_port = s.getsockname()[1]
    canary = _load_canary(monkeypatch, "http://127.0.0.1:%d" % dead_port)
    with pytest.raises(urllib.error.URLError):
        canary.main()


# ── remembered sign-ins across a restart ───────────────────────────────────────

def _session_app(pwa, monkeypatch, tmp_path, *, memory_backed=True):
    """Point the loaded app's session mirror at a temp file and declare its filesystem."""
    target = tmp_path / "run" / "sessions.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(pwa.app, "SESSION_FILE", str(target))
    monkeypatch.setattr(pwa.app, "_memory_backed", lambda _directory: memory_backed)
    pwa.app._review_sessions.clear()
    return target


def test_a_remembered_sign_in_survives_a_restart_through_the_memory_file(pwa, monkeypatch, tmp_path):
    target = _session_app(pwa, monkeypatch, tmp_path)
    session_id = pwa.app._remember_credential(HUMAN)
    assert target.exists(), "nothing was mirrored although the directory is memory-backed"
    assert json.loads(target.read_text(encoding="utf-8"))[session_id][0] == HUMAN
    pwa.app._review_sessions.clear()                      # the process "restarts"
    assert pwa.app._restore_sessions() == 1
    assert pwa.app._recall_credential(session_id) == HUMAN
    pwa.app._forget_credential(session_id)                # sign out reaches the file too
    assert json.loads(target.read_text(encoding="utf-8")) == {}


def test_the_sign_in_file_is_never_written_outside_a_memory_filesystem(pwa, monkeypatch, tmp_path):
    target = _session_app(pwa, monkeypatch, tmp_path, memory_backed=False)
    session_id = pwa.app._remember_credential(HUMAN)
    assert pwa.app._recall_credential(session_id) == HUMAN, "the sign-in must still work in memory"
    assert not target.exists() and not list(target.parent.iterdir()), \
        "a login was written to a directory that is not memory-backed"
    assert pwa.app._restore_sessions() == 0


def test_an_expired_or_malformed_stored_sign_in_is_not_restored(pwa, monkeypatch, tmp_path):
    target = _session_app(pwa, monkeypatch, tmp_path)
    live, old = "a" * 64, "b" * 64
    target.write_text(json.dumps({live: [HUMAN, time.time() + 600], old: [HUMAN, time.time() - 5],
                                  "not-an-id": [HUMAN, time.time() + 600], "c" * 64: "garbage"}),
                      encoding="utf-8")
    assert pwa.app._restore_sessions() == 1
    assert pwa.app._recall_credential(live) == HUMAN
    assert pwa.app._recall_credential(old) is None


def test_with_no_session_file_configured_nothing_is_mirrored(pwa, monkeypatch, tmp_path):
    monkeypatch.setattr(pwa.app, "SESSION_FILE", "")
    monkeypatch.setattr(pwa.app, "_memory_backed", lambda _directory: True)
    pwa.app._review_sessions.clear()
    pwa.app._remember_credential(HUMAN)
    assert pwa.app._session_store() is None and not list(tmp_path.rglob("sessions.json"))


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits do not exist on Windows")
def test_the_sign_in_file_is_created_owner_only(pwa, monkeypatch, tmp_path):
    target = _session_app(pwa, monkeypatch, tmp_path)
    pwa.app._remember_credential(HUMAN)
    assert (target.stat().st_mode & 0o777) == 0o600
