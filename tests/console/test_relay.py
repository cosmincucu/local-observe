"""Tests for ``relay.py`` — the console's one door to the agent harness.

The relay runs inside the harness's network namespace and forwards exactly three operations to its
API: submit one run, read that run, and answer `/health`. Everything else has to be refused
HERE, whatever the harness API would have said, because its key can dispatch terminal-capable
work. These tests load the SHIPPED file and run it against a fake upstream on loopback, so each
refusal is proved against the real handler rather than against a copy of its rules.

The fake upstream records the headers it receives: that is how "the harness key is sent upstream and
never returned" and "the console's token is never forwarded as the harness key" are pinned.

Nothing here needs a host, a harness or Docker: the relay and the fake upstream are plain loopback
servers in this process. `RELAY_EXIT_AFTER_DOWN_S=0` keeps the watchdog out of the tests.
"""

from __future__ import annotations

import http.client
import importlib.util
import io
import json
import os
import re
import socket
import threading

import pytest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RELAY = os.path.join(REPO, "local_observe", "console", "relay.py")
# Fixture values, not credentials: assembled so that no key-shaped literal sits in the file.
APP_TOKEN = "-".join(["fixture", "app", "side"] + ["0123456789"] * 3)   # gitleaks:allow
AGENT_KEY = "-".join(["fixture", "harness", "side"] + ["9876543210"] * 3)   # gitleaks:allow
RUN_ID = "run_" + "a" * 32
#: What /health adds since the two switched routes, off unless set, and who masks.
SWITCHES_OFF = {"events": False, "steer": False, "redactor": "relay"}


def _load(monkeypatch, upstream: str):
    """The shipped relay, imported against one upstream URL (its constant is read at import)."""
    monkeypatch.setenv("RELAY_AGENT_UPSTREAM", upstream)
    monkeypatch.setenv("RELAY_BIND", "127.0.0.1")
    monkeypatch.setenv("RELAY_PORT", "0")
    monkeypatch.setenv("RELAY_EXIT_AFTER_DOWN_S", "0")
    spec = importlib.util.spec_from_file_location("console_chat_relay", RELAY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.Relay.relay_token = APP_TOKEN
    module.Relay.agent_key = AGENT_KEY
    return module


class FakeHarness:
    """The harness API, as far as the relay may use it. Records every call."""

    def __init__(self) -> None:
        self.calls: list = []
        self.runs: dict = {}


def _handler(harness: FakeHarness):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            return

        def _reply(self, status: int, obj: dict, extra: dict | None = None) -> None:
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for name, value in (extra or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def _record(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            harness.calls.append((self.command, self.path, dict(self.headers), body))
            return body

        def do_GET(self):  # noqa: N802
            self._record()
            if self.path == "/health":
                return self._reply(200, {"status": "ok"})
            if self.path.startswith("/v1/runs/"):
                run_id = self.path.rsplit("/", 1)[-1]
                if run_id not in harness.runs:
                    return self._reply(404, {"error": "unknown_run"})
                return self._reply(200, harness.runs[run_id])
            return self._reply(418, {"error": "the relay should never ask for this"})

        def do_POST(self):  # noqa: N802
            body = self._record()
            if self.path == "/v1/runs/" + RUN_ID + "/approval":
                return self._reply(200, dict(json.loads(body), resolved=1, run_id=RUN_ID))
            if self.path == "/v1/runs/" + RUN_ID + "/stop":
                return self._reply(200, {"run_id": RUN_ID, "status": "stopping"})
            if self.path != "/v1/runs":
                return self._reply(418, {"error": "the relay should never ask for this"})
            sent = json.loads(body or b"{}")
            run_id = RUN_ID
            replayed = run_id in harness.runs
            harness.runs[run_id] = {"run_id": run_id, "status": "completed",
                                   "session_id": run_id, "output": "the answer"}
            self._reply(202, {"run_id": run_id, "status": "started", "replayed": replayed},
                        {"Idempotency-Replayed": "true"} if replayed else None)
            harness.last_input = sent

    return Handler


class Upstream:
    def __init__(self) -> None:
        self.harness = FakeHarness()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(self.harness))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return "http://127.0.0.1:%d" % self.port

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def relay(monkeypatch):
    upstream = Upstream()
    module = _load(monkeypatch, upstream.url)
    server = ThreadingHTTPServer(("127.0.0.1", 0), module.Relay)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ns = type("RelayFixture", (), {})()
    ns.module = module
    ns.harness = upstream.harness
    ns.port = server.server_address[1]
    yield ns
    server.shutdown()
    server.server_close()
    upstream.stop()


def call(ns, method: str, path: str, body=None, token: str | None = APP_TOKEN,
         headers: dict | None = None):
    """One request over a fresh connection, returning (status, body bytes, headers)."""
    sent = dict(headers or {})
    if token is not None:
        sent["Authorization"] = "Bearer " + token
    payload = None if body is None else json.dumps(body).encode()
    if payload is not None:
        sent["Content-Type"] = "application/json"
    conn = http.client.HTTPConnection("127.0.0.1", ns.port, timeout=10)
    try:
        conn.request(method, path, body=payload, headers=sent)
        response = conn.getresponse()
        return response.status, response.read(), dict(response.getheaders())
    finally:
        conn.close()


# ── the three routes that exist ───────────────────────────────────────────────

def test_the_three_routes_forward_to_the_harness(relay):
    # /health needs no token and forwards one read.
    status, body, _ = call(relay, "GET", "/health", token=None)
    assert status == 200 and json.loads(body) == {"relay": "ok", "assistant": "ok", **SWITCHES_OFF}
    assert relay.harness.calls[-1][:2] == ("GET", "/health")

    # Submitting a run forwards the console's idempotency key and the harness's own key.
    status, body, _ = call(relay, "POST", "/v1/runs", {"input": "hello"},
                           headers={"Idempotency-Key": "chat-msg_0123456789abcdef-1"})
    assert status == 202
    assert json.loads(body)["run_id"] == RUN_ID
    method, path, headers, sent = relay.harness.calls[-1]
    assert (method, path) == ("POST", "/v1/runs")
    assert headers["Idempotency-Key"] == "chat-msg_0123456789abcdef-1"
    assert headers["Authorization"] == "Bearer " + AGENT_KEY
    assert json.loads(sent) == {"input": "hello"}

    # Reading that run forwards the status verbatim.
    status, body, _ = call(relay, "GET", "/v1/runs/" + RUN_ID)
    assert status == 200
    assert json.loads(body)["status"] == "completed"
    assert relay.harness.calls[-1][:2] == ("GET", "/v1/runs/" + RUN_ID)


def test_a_replay_marker_from_the_harness_is_passed_through(relay):
    headers = {"Idempotency-Key": "chat-msg_0123456789abcdef-1"}
    assert call(relay, "POST", "/v1/runs", {"input": "hello"}, headers=headers)[0] == 202
    status, body, returned = call(relay, "POST", "/v1/runs", {"input": "hello"},
                                  headers=headers)
    assert status == 202
    assert returned.get("Idempotency-Replayed") == "true"
    assert json.loads(body)["replayed"] is True


def test_a_session_id_is_forwarded_so_the_harness_keeps_the_thread(relay):
    status, _, _ = call(relay, "POST", "/v1/runs",
                        {"input": "and then?", "session_id": RUN_ID},
                        headers={"Idempotency-Key": "chat-msg_0123456789abcdef-2"})
    assert status == 202
    _, _, headers, sent = relay.harness.calls[-1]
    assert json.loads(sent) == {"input": "and then?", "session_id": RUN_ID}
    assert headers["X-Hermes-Session-Id"] == RUN_ID


def test_an_approval_answer_and_a_stop_are_forwarded_and_nothing_wider(relay):
    """The assistant's approval requests are answered from the Chat tab, and a run can be stopped
    from there. One of the harness's four answers for one named request; no fields on a stop;
    nothing else about a run."""
    request_id = "ad98840c9cd045f88b0275f4fd18286f"
    path = "/v1/runs/" + RUN_ID + "/approval"
    status, body, _ = call(relay, "POST", path, {"choice": "once", "request_id": request_id,
                                                 "execution_generation": 1})
    assert status == 200 and json.loads(body)["resolved"] == 1
    method, sent_path, headers, sent = relay.harness.calls[-1]
    assert (method, sent_path) == ("POST", path)
    assert headers["Authorization"] == "Bearer " + AGENT_KEY
    assert json.loads(sent) == {"choice": "once", "request_id": request_id,
                                "execution_generation": 1}
    for offered in ("deny", "session", "always"):
        assert call(relay, "POST", path, {"choice": offered, "request_id": request_id})[0] == 200
        assert json.loads(relay.harness.calls[-1][3])["choice"] == offered

    before = len(relay.harness.calls)
    for refused, error in (
            ({"choice": "everything", "request_id": request_id}, "invalid_choice"),
            ({"choice": ["once"], "request_id": request_id}, "invalid_choice"),
            ({"choice": "once"}, "invalid_request_id"),
            ({"choice": "once", "request_id": "x"}, "invalid_request_id"),
            ({"choice": "once", "request_id": request_id, "execution_generation": "1"},
             "invalid_generation"),
            ({"choice": "once", "request_id": request_id, "execution_generation": True},
             "invalid_generation"),
            ({"choice": "once", "request_id": request_id, "all": True}, "invalid_fields"),
            ({"choice": "once", "request_id": request_id, "resolve_all": True},
             "invalid_fields")):
        status, body, _ = call(relay, "POST", path, refused)
        assert status == 400 and json.loads(body)["error"] == error, (refused, status, body)
    assert call(relay, "POST", path, {"choice": "once", "request_id": request_id},
                token=None)[0] == 401
    assert call(relay, "POST", "/v1/runs/not-a-run/approval",
                {"choice": "once", "request_id": request_id})[0] == 404
    assert call(relay, "POST", "/v1/runs/" + RUN_ID + "/steer", {"input": "x"})[0] == 404
    stop = "/v1/runs/" + RUN_ID + "/stop"
    status, body, _ = call(relay, "POST", stop, {"reason": "x"})
    assert status == 400 and json.loads(body)["error"] == "invalid_fields"
    assert call(relay, "POST", stop, {}, token=None)[0] == 401
    assert len(relay.harness.calls) == before, "a refused request must not reach the harness API"

    status, body, _ = call(relay, "POST", stop, {})
    assert status == 200 and json.loads(body)["status"] == "stopping"
    assert relay.harness.calls[-1][:2] == ("POST", stop)
    assert json.loads(relay.harness.calls[-1][3]) == {}


def test_images_ride_a_message_as_the_parts_the_harness_takes(relay):
    """A message with images is one user message made of a text part and image parts;
    a message without them is the plain string."""
    png = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNgAAACAAAB4iG8MwAAAABJRU5ErkJggg=="
    status, _, _ = call(relay, "POST", "/v1/runs", {"input": "what is this?", "images": [png]},
                        headers={"Idempotency-Key": "chat-msg_0123456789abcdef-7"})
    assert status == 202
    sent = json.loads(relay.harness.calls[-1][3])
    assert sent == {"input": [{"role": "user", "content": [
        {"type": "text", "text": "what is this?"},
        {"type": "image_url", "image_url": {"url": png}}]}]}
    before = len(relay.harness.calls)
    for refused in ([png] * 5, ["https://example.test/a.png"], ["data:image/svg+xml;base64,AAAA"],
                    ["data:text/html;base64,AAAA"], [png + "\n<script>"], png, [42]):
        status, body, _ = call(relay, "POST", "/v1/runs", {"input": "x", "images": refused},
                               headers={"Idempotency-Key": "chat-msg_0123456789abcdef-8"})
        assert status == 400 and json.loads(body)["error"] == "invalid_images", (refused, status)
    assert len(relay.harness.calls) == before, "a refused request must not reach the harness API"
    # Without images the plain body limit applies.
    status, body, _ = call(relay, "POST", "/v1/runs", {"input": "x", "session_id": "s" * 250_000},
                           headers={"Idempotency-Key": "chat-msg_0123456789abcdef-9"})
    assert status == 413


# ── everything else is refused here, not by the agent harness ──────────────────

def test_every_other_route_is_refused_with_a_valid_token_and_never_reaches_the_harness(relay):
    before = len(relay.harness.calls)
    for path in ("/v1/sessions", "/v1/runs/" + RUN_ID + "/stop", "/healthz",
                 "/v1/runs/not-a-run-id", "/v1/skills", "/"):
        status, body, _ = call(relay, "GET", path)
        assert status == 404, (path, status)
        assert json.loads(body)["error"] == "not_found"
    for method in ("PUT", "PATCH", "DELETE"):
        status, body, _ = call(relay, method, "/v1/runs")
        assert status == 405, (method, status)
        assert json.loads(body)["error"] == "method_not_allowed"
    assert len(relay.harness.calls) == before, "a refused request must not reach the harness API"


def test_nothing_is_accepted_without_the_app_token(relay):
    before = len(relay.harness.calls)
    for method, path in (("GET", "/v1/runs/" + RUN_ID), ("POST", "/v1/runs"),
                         ("PUT", "/v1/runs"), ("DELETE", "/v1/runs")):
        status, body, _ = call(relay, method, path, token=None)
        assert status == 401, (method, status)
        assert json.loads(body)["error"] == "unauthorised"
        # A wrong token is refused exactly as a missing one.
        assert call(relay, method, path, token=APP_TOKEN + "-wrong")[0] == 401
    assert len(relay.harness.calls) == before


def test_agent_key_is_sent_upstream_and_never_returned(relay):
    status, body, headers = call(relay, "POST", "/v1/runs", {"input": "hello"},
                                 headers={"Idempotency-Key": "chat-msg_0123456789abcdef-1"})
    assert status == 202
    assert AGENT_KEY.encode() not in body
    assert all(AGENT_KEY not in str(value) for value in headers.values())
    assert APP_TOKEN.encode() not in body
    assert relay.harness.calls[-1][2]["Authorization"] == "Bearer " + AGENT_KEY


def test_the_token_comparison_is_constant_time_and_not_a_plain_equality():
    """The refusal must not be a shortcut for an attacker: compare_digest, not ``==``."""
    with open(RELAY, encoding="utf-8") as handle:
        source = handle.read()
    assert "hmac.compare_digest" in source, \
        "the relay token must be compared with hmac.compare_digest"
    assert not re.search(r"relay_token\b\s*==|==\s*self\.relay_token", source), \
        "a plain equality on the relay token is a timing oracle"
    assert "agent_key = " in source


# ── bodies the relay refuses before the harness is asked ───────────────────────

def test_a_bad_submission_is_refused_before_the_upstream_is_called(relay):
    before = len(relay.harness.calls)
    key = {"Idempotency-Key": "chat-msg_0123456789abcdef-1"}
    cases = [
        ("no idempotency key", {"input": "hello"}, {}, "idempotency_key_required"),
        ("a short key", {"input": "hello"}, {"Idempotency-Key": "short"}, "idempotency_key_required"),
        ("a key with a space", {"input": "hello"},
         {"Idempotency-Key": "chat msg 0123456789abcdef"}, "idempotency_key_required"),
        ("an extra body field", {"input": "hello", "model": "another"}, key, "invalid_fields"),
        ("an empty input", {"input": "  "}, key, "invalid_input"),
        ("input that is not a string", {"input": 5}, key, "invalid_input"),
        ("oversized input", {"input": "x" * 32001}, key, "invalid_input"),
        ("a bad session id", {"input": "hello", "session_id": "no spaces allowed"}, key,
         "invalid_session_id"),
    ]
    for label, body, headers, code in cases:
        status, answer, _ = call(relay, "POST", "/v1/runs", body, headers=headers)
        assert status == 400, (label, status)
        assert json.loads(answer)["error"] == code, (label, answer)
    assert len(relay.harness.calls) == before, \
        "every refused body must stop at the relay"


def test_a_body_that_is_not_json_is_refused(relay):
    before = len(relay.harness.calls)
    conn = http.client.HTTPConnection("127.0.0.1", relay.port, timeout=10)
    try:
        conn.request("POST", "/v1/runs", body=b"not json",
                     headers={"Authorization": "Bearer " + APP_TOKEN,
                              "Content-Type": "application/json",
                              "Idempotency-Key": "chat-msg_0123456789abcdef-1"})
        response = conn.getresponse()
        assert response.status == 400
        assert json.loads(response.read())["error"] == "invalid_json"
    finally:
        conn.close()
    assert len(relay.harness.calls) == before


# ── failure states ───────────────────────────────────────────────────────────

def test_an_unreachable_harness_is_a_502_and_a_health_line_that_says_so(monkeypatch):
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    dead = "http://127.0.0.1:%d" % probe.getsockname()[1]
    probe.close()
    module = _load(monkeypatch, dead)
    server = ThreadingHTTPServer(("127.0.0.1", 0), module.Relay)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ns = type("RelayFixture", (), {"module": module, "harness": None,
                                   "port": server.server_address[1]})()
    try:
        status, body, _ = call(ns, "POST", "/v1/runs", {"input": "hello"},
                               headers={"Idempotency-Key": "chat-msg_0123456789abcdef-1"})
        assert status == 502
        assert json.loads(body)["error"] == "assistant_unreachable"
        status, body, _ = call(ns, "GET", "/health", token=None)
        assert status == 200
        assert json.loads(body) == {"relay": "ok", "assistant": "unreachable", **SWITCHES_OFF}
        assert call(ns, "GET", "/v1/runs/" + RUN_ID)[0] == 502
    finally:
        server.shutdown()
        server.server_close()


def test_a_short_or_missing_secret_file_refuses_to_start(tmp_path):
    module = _load_read_only()
    short = tmp_path / "relay.token"
    short.write_text("too-short\n", encoding="utf-8")
    with pytest.raises(SystemExit) as refused:
        module._secret(str(short), "relay token")
    assert "too short" in str(refused.value)
    with pytest.raises(SystemExit) as refused:
        module._secret(str(tmp_path / "absent.token"), "relay token")
    assert "cannot read the relay token file" in str(refused.value)
    # A secret with whitespace inside it is malformed, not a 65-character key.
    spaced = tmp_path / "agent-api.key"
    spaced.write_text("key material with spaces inside\n", encoding="utf-8")
    with pytest.raises(SystemExit) as refused:
        module._secret(str(spaced), "agent harness key")
    assert "too short" in str(refused.value)


def _load_read_only():
    """The module with the defaults its own constants carry — no upstream or bind override."""
    spec = importlib.util.spec_from_file_location("console_chat_relay_secret", RELAY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
