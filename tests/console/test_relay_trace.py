"""the relay's two switched routes: what a run did, and one addition to a run.

``GET /v1/runs/{id}/events`` and ``POST /v1/runs/{id}/steer`` widen the one door to the assistant, so
what they let through is pinned here against the SHIPPED ``relay.py`` and a fake of the assistant's
API that streams events the way hermes-agent v0.23.1 does: a chunked ``text/event-stream`` that opens with ``: open``, sends ``id:`` and
``data:`` lines, and stays open while the run works.

What must hold:

* both routes are a 404 that never reaches the assistant unless their own switch is on;
* the events read ends by itself although the assistant's stream does not, and answers one JSON page;
* only the listed event kinds and fields leave the relay: the reply's deltas, an approval
  prompt and a field nobody listed stay behind, and every text is masked BEFORE it is cut;
* the page says what it could not give: ``more``, ``gap``, ``closed`` and each cut field;
* a steer carries one text for one run and nothing else, and the assistant's refusal comes back as its.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RELAY = os.path.join(REPO, "local_observe", "console", "relay.py")
# Fixture values, not credentials: assembled so that no key-shaped literal sits in the file.
APP_TOKEN = "-".join(["fixture", "app", "side"] + ["0123456789"] * 3)   # gitleaks:allow
AGENT_KEY = "-".join(["fixture", "harness", "side"] + ["9876543210"] * 3)   # gitleaks:allow
RUN_ID = "run_" + "b" * 32
#: A value shaped like a credential, built from pieces; it must never leave the relay.
PLANTED = "".join(["plant", "ed", "Value", "1942", "x" * 12])
CALL_A = "chatcmpl-tool-aaaaaaaaaaaaaaaa"


def event(seq: int, name: str, **fields) -> dict:
    return {"event": name, "run_id": RUN_ID, "timestamp": 1795690434.0 + seq, **fields,
            "seq": seq}


class FakeHarness:
    """The assistant's event stream and steer route, as far as the relay may use them."""

    def __init__(self) -> None:
        self.calls: list = []
        self.frames: list = []        # dict (an event), or str (a raw line such as a comment)
        self.close = False            # end the stream with ": stream closed"
        self.events_status = 200
        self.steer_status = 200


def _handler(harness: FakeHarness):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            return

        def _chunk(self, text: str) -> None:
            data = text.encode()
            self.wfile.write(b"%x\r\n" % len(data) + data + b"\r\n")
            self.wfile.flush()

        def _json(self, status: int, obj: dict) -> None:
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            harness.calls.append(("GET", self.path, dict(self.headers), b""))
            if self.path == "/health":
                return self._json(200, {"status": "ok"})
            if not self.path.startswith("/v1/runs/%s/events" % RUN_ID):
                return self._json(418, {"error": "the relay should never ask for this"})
            if harness.events_status != 200:
                return self._json(harness.events_status, {"error": "run_not_found"})
            after = int(self.path.split("last_seq=")[1])
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                self._chunk(": open\n\n")
                for frame in harness.frames:
                    if isinstance(frame, str):
                        self._chunk(frame + "\n\n")
                    elif frame["seq"] > after:
                        self._chunk("id: %d\ndata: %s\n\n" % (frame["seq"], json.dumps(frame)))
                if harness.close:
                    self._chunk(": stream closed\n\n")
                    self.wfile.write(b"0\r\n\r\n")
                    return
                # The run is still working: the stream stays open, as the assistant's does.
                for _ in range(40):
                    time.sleep(0.1)
                    self._chunk(": keepalive\n\n") if _ % 20 == 19 else None
            except (OSError, ValueError):
                pass                  # the relay hung up, which is what it should do
            self.close_connection = True

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            harness.calls.append(("POST", self.path, dict(self.headers), body))
            if self.path != "/v1/runs/%s/steer" % RUN_ID:
                return self._json(418, {"error": "the relay should never ask for this"})
            if harness.steer_status != 200:
                return self._json(harness.steer_status, {"error": {
                    "message": "Run is not currently accepting steer input",
                    "code": "run_not_accepting_steer"}})
            return self._json(200, {"object": "hermes.run.steer", "run_id": RUN_ID,
                                    "accepted": True})

    return Handler


def _fixture(monkeypatch, *, events: str = "1", steer: str = "1"):
    harness = FakeHarness()
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _handler(harness))
    upstream.daemon_threads = True
    # The relay hangs up on a stream that is still open; that is the behaviour under test,
    # not an error of the fake worth a traceback on stderr.
    upstream.handle_error = lambda *args: None
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    monkeypatch.setenv("RELAY_AGENT_UPSTREAM", "http://127.0.0.1:%d" % upstream.server_address[1])
    monkeypatch.setenv("RELAY_BIND", "127.0.0.1")
    monkeypatch.setenv("RELAY_PORT", "0")
    monkeypatch.setenv("RELAY_EXIT_AFTER_DOWN_S", "0")
    monkeypatch.setenv("RELAY_EVENTS", events)
    monkeypatch.setenv("RELAY_STEER", steer)
    monkeypatch.setenv("RELAY_EVENTS_IDLE_S", "0.25")
    # The masking under test is this file's own; the assistant's redactor is not on this machine.
    monkeypatch.setenv("RELAY_HARNESS_REDACTOR", "0")
    spec = importlib.util.spec_from_file_location("console_chat_relay_trace", RELAY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.Relay.relay_token = APP_TOKEN
    module.Relay.agent_key = AGENT_KEY
    server = ThreadingHTTPServer(("127.0.0.1", 0), module.Relay)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ns = type("RelayFixture", (), {})()
    ns.module, ns.harness, ns.port = module, harness, server.server_address[1]

    def stop():
        server.shutdown()
        server.server_close()
        upstream.shutdown()
        upstream.server_close()

    ns.stop = stop
    return ns


@pytest.fixture()
def relay(monkeypatch):
    ns = _fixture(monkeypatch)
    yield ns
    ns.stop()


def call(ns, method: str, path: str, body=None, token: str | None = APP_TOKEN):
    sent = {}
    if token is not None:
        sent["Authorization"] = "Bearer " + token
    payload = None if body is None else (body if isinstance(body, bytes)
                                         else json.dumps(body).encode())
    if payload is not None:
        sent["Content-Type"] = "application/json"
    conn = http.client.HTTPConnection("127.0.0.1", ns.port, timeout=15)
    try:
        conn.request(method, path, body=payload, headers=sent)
        response = conn.getresponse()
        raw = response.read()
        try:
            return response.status, json.loads(raw)
        except ValueError:
            return response.status, raw
    finally:
        conn.close()


EVENTS = "/v1/runs/%s/events" % RUN_ID
STEER = "/v1/runs/%s/steer" % RUN_ID


# ── off means absent ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("events,steer", [("", ""), ("0", "0"), ("true", "yes")])
def test_both_routes_are_absent_unless_their_switch_is_exactly_one(monkeypatch, events, steer):
    ns = _fixture(monkeypatch, events=events, steer=steer)
    try:
        assert call(ns, "GET", EVENTS)[0] == 404
        assert call(ns, "POST", STEER, {"input": "go left"})[0] == 404
        status, health = call(ns, "GET", "/health", token=None)
        assert status == 200 and health["events"] is False and health["steer"] is False
        # Refused HERE: the agent harness saw the health question and nothing else.
        assert [c[1] for c in ns.harness.calls] == ["/health"]
    finally:
        ns.stop()


def test_one_switch_does_not_turn_the_other_on(monkeypatch):
    ns = _fixture(monkeypatch, events="1", steer="")
    try:
        ns.harness.close = True
        assert call(ns, "GET", EVENTS)[0] == 200
        assert call(ns, "POST", STEER, {"input": "go left"})[0] == 404
    finally:
        ns.stop()


def test_neither_route_answers_without_the_app_token(relay):
    assert call(relay, "GET", EVENTS, token=None)[0] == 401
    assert call(relay, "POST", STEER, {"input": "x"}, token="not-the-token")[0] == 401
    assert relay.harness.calls == []


# ── the events read ───────────────────────────────────────────────────────────

def test_a_read_of_a_working_run_ends_by_itself_and_keeps_only_what_is_listed(relay):
    relay.harness.frames = [
        event(0, "tool.started", tool="terminal", tool_call_id=CALL_A,
              preview="curl -H 'Authorization: Bearer %s' https://example.test" % PLANTED,
              args={"command": "the whole command, with " + PLANTED}),
        event(1, "message.delta", delta="The reply, one piece at a time"),
        event(2, "approval.request", command="sudo -S true", prompt_id="p" * 12),
        event(3, "tool.completed", tool="terminal", tool_call_id=CALL_A, duration=0,
              error=True, preview="", result="raw result with " + PLANTED),
        event(4, "run.steered", accepted=True),
        event(5, "message.delta", delta="more reply"),
    ]
    started = time.monotonic()
    status, page = call(relay, "GET", EVENTS)
    took = time.monotonic() - started
    assert status == 200
    # The assistant's stream was still open (the run is working); the read did not wait for it.
    assert took < 3.0 and page["closed"] is False and page["more"] is False
    assert [e["event"] for e in page["events"]] == ["tool.started", "tool.completed",
                                                    "run.steered"]
    # The newest event READ, including the two kinds that stayed here, is where the next
    # read starts: nothing is read twice and nothing is asked for again.
    assert page["last_seq"] == 5
    first, done, steered = page["events"]
    assert first == {"seq": 0, "event": "tool.started", "at": 1795690434.0, "tool": "terminal",
                     "tool_call_id": CALL_A,
                     "preview": "curl -H 'Authorization: [masked] [masked]' https://example.test"}
    assert done == {"seq": 3, "event": "tool.completed", "at": 1795690437.0,
                    "tool": "terminal", "tool_call_id": CALL_A, "duration": 0, "error": True}
    assert steered == {"seq": 4, "event": "run.steered", "at": 1795690438.0, "accepted": True}
    assert PLANTED not in json.dumps(page)
    # The assistant was asked with HIS key, from the event after the one named, and never the app's.
    method, path, headers, _ = relay.harness.calls[-1]
    assert (method, path) == ("GET", EVENTS + "?last_seq=-1")
    assert headers["Authorization"] == "Bearer " + AGENT_KEY


def test_a_finished_run_is_read_to_its_end_and_says_so(relay):
    relay.harness.frames = [event(0, "tool.started", tool="read_file", preview="notes.md"),
                          event(1, "tool.completed", tool="read_file", duration=0.25,
                                error=False),
                          event(2, "run.completed", output="the whole reply, not for here",
                                usage={"input_tokens": 9})]
    relay.harness.close = True
    status, page = call(relay, "GET", EVENTS + "?after=0")
    assert status == 200 and page["closed"] is True and page["last_seq"] == 2
    assert page["events"] == [
        {"seq": 1, "event": "tool.completed", "at": 1795690435.0, "tool": "read_file",
         "duration": 0.25, "error": False},
        {"seq": 2, "event": "run.completed", "at": 1795690436.0}]
    assert relay.harness.calls[-1][1] == EVENTS + "?last_seq=0"


def test_events_the_assistant_no_longer_holds_are_a_gap_not_a_silence(relay):
    relay.harness.frames = [
        'data: {"event": "replay.truncated", "run_id": "%s", "oldest_retained_seq": 40}' % RUN_ID,
        event(40, "tool.started", tool="terminal", preview="ls")]
    relay.harness.close = True
    status, page = call(relay, "GET", EVENTS + "?after=3")
    assert status == 200 and page["gap"] is True
    assert [e["seq"] for e in page["events"]] == [40] and page["last_seq"] == 40


def test_a_page_is_cut_at_its_size_and_the_next_read_carries_on(relay):
    relay.harness.frames = [event(n, "tool.started", tool="terminal", preview="step %d" % n)
                          for n in range(relay.module.EVENTS_PAGE + 30)]
    relay.harness.close = True
    status, page = call(relay, "GET", EVENTS)
    assert status == 200 and page["more"] is True and page["closed"] is False
    assert len(page["events"]) == relay.module.EVENTS_PAGE
    assert page["last_seq"] == relay.module.EVENTS_PAGE - 1
    status, rest = call(relay, "GET", EVENTS + "?after=%d" % page["last_seq"])
    assert status == 200 and rest["more"] is False and rest["closed"] is True
    assert [e["seq"] for e in rest["events"]] == list(
        range(relay.module.EVENTS_PAGE, relay.module.EVENTS_PAGE + 30))


def test_a_long_text_is_masked_first_then_cut_and_the_cut_is_named(relay):
    # The planted value straddles the limit: cutting first would leave its first half.
    limit = relay.module.EVENT_FIELDS["tool.started"]["preview"]
    preview = "x" * (limit - 30) + " --password " + PLANTED + " " + "y" * 400
    relay.harness.frames = [event(0, "tool.started", tool="terminal", preview=preview)]
    relay.harness.close = True
    status, page = call(relay, "GET", EVENTS)
    shown = page["events"][0]
    assert status == 200 and shown["cut"] == ["preview"] and len(shown["preview"]) == limit
    assert PLANTED[:8] not in shown["preview"] and "[masked]" in shown["preview"]


@pytest.mark.parametrize("planted,kept", [
    ("export GITEA_TOKEN=%s && ls /usr/local/bin" % PLANTED, "ls /usr/local/bin"),
    ("git clone https://bob:%s@gitea.example.test/x.git" % PLANTED, "gitea.example.test"),
    ('{"api_key": "%s", "path": "/tmp/a"}' % PLANTED, '"path": "/tmp/a"'),
    ("mysql --password %s -u root" % PLANTED, "-u root"),
    ("password: %s" % PLANTED, "password:"),
    ("cat ~/.ssh/id -----BEGIN OPENSSH PRIVATE KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----"
     % PLANTED, "cat ~/.ssh/id"),
    ("the key is ghp_%s" % ("A1b2" * 8), "the key is"),
    ("id " + "0123456789abcdef" * 4, "id "),
])
def test_what_looks_like_a_credential_is_masked_and_the_rest_is_readable(relay, planted, kept):
    shown = relay.module.scrub(planted)
    assert PLANTED not in shown and "A1b2A1b2" not in shown and "0123456789abcdef" not in shown
    assert "[masked]" in shown and kept in shown


def test_ordinary_text_is_left_as_it_was_written(relay):
    for text in ("cat /etc/hosts | grep host-a", "the token expired yesterday; bypass=true",
                 "path=/usr/local/bin author=the operator", "sleep 12 + 1 command"):
        assert relay.module.scrub(text) == text


def test_a_reasoning_text_is_relayed_masked_like_any_other(relay):
    relay.harness.frames = [event(0, "reasoning.available",
                                text="I will use api_key=%s to call it" % PLANTED),
                          event(1, "message.interim", text="Checking the logs first.",
                                already_streamed=True)]
    relay.harness.close = True
    status, page = call(relay, "GET", EVENTS)
    assert status == 200
    assert page["events"][0]["text"] == "I will use api_key=[masked] to call it"
    assert page["events"][1] == {"seq": 1, "event": "message.interim", "at": 1795690435.0,
                                 "text": "Checking the logs first."}


@pytest.mark.parametrize("query", ["?after=abc", "?after=-2", "?after=1&after=2",
                                   "?last_seq=4", "?after=1&limit=9"])
def test_a_malformed_events_read_is_refused_before_the_assistant_is_asked(relay, query):
    assert call(relay, "GET", EVENTS + query)[0] == 400
    assert relay.harness.calls == []


def test_a_run_the_assistant_no_longer_holds_is_a_404_and_an_unreachable_harness_a_502(relay):
    relay.harness.events_status = 404
    status, body = call(relay, "GET", EVENTS)
    assert status == 404 and body["error"] == "no_such_run"
    relay.harness.events_status = 500
    assert call(relay, "GET", EVENTS)[0] == 502
    # A run id in another shape is not a route at all.
    assert call(relay, "GET", "/v1/runs/run_../events")[0] == 404


# ── one addition to a working run ─────────────────────────────────────────────

def test_a_steer_carries_one_text_for_one_run_and_nothing_else(relay):
    status, body = call(relay, "POST", STEER, {"input": "Also check the backup job."})
    assert status == 200 and body == {"object": "hermes.run.steer", "run_id": RUN_ID,
                                      "accepted": True}
    method, path, headers, sent = relay.harness.calls[-1]
    assert (method, path) == ("POST", STEER)
    assert json.loads(sent) == {"input": "Also check the backup job."}
    assert headers["Authorization"] == "Bearer " + AGENT_KEY


@pytest.mark.parametrize("body", [
    {"input": "x", "session_id": "another-session"}, {"input": "x", "model": "bigger"},
    {"message": "x"}, {"text": "x"}, {"input": ""}, {"input": "   "}, {"input": 7},
    {"input": ["x"]}, ["x"], {}])
def test_a_steer_with_anything_else_in_it_is_refused_here(relay, body):
    assert call(relay, "POST", STEER, body)[0] == 400
    assert relay.harness.calls == []


def test_a_steer_longer_than_the_limit_never_reaches_the_harness(relay):
    limit = relay.module.MAX_STEER
    assert call(relay, "POST", STEER, {"input": "x" * (limit + 1)})[0] == 400
    assert call(relay, "POST", STEER, {"input": "x" * (5 * limit)})[0] == 413
    assert relay.harness.calls == []
    assert call(relay, "POST", STEER, {"input": "x" * limit})[0] == 200


def test_the_harness_refusal_of_a_steer_comes_back_as_its_own(relay):
    relay.harness.steer_status = 409
    status, body = call(relay, "POST", STEER, {"input": "too late"})
    assert status == 409 and body["error"]["code"] == "run_not_accepting_steer"


def test_the_two_routes_are_the_only_new_ones(relay):
    for method, path in (("POST", EVENTS), ("GET", STEER),
                         ("POST", "/v1/runs/%s/clarify" % RUN_ID),
                         ("POST", "/v1/runs/%s/resolve-unknown" % RUN_ID),
                         ("GET", "/v1/runs/%s/events/extra" % RUN_ID),
                         ("POST", "/v1/runs/%s/steer/extra" % RUN_ID),
                         ("GET", "/v1/sessions")):
        status, _ = call(relay, method, path, {} if method == "POST" else None)
        assert status == 404, (method, path)
    assert relay.harness.calls == []
