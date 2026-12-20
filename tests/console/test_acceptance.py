"""The first acceptance story, on a clean installation with no model.

Three shipped programs run together over loopback: the console (``app.py``), the relay
(``relay.py``) and the deterministic fixture harness (``fixture_harness.py``). Nothing is
faked between them. The identity service and the push sender are the two stand-ins, because
an installation supplies both.

The story: ask a question whose answer needs an action; leave while the assistant works; from
another signed-in device open the pending decision, see exactly what is asked, answer once and
follow the same run to its result. Then the variations the product promises: a summary-only
request stays read-only, the inbox works with the assistant down, and renaming the assistant
keeps identity and history.
"""
from __future__ import annotations

import importlib.util
import pathlib
import threading

import pytest

from test_chat import (HUMAN, MAIN, RELAY_TOKEN, _App, _call, _drive, _messages,  # noqa: F401
                       _push_payloads, _send_ok, _status_of, _threads, _transcript)

REPO = pathlib.Path(__file__).resolve().parents[2]
CONSOLE = REPO / "local_observe" / "console"
HARNESS_KEY = "-".join(["fixture", "harness", "key"] + ["0123456789"] * 2)   # gitleaks:allow
PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Version/18.0 Mobile Safari/604.1"
DESKTOP = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"


def _module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, CONSOLE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Installation:
    """Console -> relay -> fixture harness, each the shipped file on its own loopback port."""

    def __init__(self, monkeypatch, tmp_path):
        fixture = _module("console_fixture_harness_acceptance", "fixture_harness.py")
        self.harness = fixture.serve("127.0.0.1", 0, HARNESS_KEY)
        threading.Thread(target=self.harness.serve_forever, daemon=True).start()
        monkeypatch.setenv("RELAY_AGENT_UPSTREAM",
                           "http://127.0.0.1:%d" % self.harness.server_address[1])
        monkeypatch.setenv("RELAY_BIND", "127.0.0.1")
        monkeypatch.setenv("RELAY_PORT", "0")
        monkeypatch.setenv("RELAY_EXIT_AFTER_DOWN_S", "0")
        relay = _module("console_relay_acceptance", "relay.py")
        relay.Relay.relay_token = RELAY_TOKEN
        relay.Relay.agent_key = HARNESS_KEY
        self.relay = relay.ThreadingHTTPServer(("127.0.0.1", 0), relay.Relay)
        threading.Thread(target=self.relay.serve_forever, daemon=True).start()
        self.console = _App(monkeypatch, tmp_path)
        self.console.engine_on("http://127.0.0.1:%d" % self.relay.server_address[1])

    def harness_down(self) -> None:
        self.harness.shutdown()
        self.harness.server_close()
        self.harness = None

    def stop(self) -> None:
        self.console.stop()
        self.relay.shutdown()
        self.relay.server_close()
        if self.harness is not None:
            self.harness.shutdown()
            self.harness.server_close()


@pytest.fixture()
def installation(monkeypatch, tmp_path):
    made = _Installation(monkeypatch, tmp_path)
    yield made
    made.stop()


def _sign_in(console, agent: str) -> str:
    status, _, fields = _call(console, "GET", "/api/service-jobs/inbox/needs", auth=HUMAN,
                              headers={"User-Agent": agent})
    assert status == 200
    return next(value for key, value in fields if key.lower() == "set-cookie").split(";", 1)[0]


def test_ask_leave_approve_on_another_device_and_follow_the_run_to_its_result(installation):
    console = installation.console
    phone = _sign_in(console, PHONE)
    desktop = _sign_in(console, DESKTOP)

    # Ask. The answer needs an action, so the assistant proposes one and waits.
    asked = _send_ok(console, "/approve restart the collector on node-1", "accept-ask-0001")["message"]
    mid = asked["message_id"]
    assert asked["author"] == "owner" and asked["status"] == "saved"
    _drive(console, until=lambda: _messages(console, cookie=phone)["approval"] is not None)
    # Leaving changes nothing: the turn is stored server-side and is still working.
    assert _status_of(console, mid) == "working"
    woke = [payload for payload in _push_payloads() if payload.get("tag") == "chat-approval"]
    assert woke and all(payload["url"] == "/?chat=" + mid for payload in woke)
    assert all("restart the collector" not in str(payload) for payload in woke), \
        "a notification names the item to open, never what is being approved"

    # Another signed-in device opens the same pending decision and sees the exact target.
    offer = _messages(console, cookie=desktop)["approval"]
    assert offer == _messages(console, cookie=phone)["approval"]
    assert offer["message_id"] == mid
    assert offer["command"] == "restart the collector on node-1"
    assert offer["choices"] == ["once", "session", "always", "deny"]
    run_id, request_id = offer["run_id"], offer["request_id"]

    # An ordinary chat message that says yes is not an answer to the approval.
    _send_ok(console, "yes, go ahead", "accept-chat-0002")
    assert _messages(console, cookie=desktop)["approval"] == offer

    path = "/api/service-jobs/chat/messages/%s/approval" % mid
    answer = {"choice": "once", "request_id": request_id, "run_id": run_id,
              "message_id": mid, "generation": offer["generation"]}
    assert _call(console, "POST", path, answer)[0] == 401, "only the signed-in person answers"
    status, body, _ = _call(console, "POST", path, answer, cookie=desktop)
    assert (status, body) == (200, {"answered": True, "choice": "once", "request_id": request_id})
    # Answered once: the other device's late press changes nothing and says so.
    status, body, _ = _call(console, "POST", path, dict(answer, choice="deny"), cookie=phone)
    assert status == 409 and body["error"] == "approval_not_pending"

    # The ORIGINAL run resumes and reaches its result; both devices read the same record.
    _drive(console, until=lambda: _status_of(console, mid) == "replied")
    reply = next(item for item in _transcript(console) if item.get("reply_to") == mid)
    assert reply["author"] == "assistant"
    assert reply["text"] == ("Allowed (once). The fixture executes nothing; it would have run: "
                             "restart the collector on node-1")
    assert _messages(console, cookie=phone)["approval"] is None
    assert _messages(console, cookie=desktop)["approval"] is None
    # The queued chat message got its own, separate run and reply afterwards.
    _drive(console, until=lambda: all(
        item["status"] in ("replied", "posted") for item in _transcript(console)))
    assert [item["text"] for item in _transcript(console) if item["author"] == "assistant"][-1] \
        == "Fixture reply: yes, go ahead"


def test_a_denied_action_ends_the_same_run_and_nothing_is_run(installation):
    console = installation.console
    cookie = _sign_in(console, PHONE)
    mid = _send_ok(console, "/approve delete the old index", "accept-deny-0001")["message"]["message_id"]
    _drive(console, until=lambda: _messages(console, cookie=cookie)["approval"] is not None)
    offer = _messages(console, cookie=cookie)["approval"]
    status, _, _ = _call(console, "POST", "/api/service-jobs/chat/messages/%s/approval" % mid,
                         {"choice": "deny", "request_id": offer["request_id"]}, cookie=cookie)
    assert status == 200
    _drive(console, until=lambda: _status_of(console, mid) == "replied")
    reply = next(item for item in _transcript(console) if item.get("reply_to") == mid)
    assert reply["text"] == "Denied. Nothing was run: delete the old index"


def test_a_summary_only_request_needs_no_interruption_and_stays_read_only(installation):
    console = installation.console
    _sign_in(console, PHONE)
    mid = _send_ok(console, "/summary why did disk usage change overnight",
                   "accept-summary-0001")["message"]["message_id"]
    _drive(console, until=lambda: _status_of(console, mid) == "replied")
    assert _messages(console)["approval"] is None
    assert not [payload for payload in _push_payloads() if payload.get("tag") == "chat-approval"]
    reply = next(item for item in _transcript(console) if item.get("reply_to") == mid)
    assert reply["text"] == ("Fixture summary (read-only, no tool ran): "
                             "why did disk usage change overnight")


def test_with_the_assistant_down_the_inbox_and_the_record_still_work(installation):
    console = installation.console
    cookie = _sign_in(console, PHONE)
    before = _send_ok(console, "First question", "accept-down-0001")["message"]["message_id"]
    _drive(console, until=lambda: _status_of(console, before) == "replied")

    installation.harness_down()
    assert console.engine.probe(force=True) == "unreachable"
    # The inbox, the running list, the conversation and the device list all still answer.
    for path in ("/api/service-jobs/inbox/needs", "/api/service-jobs/inbox/running",
                 "/api/service-jobs/devices", "/api/service-jobs/chat/threads"):
        assert _call(console, "GET", path, cookie=cookie)[0] == 200, path
    page = _messages(console, cookie=cookie)
    assert page["assistant"] == "unreachable"
    assert [item["message_id"] for item in page["messages"] if item["author"] == "owner"] == [before]
    # A message sent now is kept, and is not reported as answered or as lost.
    kept = _send_ok(console, "Asked while it was down", "accept-down-0002")["message"]["message_id"]
    _drive(console, steps=6)
    assert _status_of(console, kept) in ("saved", "interrupted")
    assert not any(item.get("reply_to") == kept for item in _transcript(console))


def test_renaming_the_assistant_keeps_the_pending_decision_identity_and_history(installation):
    console = installation.console
    cookie = _sign_in(console, DESKTOP)
    mid = _send_ok(console, "/approve rotate the report", "accept-rename-0001")["message"]["message_id"]
    _drive(console, until=lambda: _messages(console, cookie=cookie)["approval"] is not None)
    offer = _messages(console, cookie=cookie)["approval"]
    history = _transcript(console)

    status, renamed, _ = _call(console, "POST", "/api/service-jobs/assistant-name",
                               {"display_name": "Marlow"}, cookie=cookie)
    assert (status, renamed) == (200, {"assistant": "Marlow", "assistant_id": "assistant"})

    assert _threads(console)["threads"][0] == dict(
        _threads(console)["threads"][0], thread_id=MAIN, title="Marlow")
    assert _transcript(console) == history
    assert _messages(console, cookie=cookie)["approval"] == offer, "the pending decision is intact"
    # The same sign-in still answers it, and the same run finishes.
    status, _, _ = _call(console, "POST", "/api/service-jobs/chat/messages/%s/approval" % mid,
                         {"choice": "once", "request_id": offer["request_id"]}, cookie=cookie)
    assert status == 200
    _drive(console, until=lambda: _status_of(console, mid) == "replied")
    reply = next(item for item in _transcript(console) if item.get("reply_to") == mid)
    assert reply["author"] == "assistant"
    _, page, _ = _call(console, "GET", "/")
    assert "&quot;assistant&quot;:&quot;Marlow&quot;" in page


def test_the_fixture_harness_refuses_a_wrong_key_and_replays_a_repeated_submit(installation):
    """The stand-in keeps the two properties the console relies on in a real harness."""
    import http.client
    import json

    port = installation.harness.server_address[1]

    def ask(method, path, body=None, key=HARNESS_KEY, idem=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        headers = {"Authorization": "Bearer " + key}
        if idem:
            headers["Idempotency-Key"] = idem
        raw = None if body is None else json.dumps(body).encode()
        if raw:
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=raw, headers=headers)
        response = conn.getresponse()
        answer = json.loads(response.read() or b"{}")
        conn.close()
        return response.status, answer

    assert ask("GET", "/health", key="wrong-key-000000000000")[0] == 401
    assert ask("GET", "/health") == (200, {"status": "ok"})
    first = ask("POST", "/v1/runs", {"input": "hello"}, idem="accept-idem-0001")
    again = ask("POST", "/v1/runs", {"input": "hello"}, idem="accept-idem-0001")
    assert first[0] == again[0] == 202 and first[1]["run_id"] == again[1]["run_id"]
    assert ask("POST", "/v1/runs", {"input": "different"}, idem="accept-idem-0001")[0] == 409
    assert ask("POST", "/v1/runs", {"input": "no key"})[0] == 400
