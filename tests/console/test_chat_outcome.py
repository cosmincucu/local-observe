"""A run's outcome, and the offer the operator answers.

Why a run ended and what it did are two separate facts. A run that ended ``failed``,
``cancelled`` or ``stopped`` is not sent to the interrupted word: Chat promises
"Nothing was applied" and offers a one-tap retry only on positive evidence that no tool
ran, never merely because the run ended. An approval offer is identified by the request
id together with its execution generation, so the assistant publishing generation 8 with
a changed command under the same id replaces generation 7 on screen; a late answer to a
replaced offer neither answers nor clears the offer that is current; and a choice list
this code cannot read offers only the answers that were offered, never default "once"
and "deny" answers.

These tests drive the shipped ``chat.py`` and ``app.py`` exactly as ``test_chat.py``
does (a real SQLite file, a fake relay on loopback, the real HTTP routes); the fakes and
helpers are taken from that module rather than copied. The relay here answers one
approval at a time, as the agent harness's own prompt does, so two answers that arrive
together are resolved by the same rule a real run follows.

Run: ``python -m pytest test_chat_outcome.py -q``
"""

from __future__ import annotations

import importlib.util
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import pytest

HERE = Path(__file__).resolve().parent


def _fixtures():
    """The sibling chat suite's fakes and helpers, loaded without being collected again."""
    spec = importlib.util.spec_from_file_location(
        "console_chat_outcome_fixtures", HERE / "test_chat.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mod = _fixtures()
_App = mod._App
_FakeRelay = mod._FakeRelay
_relay_handler = mod._relay_handler
_call = mod._call
_send_ok = mod._send_ok
_status_of = mod._status_of
_drive = mod._drive
_messages = mod._messages
_cookie = mod._cookie
HUMAN = mod.HUMAN

#: One approval request id in the assistant's own shape.
REQ_A = "ad98840c9cd045f88b0275f4fd18286f"
REQ_B = "b7f0e4c2a91d4b6e8f3c5a7d9e1b2c40"


class _SerialRelay(_FakeRelay):
    """The fake relay, answering one approval POST at a time as the agent harness does.

    Two answers that arrive together must be resolved by the same rule a real run
    follows: the prompt is answered once and the second answer is refused. Without this
    the fake's own read-then-pop of ``pending_controls`` could let both through and the
    test would assert a race instead of the rule.
    """

    def __init__(self) -> None:
        super().__init__()
        self.approval_lock = threading.Lock()
        self.server.shutdown()
        self.server.server_close()
        base = _relay_handler(self)
        lock = self.approval_lock

        class Handler(base):
            def do_POST(self):  # noqa: N802
                if re.fullmatch(r"/v1/runs/[^/]+/approval", urlparse(self.path).path):
                    with lock:
                        return super().do_POST()
                return super().do_POST()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.url = "http://127.0.0.1:%d" % self.port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def offer(self, run_id: str, request_id: str, command: str, *, generation: int,
              choices=None, description: str = "sudo with a privilege flag") -> None:
        """The run stops on one command, exactly as ``pending_controls`` publishes it."""
        run = self.runs[run_id]
        run["status"] = "waiting_for_approval"
        run["pending_controls"] = [{
            "kind": "approval", "prompt_id": request_id,
            "execution_generation": generation, "command": command,
            "description": description,
            "choices": list(choices if choices is not None
                            else ["once", "session", "always", "deny"])}]


@pytest.fixture()
def pwa(monkeypatch, tmp_path):
    relay = _SerialRelay()
    app = _App(monkeypatch, tmp_path)
    app.engine_on(relay.url)
    app.relay = relay
    yield app
    app.stop()
    relay.stop()


def _read(ns, message_id) -> dict:
    status, answer, _ = _call(ns, "GET", "/api/service-jobs/chat/messages/%s" % message_id,
                              auth=HUMAN)
    assert status == 200, answer
    return answer["message"]


def _start(pwa, text: str, client_id: str) -> tuple[str, str]:
    """One operator message handed to the assistant, held in a run this test then moves."""
    pwa.relay.hold = True
    mid = _send_ok(pwa, text, client_id)["message"]["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, mid) == "working")
    return mid, pwa.relay.run_ids()[0]


def _displayed(pwa) -> dict | None:
    return _messages(pwa)["approval"]


# ── why a run ended is not what is known about its effects ───────────────────

#: What a run's own record carries about the tools it ran. ``positive`` names a tool
#: invocation, ``empty`` is positive evidence that none ran, ``absent`` says nothing.
EVIDENCE = {
    "positive": {"last_event": "tool.completed"},
    "empty": {"tool_count": 0},
    "absent": {},
}
EXPECTED = {
    "positive": ("unknown", "ran"),
    "empty": ("interrupted", "none"),
    "absent": ("unknown", "unknown"),
}
TERMINAL = ("failed", "cancelled", "stopped", "interrupted")


@pytest.mark.parametrize("status", TERMINAL)
@pytest.mark.parametrize("evidence", list(EVIDENCE))
def test_a_terminal_run_keeps_why_it_ended_and_what_it_did_apart(pwa, status, evidence):
    """Only positive evidence that no tool ran may end a turn as the no-effects word."""
    pwa.relay.hold = True
    mid = _send_ok(pwa, "Do the thing", "outcome-%s-%s" % (status, evidence)
                   )["message"]["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, mid) == "working")
    run_id = pwa.relay.run_ids()[0]
    pwa.relay.mark(run_id, status, error="the harness says so")
    pwa.relay.runs[run_id].update(EVIDENCE[evidence])
    owner_status, effects = EXPECTED[evidence]

    _drive(pwa, until=lambda: _status_of(pwa, mid) == owner_status)
    read = _read(pwa, mid)
    assert read["status"] == owner_status
    # The two facts are stored apart: the harness's own word for why it ended, and the
    # record's word for what it did.
    assert read["outcome"] == {"reason": status, "effects": effects}
    assert read["status_detail"] == (
        "The run ended as %s: the harness says so" % status
        + ("; the run's record shows a tool ran" if effects == "ran" else "")
        + ("; the run's record does not say what it did" if effects == "unknown" else ""))
    assert len(pwa.relay.submits) == 1          # nothing is sent to the assistant again


def test_the_effect_words_are_only_the_three_the_record_can_say(pwa):
    """No fourth word can reach the store, so the page has no case it has not been shown."""
    chat = pwa.app.CHAT
    with pytest.raises(ValueError):
        chat.turn_finished("msg_0123456789abcdef", "unknown", effects="maybe")


def test_a_lost_answer_and_a_double_tap_on_resend_start_one_execution(pwa):
    """Repeating work that may duplicate an action must not run twice."""
    pwa.relay.hold = True
    mid = _send_ok(pwa, "Rewrite the file", "resend-double-0001")["message"]["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, mid) == "working")
    pwa.relay.mark(pwa.relay.run_ids()[0], "failed", error="the tool call failed",
                   last_event="tool.completed")
    _drive(pwa, until=lambda: _status_of(pwa, mid) == "unknown")
    assert _read(pwa, mid)["status"] == "unknown"

    path = "/api/service-jobs/chat/messages/%s/retry" % mid
    before = len(pwa.relay.run_ids())
    # The page's retry answer is lost on the way back, so the same press arrives again;
    # then a second press lands while the first is still queued. Neither may execute twice.
    first = _call(pwa, "POST", path, {}, auth=HUMAN)
    lost = _call(pwa, "POST", path, {}, auth=HUMAN)
    assert first[0] == 200 and first[1]["queued"] is True, first
    assert lost[0] == 200 and lost[1]["queued"] is True, lost
    assert lost[1]["message"]["status"] == "saved"

    with ThreadPoolExecutor(max_workers=2) as pool:
        together = list(pool.map(
            lambda _n: _call(pwa, "POST", path, {}, auth=HUMAN), [0, 1]))
    assert [status for status, _, _ in together] == [200, 200], together

    pwa.relay.hold = False
    _drive(pwa, until=lambda: _status_of(pwa, mid) == "replied")
    assert len(pwa.relay.run_ids()) == before + 1          # exactly one new execution
    keys = [sent["key"] for sent in pwa.relay.submits]
    assert keys.count("chat-%s-2" % mid) == 1
    # The retry is a new run, not a replay of the run that already acted.
    assert keys[-1] == "chat-%s-2" % mid


def test_a_resend_of_a_message_the_assistant_never_took_keeps_one_key(pwa):
    """Nothing reached the assistant, so the same idempotency key carries the one resend."""
    pwa.app.CHAT_ENGINE = pwa.app.chat.Engine(
        pwa.app.CHAT, pwa.app.chat.Relay("http://127.0.0.1:%d" % mod._closed_port(),
                                         pwa.tmp / "data" / "relay.token"),
        retry_delays=(0.0,) * 8, poll_fast_s=0.0, poll_slow_s=0.0,
        poll_fast_window_s=0.0, idle_sleep_s=0.01)
    pwa.engine = pwa.app.CHAT_ENGINE
    mid = _send_ok(pwa, "No listener yet", "resend-same-key-0001")["message"]["message_id"]
    _drive(pwa, until=lambda: _status_of(pwa, mid) == "interrupted")
    path = "/api/service-jobs/chat/messages/%s/retry" % mid
    assert _call(pwa, "POST", path, {}, auth=HUMAN)[0] == 200
    assert _call(pwa, "POST", path, {}, auth=HUMAN)[0] == 200
    pwa.engine_on(pwa.relay.url)
    _drive(pwa, until=lambda: _status_of(pwa, mid) == "replied")
    assert len(pwa.relay.run_ids()) == 1
    assert [sent["key"] for sent in pwa.relay.submits] == ["chat-%s-1" % mid]


# ── the offer on screen is the offer that is answered ───────────────────────

def _answer(pwa, mid: str, cookie: str, request_id: str, generation: int, *,
            choice: str = "once", run_id: str | None = None) -> tuple:
    body = {"choice": choice, "request_id": request_id, "message_id": mid,
            "generation": generation}
    if run_id is not None:
        body["run_id"] = run_id
    return _call(pwa, "POST", "/api/service-jobs/chat/messages/%s/approval" % mid,
                 body, cookie=cookie)


def test_a_changed_command_under_the_same_request_id_replaces_the_visible_offer(pwa):
    """Generation 8 with a changed command must not leave generation 7 on screen."""
    mid, run_id = _start(pwa, "Start a session", "approval-generation-0001")
    pwa.relay.offer(run_id, REQ_A, "ssh host-b sudo -n console-launcher start",
                    generation=7)
    _drive(pwa, until=lambda: (_displayed(pwa) or {}).get("generation") == 7)
    first = _displayed(pwa)
    assert first["request_id"] == REQ_A
    assert first["command"] == "ssh host-b sudo -n console-launcher start"
    assert first["message_id"] == mid and first["run_id"] == run_id

    pwa.relay.offer(run_id, REQ_A, "ssh host-b sudo -n console-launcher stop",
                    generation=8)
    _drive(pwa, until=lambda: (_displayed(pwa) or {}).get("generation") == 8)
    second = _displayed(pwa)
    assert second["request_id"] == REQ_A            # the same request id
    assert second["generation"] == 8
    assert second["command"] == "ssh host-b sudo -n console-launcher stop"
    assert first["command"] != second["command"]

    # The answer names the run, message, request and generation the page displays, and
    # the assistant's own call gets the generation of the offer that is actually answered.
    cookie = _cookie(pwa)
    status, body, _ = _answer(pwa, mid, cookie, REQ_A, 8)
    assert status == 200 and body["answered"] is True, body
    assert pwa.relay.controls == [("approval", run_id, {
        "choice": "once", "request_id": REQ_A, "execution_generation": 8})]
    assert _displayed(pwa) is None


def test_a_late_answer_to_an_offer_the_assistant_replaced_leaves_the_new_one_on_screen(pwa):
    """An answer to A, arriving after B is displayed, must not answer or clear B."""
    mid, run_id = _start(pwa, "Start a session", "approval-late-0001")
    pwa.relay.offer(run_id, REQ_A, "ssh host-b sudo -n console-launcher start",
                    generation=7)
    _drive(pwa, until=lambda: (_displayed(pwa) or {}).get("request_id") == REQ_A)
    pwa.relay.offer(run_id, REQ_B, "ssh host-b sudo -n console-launcher stop",
                    generation=8)
    _drive(pwa, until=lambda: (_displayed(pwa) or {}).get("request_id") == REQ_B)
    cookie = _cookie(pwa)

    status, body, _ = _answer(pwa, mid, cookie, REQ_A, 7, run_id=run_id)
    assert status == 409 and body["error"] == "approval_not_pending", body
    assert pwa.relay.controls == []                  # the stale answer never reached the assistant
    shown = _displayed(pwa)
    assert shown["request_id"] == REQ_B and shown["generation"] == 8
    assert shown["command"] == "ssh host-b sudo -n console-launcher stop"

    store = pwa.app.CHAT
    assert store.clear_approval(mod.MAIN, mid, run_id, REQ_A, 7) is False
    assert _displayed(pwa)["request_id"] == REQ_B

    # B itself is still answerable, and that is the one answer the assistant gets.
    status, body, _ = _answer(pwa, mid, cookie, REQ_B, 8, choice="deny")
    assert status == 200 and body["answered"] is True, body
    assert pwa.relay.controls == [("approval", run_id, {
        "choice": "deny", "request_id": REQ_B, "execution_generation": 8})]


def test_two_simultaneous_answers_are_resolved_once_and_the_other_is_told(pwa):
    """iPad and desktop, one prompt: one answer wins and the other is refused."""
    mid, run_id = _start(pwa, "Start a session", "approval-simultaneous-0001")
    pwa.relay.offer(run_id, REQ_A, "ssh host-b sudo -n console-launcher start",
                    generation=4)
    _drive(pwa, until=lambda: (_displayed(pwa) or {}).get("request_id") == REQ_A)
    cookie = _cookie(pwa)

    def answer(choice: str) -> tuple:
        return _answer(pwa, mid, cookie, REQ_A, 4, choice=choice)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(answer, ["once", "deny"]))
    codes = sorted(status for status, _, _ in results)
    assert codes == [200, 409], results
    winner = [body for status, body, _ in results if status == 200][0]
    loser = [body for status, body, _ in results if status == 409][0]
    assert winner["answered"] is True and winner["request_id"] == REQ_A
    assert loser["error"] == "approval_not_pending"
    assert len(pwa.relay.controls) == 1
    with pwa.app.CHAT._read() as db:
        row, = db.execute("SELECT choice, confirmed_at FROM runtime_decisions")
        assert row[0] == winner["choice"] and row[1] is not None
    assert {control[2]["choice"] for control in pwa.relay.controls} <= {"once", "deny"}
    assert pwa.relay.runs[run_id].get("pending_controls") is None
    assert _displayed(pwa) is None


@pytest.mark.parametrize("status", [0, 409, 503])
def test_unacknowledged_decision_is_never_confirmed(pwa, monkeypatch, status):
    mid, run_id = _start(pwa, "Review this", "approval-unconfirmed-0001")
    pwa.relay.offer(run_id, REQ_A, "private command", generation=4)
    _drive(pwa, until=lambda: (_displayed(pwa) or {}).get("request_id") == REQ_A)
    relay = pwa.app.CHAT_ENGINE.relay
    with monkeypatch.context() as patch:
        patch.setattr(relay, "approve", lambda *args: pwa.app.chat.RelayAnswer(status))
        assert _answer(pwa, mid, _cookie(pwa), REQ_A, 4)[0] in (409, 502, 503)
    with pwa.app.CHAT._read() as db:
        row, = db.execute("SELECT * FROM runtime_decisions")
        assert row["confirmed_at"] is None and "private command" not in str(tuple(row))
    if status != 409:
        assert _answer(pwa, mid, _cookie(pwa), REQ_A, 4, choice="deny")[0] == 200
        with pwa.app.CHAT._read() as db:
            receipt, = db.execute("SELECT choice FROM runtime_decisions WHERE confirmed_at IS NOT NULL")
            assert receipt[0] == "deny"


def test_an_unrecognised_choice_list_offers_no_invented_answers(pwa):
    """Only the answers the assistant offered, and none made up for a list this code cannot read."""
    mid, run_id = _start(pwa, "Start a session", "approval-unknown-choices-0001")
    pwa.relay.offer(run_id, REQ_A, "ssh host-b sudo -n console-launcher start",
                    generation=2, choices=["maybe", "later", "session please"])
    _drive(pwa, until=lambda: (_displayed(pwa) or {}).get("request_id") == REQ_A)
    held = _displayed(pwa)
    assert held["choices"] == []                     # not ["once", "deny"]

    cookie = _cookie(pwa)
    for choice in ("once", "deny"):
        status, body, _ = _answer(pwa, mid, cookie, REQ_A, 2, choice=choice)
        assert status == 400 and body["error"] == "invalid_choice", body
    assert pwa.relay.controls == []

    # A partly recognised list keeps exactly the answers that were offered.
    pwa.relay.offer(run_id, REQ_A, "ssh host-b sudo -n console-launcher start",
                    generation=3, choices=["deny", "maybe"])
    _drive(pwa, until=lambda: (_displayed(pwa) or {}).get("generation") == 3)
    assert _displayed(pwa)["choices"] == ["deny"]
    status, body, _ = _answer(pwa, mid, cookie, REQ_A, 3, choice="deny")
    assert status == 200 and body["answered"] is True, body
    assert pwa.relay.controls[-1][2]["choice"] == "deny"
