"""what the assistant did during a turn, and adding to a turn while it works.

The server half of three switches of the Chat tab (``local_observe/console/chat.py`` and its
routes in ``app.py``), driven over HTTP against the SHIPPED files exactly as the sibling chat
suite does; its fakes and helpers are taken from that module rather than copied. The fake
relay here adds the two optional relay routes, shaped as the shipped relay answers them:
one bounded JSON page of events per read, and a steer that the assistant accepts or refuses.

What must hold:

* off means absent: no route, no field with content, and no read of the relay;
* a trace belongs to the turn, is read from where the last read stopped (also after a
  restart of the app), and is stored once however often a page arrives;
* the budget is stated and what did not fit is counted, never silently cut;
* a start and a finish are one call, joined by the assistant's call id, and what cannot be joined
  is shown as what it is;
* an addition is stored before it is handed over, is sent once, and its row always says
  what became of it: added, not added (with the text still there), or not confirmed.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sqlite3
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

HERE = Path(__file__).resolve().parent


def _fixtures():
    """The sibling chat suite's fakes and helpers, loaded without being collected again."""
    spec = importlib.util.spec_from_file_location(
        "console_chat_trace_fixtures", HERE / "test_chat.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mod = _fixtures()
_App = mod._App
_call = mod._call
_send_ok = mod._send_ok
_status_of = mod._status_of
_drive = mod._drive
_messages = mod._messages
_transcript = mod._transcript
HUMAN = mod.HUMAN
RELAY_TOKEN = mod.RELAY_TOKEN

CALL_A = "chatcmpl-tool-aaaaaaaaaaaaaaaa"
CALL_B = "chatcmpl-tool-bbbbbbbbbbbbbbbb"


def ev(seq: int, name: str, at: float = 0.0, **fields) -> dict:
    return {"seq": seq, "event": name, "at": 1795690000.0 + (at or seq), **fields}


class _TraceRelay(mod._FakeRelay):
    """The sibling fake relay, plus the events page and the steer."""

    def __init__(self) -> None:
        self.events: dict[str, list] = {}      # run_id -> the events the assistant has published
        self.thinking: dict[str, list] = {}    # run_id -> the model's thinking, beside them
        self.event_reads: list[tuple] = []     # (run_id, after) as asked
        self.closed: set = set()               # runs whose stream the assistant ended
        self.gap: set = set()
        self.events_status = 200
        self.page_size = 200
        self.steers: list[tuple] = []          # (run_id, body) as received
        self.steer_status = 200
        self.steer_wait = 0.0
        self.runs = {}
        self.keys = {}
        self.submits = []
        self.polls = []
        self.controls = []
        self.cold = self.lose = 0
        self.hold = self.dead = False
        fake = self
        base = mod._relay_handler(self)

        class Handler(base):
            def do_GET(self):  # noqa: N802
                url = urlparse(self.path)
                match = re.fullmatch(r"/v1/runs/(run_[0-9a-f]{32})/events", url.path)
                if not match:
                    return super().do_GET()
                if not self._authorised():
                    return None
                run_id = match.group(1)
                after = int(parse_qs(url.query).get("after", ["-1"])[0])
                fake.event_reads.append((run_id, after))
                if fake.events_status != 200:
                    return self._send(fake.events_status, {"error": "no_such_run"})
                later = [e for e in fake.events.get(run_id, []) if e["seq"] > after]
                page = later[:fake.page_size]
                answer = {
                    "events": page, "last_seq": page[-1]["seq"] if page else after,
                    "closed": run_id in fake.closed and len(later) <= fake.page_size,
                    "gap": run_id in fake.gap, "more": len(later) > fake.page_size}
                if fake.thinking.get(run_id):
                    answer["thinking"] = fake.thinking[run_id]
                return self._send(200, answer)

            def do_POST(self):  # noqa: N802
                match = re.fullmatch(r"/v1/runs/(run_[0-9a-f]{32})/steer", urlparse(self.path).path)
                if not match:
                    return super().do_POST()
                if not self._authorised():
                    return None
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
                fake.steers.append((match.group(1), body))
                if fake.steer_wait:
                    time.sleep(fake.steer_wait)
                if fake.steer_status != 200:
                    return self._send(fake.steer_status, {"error": {
                        "code": "run_not_accepting_steer"}})
                return self._send(200, {"object": "hermes.run.steer",
                                        "run_id": match.group(1), "accepted": True})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = "http://127.0.0.1:%d" % self.port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def _make(monkeypatch, tmp_path, *, trace="1", reasoning="", steer="1", relay=None):
    monkeypatch.setenv("LO_CONSOLE_CHAT_TRACE_ENABLED", trace)
    monkeypatch.setenv("LO_CONSOLE_CHAT_REASONING_ENABLED", reasoning)
    monkeypatch.setenv("LO_CONSOLE_CHAT_STEER_ENABLED", steer)
    relay = relay or _TraceRelay()
    app = _App(monkeypatch, tmp_path)
    app.engine_on(relay.url)
    app.relay = relay
    return app


@pytest.fixture()
def pwa(monkeypatch, tmp_path):
    app = _make(monkeypatch, tmp_path)
    yield app
    app.stop()
    app.relay.stop()


def _working(ns, text="Check the backups", client_id=None):
    """One owner message the assistant has accepted and is working on: (message id, run id)."""
    ns.relay.hold = True
    message = _send_ok(ns, text, client_id)["message"]
    _drive(ns, until=lambda: _status_of(ns, message["message_id"]) == "working")
    return message["message_id"], ns.relay.run_ids()[-1]


def _message(ns, message_id) -> dict:
    status, answer, _ = _call(ns, "GET", "/api/service-jobs/chat/messages/" + message_id,
                              auth=HUMAN)
    assert status == 200, answer
    return answer["message"]


def _trace(ns, message_id):
    return _call(ns, "GET", "/api/service-jobs/chat/messages/%s/trace" % message_id,
                 auth=HUMAN)


def _steer(ns, message_id, text, client_id="steer-tap-0001"):
    return _call(ns, "POST", "/api/service-jobs/chat/messages/%s/steer" % message_id,
                 {"client_message_id": client_id, "text": text}, auth=HUMAN)


TWO_CALLS = [
    ev(0, "tool.started", at=1.0, tool="terminal", tool_call_id=CALL_A, preview="df -h"),
    ev(1, "tool.started", at=1.5, tool="terminal", tool_call_id=CALL_B,
       preview="systemctl status estate-backup"),
    ev(2, "tool.completed", at=3.25, tool="terminal", tool_call_id=CALL_B, duration=0,
       error=True),
    ev(3, "tool.completed", at=4.0, tool="terminal", tool_call_id=CALL_A, duration=0,
       error=False),
]


# ── off means absent ──────────────────────────────────────────────────────────

def test_with_the_switches_off_nothing_is_read_stored_or_offered(monkeypatch, tmp_path):
    ns = _make(monkeypatch, tmp_path, trace="", steer="")
    try:
        message_id, run_id = _working(ns)
        ns.relay.events[run_id] = list(TWO_CALLS)
        for _ in range(5):
            ns.engine.step()
        page = _messages(ns)
        assert page["features"] == {"trace": False, "reasoning": False, "steer": False}
        assert all(item["trace"] is None for item in page["messages"])
        assert _trace(ns, message_id)[0] == 404
        assert _steer(ns, message_id, "one more thing")[0] == 404
        assert ns.relay.event_reads == [] and ns.relay.steers == []
        with sqlite3.connect(str(ns.tmp / "data" / "chat.sqlite3")) as conn:
            assert conn.execute("SELECT COUNT(*) FROM trace_events").fetchone()[0] == 0
    finally:
        ns.stop()
        ns.relay.stop()


def test_reasoning_on_without_the_trace_is_a_start_up_error(monkeypatch, tmp_path):
    with pytest.raises(ValueError, match="LO_CONSOLE_CHAT_REASONING_ENABLED needs"):
        _make(monkeypatch, tmp_path, trace="", reasoning="1")


def test_nobody_unsigned_reads_a_trace_or_adds_to_a_turn(pwa):
    message_id, _ = _working(pwa)
    assert _call(pwa, "GET", "/api/service-jobs/chat/messages/%s/trace" % message_id)[0] == 401
    assert _call(pwa, "POST", "/api/service-jobs/chat/messages/%s/steer" % message_id,
                 {"client_message_id": "steer-tap-0001", "text": "x"})[0] == 401
    assert pwa.relay.steers == []


# ── the trace of a turn ───────────────────────────────────────────────────────

def test_a_working_turn_shows_its_calls_joined_by_the_harness_call_id(pwa):
    message_id, run_id = _working(pwa)
    cursor = _messages(pwa)["cursor"]
    pwa.relay.events[run_id] = list(TWO_CALLS)
    pwa.engine.step()
    summary = _message(pwa, message_id)["trace"]
    assert (summary["tools"], summary["failed"], summary["events"]) == (2, 1, 4)
    assert "ended" not in summary and summary.get("dropped", 0) == 0
    # The summary rides the ordinary poll: the message changed, so the cursor delivers it.
    changed = _messages(pwa, after=cursor)["messages"]
    assert [item["message_id"] for item in changed] == [message_id]
    assert changed[0]["trace"]["tools"] == 2

    status, trace, _ = _trace(pwa, message_id)
    assert status == 200 and trace["pruned"] is False
    first, second = trace["items"]
    # Two overlapping calls of the SAME tool: each finish went to its own start.
    assert (first["input"], first["state"], first["duration"]) == ("df -h", "ok", 3.0)
    assert (second["input"], second["state"], second["duration"]) == (
        "systemctl status estate-backup", "failed", 1.75)
    assert first["call_id"] == CALL_A and second["call_id"] == CALL_B

    pwa.relay.closed.add(run_id)
    pwa.relay.finish(run_id, "Both checked.")
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "replied")
    summary = _message(pwa, message_id)["trace"]
    assert summary["ended"] is True and summary["closed"] is True
    assert "incomplete" not in summary


def test_a_page_read_twice_is_stored_once_and_each_read_starts_where_the_last_stopped(pwa):
    message_id, run_id = _working(pwa)
    pwa.relay.events[run_id] = TWO_CALLS[:2]
    pwa.engine.step()
    pwa.relay.events[run_id] = list(TWO_CALLS)
    pwa.engine.step()
    pwa.engine.step()
    assert [after for _, after in pwa.relay.event_reads] == [-1, 1, 3]
    # The same page handed in again by hand changes nothing and stamps nothing.
    before = _message(pwa, message_id)
    done = pwa.app.CHAT.store_trace(message_id, run_id, {"events": list(TWO_CALLS),
                                                         "last_seq": 3})
    assert done == {"stored": 0, "dropped": 0, "changed": False}
    assert _message(pwa, message_id)["change"] == before["change"]
    assert len(_trace(pwa, message_id)[1]["items"]) == 2


def test_a_restart_of_the_app_carries_on_from_the_last_event_it_read(pwa, monkeypatch):
    message_id, run_id = _working(pwa)
    pwa.relay.events[run_id] = TWO_CALLS[:2]
    pwa.engine.step()
    pwa.stop()

    restarted = _make(monkeypatch, pwa.tmp, relay=pwa.relay)
    try:
        pwa.relay.events[run_id] = list(TWO_CALLS)
        pwa.relay.event_reads.clear()
        restarted.engine.step()
        assert pwa.relay.event_reads[0] == (run_id, 1)
        status, trace, _ = _trace(restarted, message_id)
        assert status == 200 and [item["state"] for item in trace["items"]] == ["ok", "failed"]
    finally:
        restarted.stop()


def test_what_does_not_fit_the_budget_is_counted_not_silently_cut(pwa):
    chat = pwa.app.chat
    message_id, run_id = _working(pwa)
    extra = 37
    pwa.relay.events[run_id] = [
        ev(n, "tool.started", tool="terminal", preview="step %d" % n)
        for n in range(chat.TRACE_MAX_EVENTS + extra)]
    for _ in range(4):
        pwa.engine.step()
    summary = _message(pwa, message_id)["trace"]
    assert summary["tools"] == chat.TRACE_MAX_EVENTS and summary["dropped"] == extra
    status, trace, _ = _trace(pwa, message_id)
    assert len(trace["items"]) == chat.TRACE_MAX_EVENTS
    assert trace["limits"]["events"] == chat.TRACE_MAX_EVENTS


def test_a_long_text_is_cut_to_the_limit_and_says_so(pwa):
    chat = pwa.app.chat
    message_id, run_id = _working(pwa)
    pwa.relay.events[run_id] = [
        ev(0, "tool.started", tool="terminal", preview="x" * (chat.TRACE_TEXT_CHARS + 50)),
        ev(1, "tool.started", tool="read_file", preview="cut by the relay", cut=["preview"])]
    pwa.engine.step()
    long_one, relay_cut = _trace(pwa, message_id)[1]["items"]
    assert len(long_one["input"]) == chat.TRACE_TEXT_CHARS and long_one["input_cut"] is True
    assert relay_cut["input_cut"] is True


def test_only_the_listed_kinds_and_fields_are_stored(pwa):
    message_id, run_id = _working(pwa)
    pwa.relay.events[run_id] = [
        ev(0, "tool.started", tool="terminal", preview="ls", args={"command": "ls -la /root"},
           output="never a field of this event"),
        ev(1, "message.delta", delta="a piece of the reply"),
        ev(2, "approval.request", command="sudo true"),
        ev(3, "reasoning.available", text="Reasoning is switched off in this app."),
        ev(4, "something.new", text="a kind this app has never heard of")]
    pwa.engine.step()
    with sqlite3.connect(str(pwa.tmp / "data" / "chat.sqlite3")) as conn:
        rows = conn.execute("SELECT kind, data FROM trace_events").fetchall()
    assert [kind for kind, _ in rows] == ["tool.started"]
    assert json.loads(rows[0][1]) == {"tool": "terminal", "preview": "ls"}
    summary = _message(pwa, message_id)["trace"]
    assert summary["reasoning"] == 0 and summary["events"] == 1


def test_reasoning_is_stored_and_shown_only_with_its_own_switch(monkeypatch, tmp_path):
    ns = _make(monkeypatch, tmp_path, reasoning="1")
    try:
        message_id, run_id = _working(ns)
        ns.relay.events[run_id] = [
            ev(0, "reasoning.available", text="The backup unit is the likely cause."),
            ev(1, "tool.started", tool="terminal", tool_call_id=CALL_A, preview="df -h"),
            ev(2, "message.interim", text="Disk is fine; checking the unit next.")]
        ns.engine.step()
        assert _messages(ns)["features"]["reasoning"] is True
        summary = _message(ns, message_id)["trace"]
        assert (summary["reasoning"], summary["notes"], summary["tools"]) == (1, 1, 1)
        items = _trace(ns, message_id)[1]["items"]
        assert [item["type"] for item in items] == ["reasoning", "tool", "note"]
        assert items[0]["text"] == "The backup unit is the likely cause."
    finally:
        ns.stop()
        ns.relay.stop()


def test_a_finish_without_a_start_and_a_start_without_a_finish_are_shown_as_such(pwa):
    message_id, run_id = _working(pwa)
    pwa.relay.events[run_id] = [
        ev(5, "tool.completed", tool="web_search", tool_call_id=CALL_B, error=False),
        ev(6, "tool.started", tool="terminal", tool_call_id=CALL_A, preview="sleep 600"),
        ev(7, "run.cancelled")]
    pwa.relay.gap.add(run_id)
    pwa.engine.step()
    orphan, running, _end = _trace(pwa, message_id)[1]["items"]
    assert orphan["unpaired"] is True and orphan["state"] == "ok" and orphan["input"] == ""
    assert running["state"] == "running"
    assert _message(pwa, message_id)["trace"]["gap"] is True
    # The turn ends with that call never finished: it is not shown as still running.
    pwa.relay.closed.add(run_id)
    pwa.relay.mark(run_id, "cancelled")
    _drive(pwa, until=lambda: _status_of(pwa, message_id) != "working")
    items = _trace(pwa, message_id)[1]["items"]
    assert items[1]["state"] == "unfinished"
    assert items[2] == {"type": "run_end", "word": "cancelled", "text": "",
                        "at": items[2]["at"]}


def test_calls_without_an_id_are_joined_oldest_first_by_tool(pwa):
    message_id, run_id = _working(pwa)
    pwa.relay.events[run_id] = [
        ev(0, "tool.started", at=1.0, tool="terminal", preview="first"),
        ev(1, "tool.started", at=2.0, tool="terminal", preview="second"),
        ev(2, "tool.completed", at=5.0, tool="terminal", duration=1.25, error=False)]
    pwa.engine.step()
    first, second = _trace(pwa, message_id)[1]["items"]
    # The assistant's own duration is used when it gives one.
    assert (first["input"], first["state"], first["duration"]) == ("first", "ok", 1.25)
    assert (second["input"], second["state"]) == ("second", "running")


def test_a_turn_that_ends_before_its_stream_was_read_to_the_end_says_incomplete(pwa):
    message_id, run_id = _working(pwa)
    pwa.relay.events[run_id] = TWO_CALLS[:1]
    pwa.engine.step()
    # The assistant dropped the run's events (a restart of its): the read is refused from now on.
    pwa.relay.events_status = 404
    pwa.relay.finish(run_id, "Done.")
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "replied")
    summary = _message(pwa, message_id)["trace"]
    assert summary["ended"] is True and summary["incomplete"] is True
    assert _trace(pwa, message_id)[1]["items"][0]["state"] == "unfinished"
    # The reply itself is whole: the trace never costs the turn.
    assert _transcript(pwa)[-1]["text"] == "Done."


def test_a_relay_that_cannot_give_events_never_delays_or_fails_the_turn(pwa):
    pwa.relay.events_status = 502
    message_id, run_id = _working(pwa)
    pwa.relay.finish(run_id, "Still answered.")
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "replied")
    assert _message(pwa, message_id)["trace"] is None
    status, trace, _ = _trace(pwa, message_id)
    assert status == 200 and trace["items"] == [] and trace["summary"] == {}


def test_a_retry_is_a_new_run_under_the_same_message(pwa):
    message_id, run_id = _working(pwa)
    pwa.relay.events[run_id] = TWO_CALLS[:1]
    pwa.engine.step()
    pwa.relay.closed.add(run_id)
    pwa.relay.mark(run_id, "failed", error="model timeout", last_event="tool.started")
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "unknown")
    status, _, _ = _call(pwa, "POST", "/api/service-jobs/chat/messages/%s/retry" % message_id,
                         {}, auth=HUMAN)
    assert status == 200
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "working")
    second = pwa.relay.run_ids()[-1]
    assert second != run_id
    pwa.relay.events[second] = [ev(0, "tool.started", tool="terminal", preview="again")]
    pwa.engine.step()
    assert (second, -1) in pwa.relay.event_reads
    kinds = [item["type"] for item in _trace(pwa, message_id)[1]["items"]]
    assert kinds == ["tool", "run_break", "tool"]


def test_detail_is_kept_for_the_newest_turns_and_older_ones_keep_their_counts(pwa, monkeypatch):
    monkeypatch.setattr(pwa.app.chat, "TRACE_KEEP_TURNS", 2)
    ids = []
    for n in range(3):
        message_id, run_id = _working(pwa, "Turn %d" % n)
        pwa.relay.events[run_id] = [ev(0, "tool.started", tool="terminal", preview="t%d" % n)]
        pwa.relay.closed.add(run_id)
        pwa.engine.step()
        pwa.relay.finish(run_id, "ok")
        _drive(pwa, until=lambda: _status_of(pwa, message_id) == "replied")
        ids.append(message_id)
    oldest = _trace(pwa, ids[0])[1]
    assert oldest["pruned"] is True and oldest["items"] == []
    assert oldest["summary"]["tools"] == 1          # the count outlives the detail
    assert [len(_trace(pwa, mid)[1]["items"]) for mid in ids[1:]] == [1, 1]


def test_a_trace_is_only_of_an_owner_message(pwa):
    message_id, run_id = _working(pwa)
    pwa.relay.finish(run_id, "A reply")
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "replied")
    reply = _transcript(pwa)[-1]
    assert reply["author"] == "assistant"
    assert _trace(pwa, reply["message_id"])[0] == 404
    assert _trace(pwa, "msg_" + "0" * 16)[0] == 404


# ── adding to a turn while the assistant works ────────────────────────────────────────

def test_an_addition_reaches_the_run_of_that_message_once_and_says_added(pwa):
    message_id, run_id = _working(pwa)
    status, answer, _ = _steer(pwa, message_id, "Also check the tape job.")
    assert status == 200 and answer["replayed"] is False
    steer = answer["message"]
    assert (steer["kind"], steer["author"], steer["status"]) == ("steer", "owner", "added")
    assert steer["reply_to"] == message_id and steer["text"] == "Also check the tape job."
    assert pwa.relay.steers == [(run_id, {"input": "Also check the tape job."})]
    # A double tap and a second device with the same id: one row, and nothing sent again.
    status, again, _ = _steer(pwa, message_id, "Also check the tape job.")
    assert status == 200 and again["replayed"] is True
    assert again["message"]["message_id"] == steer["message_id"]
    assert len(pwa.relay.steers) == 1
    # The same id for other words is refused, and those words are not stored.
    status, refused, _ = _steer(pwa, message_id, "Different words")
    assert status == 409 and refused["error"] == "client_message_id_conflict"
    # It is part of the conversation, after the message it adds to, and it is not a turn.
    transcript = _transcript(pwa)
    assert [item["kind"] for item in transcript] == ["text", "steer"]
    assert len(pwa.relay.submits) == 1
    pwa.relay.finish(run_id, "Backups and tape both fine.")
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "replied")
    assert len(pwa.relay.submits) == 1 and len(pwa.relay.run_ids()) == 1
    assert [item["author"] for item in _transcript(pwa)] == ["owner", "owner", "assistant"]


def test_an_addition_the_assistant_refuses_keeps_its_text_and_says_nothing_was_added(pwa):
    message_id, _ = _working(pwa)
    pwa.relay.steer_status = 409
    status, answer, _ = _steer(pwa, message_id, "Too late for this turn")
    assert status == 200
    steer = answer["message"]
    assert steer["status"] == "not_added" and steer["text"] == "Too late for this turn"
    assert steer["status_detail"] == pwa.app.chat.STEER_REFUSED
    # Nothing is sent again on its own, and the same press again replays the stored outcome.
    assert _steer(pwa, message_id, "Too late for this turn")[1]["message"]["status"] == "not_added"
    assert len(pwa.relay.steers) == 1


def test_an_addition_that_never_reached_the_assistant_says_so(pwa):
    message_id, _ = _working(pwa)
    pwa.relay.steer_status = 502
    steer = _steer(pwa, message_id, "Did this arrive?")[1]["message"]
    assert steer["status"] == "not_added"
    assert steer["status_detail"] == pwa.app.chat.STEER_NOT_REACHED


def test_an_addition_with_no_answer_is_unconfirmed_and_is_not_repeated(pwa, monkeypatch):
    monkeypatch.setattr(pwa.app.chat, "STEER_TIMEOUT_S", 0.3)
    message_id, _ = _working(pwa)
    pwa.relay.steer_wait = 1.0
    status, answer, _ = _steer(pwa, message_id, "Lost on the way back")
    assert status == 200 and answer["message"]["status"] == "unconfirmed"
    assert answer["message"]["status_detail"] == pwa.app.chat.STEER_UNCONFIRMED
    for _ in range(5):
        pwa.engine.step()
    assert len(pwa.relay.steers) == 1


def test_there_is_nothing_to_add_to_when_the_assistant_is_not_working_on_the_message(pwa):
    message_id, run_id = _working(pwa)
    pwa.relay.finish(run_id, "Finished already.")
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "replied")
    status, refused, _ = _steer(pwa, message_id, "One more thing")
    assert status == 409 and refused["error"] == "not_running"
    assert pwa.relay.steers == []
    assert [item["kind"] for item in _transcript(pwa)] == ["text", "text"]
    # An addition names an owner message with a turn: not a reply, not another addition.
    reply = _transcript(pwa)[-1]["message_id"]
    assert _steer(pwa, reply, "x", "steer-tap-0002")[0] == 404


def test_a_message_still_waiting_its_turn_cannot_be_added_to(pwa):
    first, _ = _working(pwa, "First")
    second = _send_ok(pwa, "Second, queued behind the first")["message"]["message_id"]
    pwa.engine.step()
    assert _status_of(pwa, second) == "saved"
    assert _steer(pwa, second, "for the queued one")[0] == 409
    assert pwa.relay.steers == []
    assert first != second


def test_one_run_takes_a_bounded_number_of_additions(pwa):
    chat = pwa.app.chat
    message_id, _ = _working(pwa)
    for n in range(chat.STEER_MAX_PER_RUN):
        assert _steer(pwa, message_id, "addition %d" % n, "steer-tap-%04d" % n)[0] == 200
    status, refused, _ = _steer(pwa, message_id, "one too many", "steer-tap-9999")
    assert status == 429 and refused["limit"] == chat.STEER_MAX_PER_RUN
    assert len(pwa.relay.steers) == chat.STEER_MAX_PER_RUN


@pytest.mark.parametrize("body", [
    {"text": "no id"}, {"client_message_id": "steer-tap-0001"},
    {"client_message_id": "steer-tap-0001", "text": ""},
    {"client_message_id": "short", "text": "x"},
    {"client_message_id": "steer-tap-0001", "text": "x", "run_id": "run_" + "c" * 32},
    {"client_message_id": "steer-tap-0001", "text": "x", "attachments": []}])
def test_a_malformed_addition_is_refused_and_nothing_is_sent(pwa, body):
    message_id, _ = _working(pwa)
    status, _, _ = _call(pwa, "POST", "/api/service-jobs/chat/messages/%s/steer" % message_id,
                         body, auth=HUMAN)
    assert status == 400
    assert pwa.relay.steers == []


def test_an_addition_longer_than_the_limit_is_refused_with_the_limit(pwa):
    chat = pwa.app.chat
    message_id, _ = _working(pwa)
    status, refused, _ = _steer(pwa, message_id, "x" * (chat.STEER_MAX_TEXT + 1))
    assert status == 400 and refused["limit"] == chat.STEER_MAX_TEXT
    assert pwa.relay.steers == []


def test_an_addition_the_assistant_never_read_is_marked_when_its_run_ends_holding_it(pwa):
    message_id, run_id = _working(pwa)
    read = _steer(pwa, message_id, "It read this one", "steer-tap-0001")[1]["message"]
    unread = _steer(pwa, message_id, "It never got to this", "steer-tap-0002")[1]["message"]
    assert read["status"] == unread["status"] == "added"
    pwa.relay.runs[run_id]["pending_steer"] = "It never got to this"
    original = pwa.relay.server.RequestHandlerClass.do_GET

    def with_pending(handler):          # the sibling fake does not publish this field
        if handler.path == "/v1/runs/" + run_id:
            return handler._send(200, {"object": "hermes.run", "run_id": run_id,
                                       "status": "completed", "session_id": run_id,
                                       "output": "Done.", "pending_steer":
                                       "It never got to this"})
        return original(handler)

    pwa.relay.server.RequestHandlerClass.do_GET = with_pending
    _drive(pwa, until=lambda: _status_of(pwa, message_id) == "replied")
    by_id = {item["message_id"]: item for item in _transcript(pwa)}
    assert by_id[read["message_id"]]["status"] == "added"
    assert by_id[unread["message_id"]]["status"] == "not_added"
    assert by_id[unread["message_id"]]["status_detail"] == pwa.app.chat.STEER_UNREAD


def test_an_addition_being_handed_over_when_the_app_stopped_is_unconfirmed_afterwards(pwa):
    message_id, _ = _working(pwa)
    begun = pwa.app.CHAT.steer_begin(message_id, {"client_message_id": "steer-tap-0001",
                                                  "text": "The app stopped here"})
    assert begun["message"]["status"] == "saved"
    # While one is being handed over, a second is refused rather than racing it.
    assert _steer(pwa, message_id, "A second one", "steer-tap-0002")[0] == 409
    assert pwa.app.CHAT.steer_recover() == 1
    row = _message(pwa, begun["message"]["message_id"])
    assert row["status"] == "unconfirmed"
    assert row["status_detail"] == pwa.app.chat.STEER_UNCONFIRMED
    assert pwa.relay.steers == []


def test_an_addition_is_not_work_to_send_again(pwa):
    message_id, _ = _working(pwa)
    pwa.relay.steer_status = 409
    steer = _steer(pwa, message_id, "Refused")[1]["message"]
    status, refused, _ = _call(
        pwa, "POST", "/api/service-jobs/chat/messages/%s/retry" % steer["message_id"], {},
        auth=HUMAN)
    assert status == 409 and refused["error"] == "not_retryable"


# ── what a tool returned, and the model's thinking ─────────────────

def test_what_a_tool_returned_is_kept_with_what_was_left_out(pwa):
    message_id, run_id = _working(pwa)
    pwa.relay.events[run_id] = [
        ev(0, "tool.started", tool="terminal", tool_call_id=CALL_A, preview="seq 1 3000"),
        ev(1, "tool.completed", tool="terminal", tool_call_id=CALL_A, preview="",
           output="1 2 3", output_tail="2999 3000", output_len=13893, output_omitted=8893),
        ev(2, "tool.started", tool="read_file", tool_call_id=CALL_B, preview="notes.txt"),
        ev(3, "tool.completed", tool="read_file", tool_call_id=CALL_B, preview="")]
    pwa.engine.step()
    first, second = _trace(pwa, message_id)[1]["items"]
    assert (first["result"], first["result_tail"]) == ("1 2 3", "2999 3000")
    assert (first["result_len"], first["result_omitted"], first["result_cut"]) == (13893, 8893, True)
    # A call with nothing kept shows nothing kept: it is not given another call's result.
    assert second["result"] == "" and "result_tail" not in second


def test_the_models_thinking_is_stored_beside_the_events_and_placed_by_its_time(monkeypatch,
                                                                                tmp_path):
    ns = _make(monkeypatch, tmp_path, reasoning="1")
    try:
        message_id, run_id = _working(ns)
        ns.relay.events[run_id] = [
            ev(0, "tool.started", at=10, tool="terminal", tool_call_id=CALL_A, preview="df -h"),
            ev(1, "tool.completed", at=12, tool="terminal", tool_call_id=CALL_A, preview="")]
        ns.relay.thinking[run_id] = [
            {"id": "turn:1", "at": 1795690000.0 + 9, "text": "Check the disk first.", "len": 21,
             "omitted": 0},
            {"id": "turn:2", "at": 1795690000.0 + 13, "text": "Disk is fine", "live": True}]
        ns.engine.step()
        summary = _message(ns, message_id)["trace"]
        assert (summary["reasoning"], summary["tools"]) == (2, 1)
        items = _trace(ns, message_id)[1]["items"]
        # Before the call it led to, and after the call it followed: its own time decides.
        assert [item["type"] for item in items] == ["reasoning", "tool", "reasoning"]
        assert items[0]["text"] == "Check the disk first." and items[0]["live"] is False
        assert items[2]["live"] is True
        # The block that was still being thought has grown and finished: it replaces itself.
        ns.relay.thinking[run_id][1] = {
            "id": "turn:2", "at": 1795690000.0 + 13, "text": "Disk is fine; the unit failed.",
            "tail": "so restart it", "len": 9000, "omitted": 3000}
        ns.engine.step()
        items = _trace(ns, message_id)[1]["items"]
        assert [item["type"] for item in items] == ["reasoning", "tool", "reasoning"]
        assert items[2]["text"] == "Disk is fine; the unit failed."
        assert (items[2]["tail"], items[2]["omitted"], items[2]["live"]) == ("so restart it", 3000,
                                                                              False)
        assert _message(ns, message_id)["trace"]["reasoning"] == 2
    finally:
        ns.stop()
        ns.relay.stop()


def test_thinking_is_not_stored_while_the_reasoning_switch_is_off(pwa):
    message_id, run_id = _working(pwa)
    pwa.relay.events[run_id] = [ev(0, "tool.started", tool="terminal", preview="ls")]
    pwa.relay.thinking[run_id] = [{"id": "turn:1", "at": 1795690000.5, "text": "Not for this app."}]
    pwa.engine.step()
    with sqlite3.connect(str(pwa.tmp / "data" / "chat.sqlite3")) as conn:
        kinds = [row[0] for row in conn.execute("SELECT kind FROM trace_events")]
    assert kinds == ["tool.started"]


# ── the operator's requirements go with each message ──────────────────

def test_the_owners_requirements_are_sent_as_that_turns_instructions(monkeypatch, tmp_path):
    held = tmp_path / "settings.json"
    held.write_text(json.dumps({"requirements": [
        {"id": "rq_0123456789ab", "text": "Answer in British English.", "on": True},
        {"id": "rq_ba9876543210", "text": "Switched off, so never sent.", "on": False}]}))
    monkeypatch.setenv("LO_CONSOLE_PREFERENCES_FILE", str(held))
    ns = _make(monkeypatch, tmp_path)
    try:
        _working(ns)
        wanted = ns.relay.submits[-1]["instructions"]
        assert "1. Answer in British English." in wanted
        assert "Switched off" not in wanted
        # The frame every time: a requirement is a preference, never a permission.
        assert "never widen what you may do" in wanted
    finally:
        ns.stop()
        ns.relay.stop()


def test_a_message_without_requirements_is_the_request_it_always_was(pwa):
    _working(pwa)
    assert pwa.relay.submits[-1]["fields"] == ["input"]


# ── the limit is bytes, as it is documented ──────────

def _stored_bytes(ns, message_id):
    import sqlite3
    conn = sqlite3.connect(str(ns.app.CHAT_DB))
    try:
        rows = conn.execute("SELECT data FROM trace_events WHERE message_id=?", (message_id,)).fetchall()
    finally:
        conn.close()
    return sum(len(row[0].encode("utf-8")) for row in rows), len(rows)


def test_the_trace_limit_counts_bytes_not_characters(pwa, monkeypatch):
    """A 400-byte ceiling and one event of non-ASCII text: it used to be stored as 762 bytes
    with zero dropped, because both SQLite's LENGTH and Python's len count characters."""
    chat = pwa.app.chat
    monkeypatch.setattr(chat, "TRACE_MAX_BYTES", 400)
    message_id, run_id = _working(pwa)
    wide = "é" * 350                                           # 350 characters, 700 bytes
    done = pwa.app.CHAT.store_trace(message_id, run_id, {"events": [
        ev(0, "tool.started", at=10, tool="terminal", tool_call_id=CALL_A, preview=wide)],
        "last_seq": 0})
    assert (done["stored"], done["dropped"]) == (0, 1)
    assert _stored_bytes(pwa, message_id) == (0, 0)
    small = pwa.app.CHAT.store_trace(message_id, run_id, {"events": [
        ev(1, "tool.started", at=11, tool="terminal", tool_call_id=CALL_B, preview="é" * 40)],
        "last_seq": 1})
    assert (small["stored"], small["dropped"]) == (1, 0)
    held, count = _stored_bytes(pwa, message_id)
    assert count == 1 and held <= 400
    again = pwa.app.CHAT.store_trace(message_id, run_id, {"events": [
        ev(2, "tool.started", at=12, tool="terminal", tool_call_id=CALL_A, preview="é" * 150)],
        "last_seq": 2})
    assert (again["stored"], again["dropped"]) == (0, 1)       # what is held is counted in bytes too
    assert _stored_bytes(pwa, message_id)[0] <= 400


def test_a_thinking_block_that_grows_past_the_limit_keeps_the_version_held(monkeypatch, tmp_path):
    ns = _make(monkeypatch, tmp_path, reasoning="1")
    try:
        chat = ns.app.chat
        monkeypatch.setattr(chat, "TRACE_MAX_BYTES", 300)
        message_id, run_id = _working(ns)
        first = {"id": "turn:1", "at": 1795690000.0, "text": "é" * 60, "live": True}
        assert ns.app.CHAT.store_trace(message_id, run_id, {"events": [], "thinking": [first]})["stored"] == 1
        before = _stored_bytes(ns, message_id)
        grown = dict(first, text="é" * 400)
        done = ns.app.CHAT.store_trace(message_id, run_id, {"events": [], "thinking": [grown]})
        assert (done["stored"], done["dropped"]) == (0, 1)
        assert _stored_bytes(ns, message_id) == before and before[0] <= 300
    finally:
        ns.stop()
