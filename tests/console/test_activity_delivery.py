"""One lost acknowledgment must not freeze the live view.

The launcher on the worker host publishes a headless session's activity lines to the console
on the console host. The sender and the receiver are deployed separately, so this test wires
the real sender (``launcher.py``: ``post_activity`` and ``ActivityFeed``) to the real receiver
(``inbox.py``: ``publish_activity``) over a real SQLite file and a fake socket, and never
touches the network or a real agent.

The property under test is what the operator needs: the two sides agree on which sequence
numbers the receiver durably holds, so the sender removes only those, a reply that was lost
or cannot be read removes nothing, and a line queued behind a lost reply is delivered once,
in order, without waiting for more output.
"""
from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import urllib.error

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]
LAUNCHER = REPO / "local_observe" / "console" / "launcher.py"
INBOX = REPO / "local_observe" / "console" / "inbox.py"

#: A run token, built from pieces so no scanner reads it as a live credential.
RUN_TOKEN = "fedcba987654" + "3210fedcba98" + "76543210fedc"        # gitleaks:allow
RUN_ID = "run_0123456789abcdef"
SESSION_ID = "session-claude-20261121T120000Z"
STAMP = "2026-11-21T12:00:01Z"


def _line(seq: int, text: str = "") -> dict:
    """One step in the wire contract's form."""
    return {"seq": seq, "at": STAMP, "kind": "command", "text": text or f"step {seq}"}


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


launcher = _load("console_launcher_activity_delivery", LAUNCHER)
inbox = _load("assistant_inbox_activity_delivery", INBOX)


class App:
    """The real receiver over a temporary database: a job, a run, and its own store."""

    def __init__(self, path) -> None:
        self.store = inbox.Inbox(path)
        minted = self.store.mint_token(title="Fixture re-review", host="host-b",
                                      session=SESSION_ID, label="fixture")
        self.job_id = minted["job_id"]
        self.run_id = self.store.register_run(self.job_id, {
            "agent_kind": "claude", "title": "Fixture re-review", "host": "host-b",
            "launch_mode": "local", "run_id": RUN_ID})["run"]["run_id"]

    def publish(self, payload):
        """What the route does after it authenticates the run token."""
        return self.store.publish_activity(self.job_id, self.run_id, payload)

    def lines(self):
        return self.store.run_activity(self.run_id, 0)["lines"]

    def seqs(self):
        return [line["seq"] for line in self.lines()]


class Reply(io.BytesIO):
    """``http.client.HTTPResponse`` as ``post_activity`` reads it: a context manager."""

    status = 200


class Transport:
    """The one socket between the launcher and the app, with the faults a real one has.

    Every request reaches the real ``publish_activity`` first, exactly as the route stores
    the lines before it writes its answer; a fault then decides what the sender sees back.
    """

    def __init__(self, app: App) -> None:
        self.app = app
        self.requests: list = []
        self.auth: list = []
        #: One fault per request, consumed in order: ``lost_reply``, ``disconnect``,
        #: ``garbage``, ``implausible``, ``old_receiver`` or ``None``.
        self.faults: list = []

    def open(self, request, timeout=None):
        payload = json.loads(request.data.decode("utf-8"))
        self.requests.append(payload)
        self.auth.append(request.get_header("Authorization"))
        fault = self.faults.pop(0) if self.faults else None
        if fault == "disconnect":
            raise urllib.error.URLError("the connection was reset")
        try:
            answer = self.app.publish(payload)
        except inbox.InboxError as exc:
            raise urllib.error.HTTPError(
                request.full_url, exc.status, exc.error, {},
                io.BytesIO(json.dumps({"error": exc.error}).encode("utf-8"))) from exc
        body = json.dumps(answer).encode("utf-8")
        if fault == "lost_reply":
            raise urllib.error.URLError("the answer arrived after the connection closed")
        if fault == "garbage":
            body = b"<html><body>502 Bad Gateway</body></html>"
        elif fault == "implausible":
            body = json.dumps({"accepted": 10_000, "last_seq": 10_000}).encode("utf-8")
        elif fault == "old_receiver":
            body = json.dumps({"accepted": answer["accepted"],
                               "last_seq": answer["last_seq"]}).encode("utf-8")
        return Reply(body)


class Delivery:
    """One feed and the receiver on the other end of its transport."""

    def __init__(self, feed, app: App, transport: Transport) -> None:
        self.feed = feed
        self.app = app
        self.transport = transport

    def queue(self, first: int, last: int, *, kind: str = "command") -> None:
        for seq in range(first, last + 1):
            self.feed.add(kind, f"step {seq}")


@pytest.fixture()
def delivery(monkeypatch, tmp_path):
    state = tmp_path / "state"
    monkeypatch.setenv("LO_CONSOLE_LAUNCHER_STATE_DIR", str(state))
    monkeypatch.setenv("LO_CONSOLE_LAUNCHER_BASE", "https://harness.invalid")
    paths = launcher.Paths()
    directory = pathlib.Path(paths.supervisor_dir(SESSION_ID))
    directory.mkdir(parents=True, exist_ok=True)
    token = directory / "run.token"
    token.write_text(RUN_TOKEN + "\n", encoding="utf-8")
    log = pathlib.Path(paths.session_dir(SESSION_ID)) / "session.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("", encoding="utf-8")
    app = App(tmp_path / "inbox.sqlite3")
    transport = Transport(app)
    monkeypatch.setattr(launcher, "ACTIVITY_OPENER", transport)
    record = {"id": SESSION_ID, "run_id": app.run_id, "agent": "claude",
              "title": "Fixture re-review", "started_at": "2026-11-21T12:00:00Z",
              "minutes": 60, "budget_usd": 5.0, "effort": "high", "model": "",
              "deadline": "2026-11-21T13:00:00Z", "log": str(log),
              "token_file": str(token)}
    return Delivery(launcher.ActivityFeed(paths, SESSION_ID, record), app, transport)


# ── a reply lost after the lines were stored ──────────────────────────────────────────────

def test_a_lost_reply_holds_nothing_back_and_the_last_line_arrives_once(delivery):
    """Fifty lines stored, the answer lost, then line 51: it arrives once and in order."""
    delivery.queue(1, 50)
    delivery.transport.faults.append("lost_reply")
    assert delivery.feed.send(force=True)["posted"] is False
    assert [line["seq"] for line in delivery.feed.queued] == list(range(1, 51))
    assert delivery.app.seqs() == list(range(1, 51))      # the receiver did store them

    # The operator gets no more output: the queued final line must still go, and the retried
    # batch must not be stored a second time.
    delivery.feed.add("note", "the last line")
    assert delivery.feed.send(force=True)["posted"] is True
    assert [line["seq"] for line in delivery.feed.queued] == [51]
    assert delivery.feed.tick(force=True)["accepted"] == 1
    assert delivery.feed.queued == []

    lines = delivery.app.lines()
    assert [line["seq"] for line in lines] == list(range(1, 52))
    assert lines[-1]["text"] == "the last line"
    assert len(lines) == 51                               # nothing duplicated
    assert delivery.app.store.run_activity(
        delivery.app.run_id, 0)["last_seq"] == 51


def test_a_full_duplicate_batch_is_confirmed_and_the_queue_drains(delivery):
    """Every line is already held: the receipt names them, so the batch is removed."""
    delivery.queue(1, 50)
    payload = {"lines": delivery.feed.queued[:50], "stats": {}}
    delivery.app.publish(payload)                         # out of band, as a lost reply does
    assert delivery.app.seqs() == list(range(1, 51))

    answer = delivery.feed.send(force=True)
    assert answer["posted"] is True and answer["accepted"] == 50
    assert delivery.feed.queued == []
    assert delivery.app.seqs() == list(range(1, 51))      # still stored once each
    assert delivery.transport.requests[-1]["lines"] == payload["lines"]


def test_a_partial_overlap_confirms_only_what_is_held(delivery):
    """Lines 1-30 are held already; 31-50 are new; the receipt confirms all fifty."""
    delivery.queue(1, 50)
    batch = delivery.feed.queued[:50]
    delivery.app.publish({"lines": batch[:30], "stats": {}})
    answer = delivery.feed.send(force=True)
    assert answer["posted"] is True and answer["accepted"] == 50
    assert delivery.feed.queued == []
    assert delivery.app.seqs() == list(range(1, 51))


def test_a_gap_stays_queued_while_the_lines_around_it_are_confirmed(delivery):
    """Removal is by sequence number, not prefix: an unconfirmed line the app could still
    take stays queued while the lines after it go."""
    delivery.queue(1, 6)

    def partial(base, run_id, token_file, payload):
        seqs = [line["seq"] for line in payload["lines"]]
        return {"ok": True, "receipt": {"accepted": len(seqs) - 2, "last_seq": seqs[-1],
                                         "held": [seq for seq in seqs if seq not in (2, 3)],
                                         "oldest_seq": 1}}

    delivery.feed.post = partial
    answer = delivery.feed.send(force=True)
    assert answer["posted"] is True and answer["accepted"] == 4
    assert [line["seq"] for line in delivery.feed.queued] == [2, 3]
    assert delivery.feed.dropped == 0


def test_a_line_past_the_apps_cap_is_dropped_and_never_blocks_the_queue(delivery):
    """A line older than everything the app still keeps can never be shown. It leaves the
    queue counted as dropped, so it cannot hold the front of the queue for ever."""
    for seq in range(4, 322, 50):                 # fill the run's cap: it now holds 22..321
        delivery.app.publish({"lines": [_line(item) for item in
                                         range(seq, min(seq + 50, 322))], "stats": {}})
    delivery.feed.seq = 19                        # the start stages already took 1..19
    delivery.queue(20, 25)
    answer = delivery.feed.send(force=True)
    assert answer["posted"] is True and answer["accepted"] == 4
    assert answer["dropped"] == 2 and delivery.feed.dropped == 2
    assert delivery.feed.queued == [] and delivery.feed.sent == 4
    assert delivery.app.seqs()[-4:] == [318, 319, 320, 321]
    assert 20 not in delivery.app.seqs() and 22 in delivery.app.seqs()


# ── receipts that must not be believed ────────────────────────────────────────────────────

@pytest.mark.parametrize("fault", ["garbage", "implausible"])
def test_an_unreadable_or_implausible_success_reply_removes_nothing(delivery, fault, capsys):
    """A 200 whose body is not a receipt keeps the batch, and the retry delivers it once."""
    delivery.queue(1, 5)
    delivery.transport.faults.append(fault)
    assert delivery.feed.send(force=True)["posted"] is False
    assert [line["seq"] for line in delivery.feed.queued] == [1, 2, 3, 4, 5]
    assert delivery.feed.sent == 0
    assert "could not be read as a receipt" in capsys.readouterr().err

    assert delivery.feed.send(force=True)["accepted"] == 5
    assert delivery.feed.queued == []
    assert delivery.app.seqs() == [1, 2, 3, 4, 5]


def test_a_disconnect_keeps_the_lines_for_the_next_tick(delivery):
    """A request that never arrived is retried, and the lines are stored once."""
    delivery.queue(1, 3)
    delivery.transport.faults.append("disconnect")
    assert delivery.feed.send(force=True)["posted"] is False
    assert delivery.app.seqs() == []
    assert len(delivery.feed.queued) == 3
    assert delivery.feed.tick(force=True)["accepted"] == 3
    assert delivery.feed.queued == []
    assert delivery.app.seqs() == [1, 2, 3]


def test_the_final_drain_at_session_exit_delivers_every_queued_line(delivery):
    """After a lost reply, ``finish`` delivers the rest and the outcome note, in order."""
    delivery.queue(1, 50)
    delivery.transport.faults.append("lost_reply")
    assert delivery.feed.send(force=True)["posted"] is False
    delivery.queue(51, 60)
    delivery.feed.finish("finished")

    assert delivery.feed.queued == []
    lines = delivery.app.lines()
    assert [line["seq"] for line in lines] == list(range(1, 62))
    assert lines[-1]["seq"] == 61 and lines[-1]["text"] == "finished"
    assert lines[50]["seq"] == 51 and lines[50]["text"] == "step 51"


# ── the two sides are deployed separately, so both old directions still work ─────────────

def test_a_new_sender_copes_with_an_old_receiver_reply(delivery):
    """An old reply carries only ``accepted`` and ``last_seq``: the sender still drains."""
    delivery.queue(1, 50)
    delivery.transport.faults.append("lost_reply")
    assert delivery.feed.send(force=True)["posted"] is False
    delivery.feed.add("note", "the last line")

    # The duplicate batch is answered in the old shape; its newest held sequence is 50.
    delivery.transport.faults.append("old_receiver")
    assert delivery.feed.send(force=True)["posted"] is True
    assert [line["seq"] for line in delivery.feed.queued] == [51]
    assert delivery.feed.send(force=True)["accepted"] == 1
    assert delivery.feed.queued == []
    assert delivery.app.seqs() == list(range(1, 52))


def test_a_new_receiver_still_answers_an_old_sender_request(delivery):
    """The old sender's payload and the two fields it reads are unchanged in meaning."""
    lines = [_line(seq) for seq in range(1, 51)]

    def old_sender(queue, answer):
        """The older sender's rule: drop the accepted prefix of the queue."""
        del queue[:int(answer.get("accepted", len(queue)))]

    first = delivery.app.publish({"lines": lines, "stats": {}})
    assert first["accepted"] == 50 and first["last_seq"] == 50
    queue = list(lines)
    old_sender(queue, first)
    assert queue == []

    # A replay stores nothing twice and says so in the field the old sender reads.
    replay = delivery.app.publish({"lines": lines, "stats": {}})
    assert replay["accepted"] == 0 and replay["last_seq"] == 50
    assert set(replay) >= {"accepted", "last_seq"}
    assert delivery.app.seqs() == list(range(1, 51))


def test_the_receiver_names_the_requested_lines_it_holds(delivery):
    """The reply says which requested sequence numbers are durably held, duplicates too."""
    lines = [_line(seq) for seq in range(1, 4)]
    token = delivery.feed.token_file

    def read_reply(payload):
        return launcher.post_activity("https://harness.invalid", RUN_ID, token, payload)["receipt"]

    first = read_reply({"lines": lines, "stats": {}})
    assert first["held"] == [1, 2, 3]
    replay = read_reply({"lines": lines, "stats": {}})
    assert replay["accepted"] == 0 and replay["held"] == [1, 2, 3]
    # A line the cap has already dropped is not claimed as held.
    for start in range(4, 322, 50):
        delivery.app.publish({"lines": [_line(seq) for seq in
                                         range(start, min(start + 50, 322))], "stats": {}})
    late = delivery.app.publish({"lines": [_line(1)], "stats": {}})
    assert late == {"accepted": 0, "last_seq": 321, "held": [], "oldest_seq": 22}
