"""Runtime approval recovery with the relay and harness still running."""
import sqlite3

import test_acceptance as a


def test_answer_after_rename_and_restart_keeps_one_receipt(tmp_path, monkeypatch):
    service = a._Installation(monkeypatch, tmp_path)
    try:
        app = service.console
        desktop = a._sign_in(app, a.DESKTOP)
        mid = a._send_ok(app, "/approve rotate report", "accept-restart-0001")["message"]["message_id"]
        a._drive(app, until=lambda: a._messages(app, cookie=desktop)["approval"] is not None)
        offered = a._messages(app, cookie=desktop)["approval"]
        history = a._transcript(app)
        assert a._call(app, "POST", "/api/service-jobs/assistant-name",
                       {"display_name": "Marlow"}, cookie=desktop)[0] == 200
        app.stop()
        service.console = app = a._App(monkeypatch, tmp_path, push=False)
        app.engine_on("http://127.0.0.1:%d" % service.relay.server_address[1])
        phone = a._sign_in(app, a.PHONE)
        assert a._threads(app)["threads"][0]["title"] == "Marlow"
        assert a._transcript(app) == history
        a._drive(app, until=lambda: a._messages(app, cookie=phone)["approval"] is not None)
        resumed = a._messages(app, cookie=phone)["approval"]
        assert resumed["since"] >= offered["since"]
        assert dict(resumed, since=offered["since"]) == offered
        path = "/api/service-jobs/chat/messages/%s/approval" % mid
        answer = {k: offered[k] for k in ("run_id", "request_id", "generation")}
        answer.update(message_id=mid, choice="once")
        approvals = []
        send = app.app.CHAT_ENGINE.relay.approve

        def traced(*args):
            approvals.append(args)
            return send(*args)

        monkeypatch.setattr(app.app.CHAT_ENGINE.relay, "approve", traced)
        assert a._call(app, "POST", path, answer, cookie=phone)[0] == 200
        assert a._call(app, "POST", path, answer, cookie=phone)[0] == 409
        a._drive(app, until=lambda: a._status_of(app, mid) == "replied")
        replies = [m for m in a._transcript(app) if m.get("reply_to") == mid]
        assert len(replies) == 1 and replies[0]["text"].startswith("Allowed (once)")
        assert a._messages(app, cookie=phone)["approval"] is None
        assert approvals == [(offered["run_id"], offered["request_id"], "once", offered["generation"])]
        completed = a._transcript(app)
        app.stop()
        service.console = app = a._App(monkeypatch, tmp_path, push=False)
        app.engine_on("http://127.0.0.1:%d" % service.relay.server_address[1])
        other = a._sign_in(app, a.DESKTOP)
        a._drive(app, steps=2)
        assert a._messages(app, cookie=other)["approval"] is None
        assert a._transcript(app) == completed
        assert a._call(app, "POST", path, answer, cookie=other)[0] == 409
        with sqlite3.connect(tmp_path / "data" / "chat.sqlite3") as db:
            receipt, = db.execute(
                "SELECT message_id,run_id,request_id,generation,choice,attempted_at,confirmed_at"
                " FROM runtime_decisions")
            assert receipt[:5] == (mid, offered["run_id"], offered["request_id"], offered["generation"], "once")
            assert 0 < receipt[5] <= receipt[6]
    finally:
        service.stop()
