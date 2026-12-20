"""the app's engine, the shipped relay and a fake of the agent harness, joined up.

The relay's two new routes are pinned against a fake the assistant in ``test_console_chat_relay_trace.py``
and the app's store and engine against a fake relay in
``local-observe/tests/unit/test_lo_console_chat_trace.py``. Each of those fakes was written from
the other side's source, so neither proves the two SHIPPED files agree about the page of events
or the steer. This test loads both shipped files and puts only the agent harness behind them: the
app's own ``Relay`` client talks to the real relay handler over loopback, and the relay reads a
chunked event stream shaped like the one the agent harness sends.

One conversation turn, start to finish: a message is submitted, the assistant publishes two overlapping
tool calls (one preview carrying a credential-shaped value), the operator adds to the turn, the assistant
finishes. What must hold at the end is what the operator would read.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RELAY = os.path.join(REPO, "local_observe", "console", "relay.py")
CHAT = os.path.join(REPO, "local_observe", "console", "chat.py")
# Fixture values, not credentials: assembled so that no key-shaped literal sits in the file.
APP_TOKEN = "-".join(["fixture", "app", "side"] + ["0123456789"] * 3)   # gitleaks:allow
AGENT_KEY = "-".join(["fixture", "harness", "side"] + ["9876543210"] * 3)   # gitleaks:allow
PLANTED = "".join(["plant", "ed", "Value", "1942", "q" * 12])
RUN_ID = "run_" + "d" * 32


class FakeHarness:
    def __init__(self) -> None:
        self.status = "running"
        self.events: list = []
        self.steers: list = []
        self.closed = False
        self.lock = threading.Lock()

    def publish(self, name: str, **fields) -> None:
        with self.lock:
            self.events.append({"event": name, "run_id": RUN_ID,
                                "timestamp": 1795690000.0 + len(self.events), **fields,
                                "seq": len(self.events)})


def _harness_handler(harness: FakeHarness):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            return

        def _json(self, status: int, obj: dict) -> None:
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _chunk(self, text: str) -> None:
            data = text.encode()
            self.wfile.write(b"%x\r\n" % len(data) + data + b"\r\n")
            self.wfile.flush()

        def do_GET(self):  # noqa: N802
            if self.headers.get("Authorization") != "Bearer " + AGENT_KEY:
                return self._json(401, {"error": "the relay did not send the assistant's key"})
            if self.path == "/health":
                return self._json(200, {"status": "ok"})
            if self.path == "/v1/runs/" + RUN_ID:
                return self._json(200, {
                    "object": "hermes.run", "run_id": RUN_ID, "status": harness.status,
                    "session_id": RUN_ID, "pending_controls": [],
                    "output": "Both checked; the tape job ran too."
                    if harness.status == "completed" else ""})
            match = re.fullmatch(r"/v1/runs/%s/events\?last_seq=(-?\d+)" % RUN_ID, self.path)
            if not match:
                return self._json(404, {"error": "not_found"})
            after = int(match.group(1))
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                self._chunk(": open\n\n")
                with harness.lock:
                    later = [e for e in harness.events if e["seq"] > after]
                    closed = harness.closed
                for event in later:
                    self._chunk("id: %d\ndata: %s\n\n" % (event["seq"], json.dumps(event)))
                if closed:
                    self._chunk(": stream closed\n\n")
                    self.wfile.write(b"0\r\n\r\n")
                    return
                time.sleep(3)             # the run is working: the stream stays open
            except (OSError, ValueError):
                pass
            self.close_connection = True

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
            if self.path == "/v1/runs":
                return self._json(202, {"run_id": RUN_ID, "status": "started",
                                        "replayed": False})
            if self.path == "/v1/runs/%s/steer" % RUN_ID:
                if harness.status != "running":
                    return self._json(409, {"error": {"code": "run_not_accepting_steer"}})
                harness.steers.append(body)
                harness.publish("run.steered", accepted=True)
                return self._json(200, {"object": "hermes.run.steer", "run_id": RUN_ID,
                                        "accepted": True})
            return self._json(404, {"error": "not_found"})

    return Handler


def _load(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    server.handle_error = lambda *args: None      # the relay hangs up on an open stream
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_one_turn_through_the_shipped_relay_and_the_shipped_engine(monkeypatch, tmp_path):
    harness = FakeHarness()
    upstream = _serve(_harness_handler(harness))
    monkeypatch.setenv("RELAY_AGENT_UPSTREAM", "http://127.0.0.1:%d" % upstream.server_address[1])
    monkeypatch.setenv("RELAY_EXIT_AFTER_DOWN_S", "0")
    monkeypatch.setenv("RELAY_EVENTS", "1")
    monkeypatch.setenv("RELAY_STEER", "1")
    monkeypatch.setenv("RELAY_EVENTS_IDLE_S", "0.25")
    monkeypatch.setenv("RELAY_HARNESS_REDACTOR", "0")
    relay = _load("console_chat_relay_e2e", RELAY)
    relay.Relay.relay_token = APP_TOKEN
    relay.Relay.agent_key = AGENT_KEY
    door = _serve(relay.Relay)
    chat = _load("console_chat_e2e", CHAT)
    token_file = tmp_path / "relay.token"
    token_file.write_text(APP_TOKEN + "\n", encoding="utf-8")
    store = chat.Chat(tmp_path / "chat.sqlite3",
                      features={"trace": True, "reasoning": True, "steer": True})
    engine = chat.Engine(store, chat.Relay("http://127.0.0.1:%d" % door.server_address[1],
                                           token_file),
                         retry_delays=(0.0,) * 8, poll_fast_s=0.0, poll_slow_s=0.0,
                         poll_fast_window_s=0.0)
    try:
        sent = store.submit_owner_message(chat.MAIN_THREAD, {
            "client_message_id": "end-to-end-0001", "text": "Are the backups fine?",
            "reply_to": ""})["message"]
        message_id = sent["message_id"]
        engine.step()                                   # submitted: The assistant took the run
        assert store.message(message_id)["message"]["status"] == "working"

        harness.publish("tool.started", tool="terminal", tool_call_id="call-a",
                      preview="curl -H 'Authorization: Bearer %s' https://x.test" % PLANTED)
        harness.publish("tool.started", tool="terminal", tool_call_id="call-b",
                      preview="systemctl status estate-backup")
        harness.publish("message.delta", delta="Looking")
        harness.publish("tool.completed", tool="terminal", tool_call_id="call-b", duration=0,
                      error=True, preview="")
        engine.step()                                   # the first read of the run's events
        summary = store.message(message_id)["message"]["trace"]
        assert (summary["tools"], summary["failed"]) == (2, 1) and "ended" not in summary

        added = engine.steer_turn(message_id, {"client_message_id": "end-to-end-0002",
                                               "text": "Also check the tape job."})
        assert added["message"]["status"] == "added"
        assert harness.steers == [{"input": "Also check the tape job."}]

        harness.publish("tool.completed", tool="terminal", tool_call_id="call-a", duration=0,
                      error=False, preview="")
        harness.publish("run.completed", output="Both checked; the tape job ran too.")
        harness.closed = True
        harness.status = "completed"
        engine.step()                                   # the last events, then the reply
        assert store.message(message_id)["message"]["status"] == "replied"

        trace = store.trace(message_id)
        assert trace["summary"]["ended"] is True and trace["summary"]["closed"] is True
        assert "incomplete" not in trace["summary"] and trace["summary"].get("dropped", 0) == 0
        first, second, steered = trace["items"]
        assert (first["call_id"], first["state"]) == ("call-a", "ok")
        assert (second["call_id"], second["state"]) == ("call-b", "failed")
        assert first["duration"] is not None and second["duration"] is not None
        assert steered["type"] == "steer"
        assert first["input"] == "curl -H 'Authorization: [masked] [masked]' https://x.test"
        # The credential-shaped value was masked at the relay: it is nowhere in the app's file.
        with sqlite3.connect(str(tmp_path / "chat.sqlite3")) as conn:
            stored = " ".join(row[0] for row in conn.execute("SELECT data FROM trace_events"))
            texts = [row[0] for row in conn.execute("SELECT text FROM messages ORDER BY seq")]
        assert PLANTED not in stored and "[masked]" in stored
        assert texts == ["Are the backups fine?", "Also check the tape job.",
                         "Both checked; the tape job ran too."]
        # After the turn there is no turn to add to, and nothing more is sent to the assistant.
        try:
            engine.steer_turn(message_id, {"client_message_id": "end-to-end-0003",
                                           "text": "Too late"})
        except chat.ChatError as refused:
            assert (refused.status, refused.error) == (409, "not_running")
        else:
            raise AssertionError("an addition was accepted for a turn that had ended")
        assert len(harness.steers) == 1
    finally:
        door.shutdown()
        door.server_close()
        upstream.shutdown()
        upstream.server_close()
