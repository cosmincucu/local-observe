"""The console's upload, approval and terminal-secret rules.

An upload's body is read only after the operator's sign-in has verified: a caller who is not
signed in is refused with nothing read, and the connection is closed. A run the assistant no
longer knows gives up the approval it held, as every other ending does. A paste whose tidy-up
meets a file another paste has just removed still succeeds. The destination host's broker and
the door in front of its web terminal answer only a caller that carries the secret shared with
the console; the console sends it and a browser cannot supply one.
"""
from __future__ import annotations

import http.client
import importlib.util
import json
import pathlib
import socket
import sys
import threading
import types

import pytest

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
CONSOLE_DIR = REPO / "local_observe" / "console"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


rereview = _load("assistant_rereview_for_audit", HERE / "test_terminals_streams.py")


@pytest.fixture()
def harness(monkeypatch, tmp_path):
    loaded = rereview._App(monkeypatch, tmp_path)
    # The app imports its chat module only when chat is switched on; the routes under test
    # need the module, not a running chat.
    monkeypatch.setattr(loaded.app, "chat", _load("console_chat_for_audit", CONSOLE_DIR / "chat.py"),
                        raising=False)
    yield loaded
    loaded.stop()


IMAGE = "/api/service-jobs/terminals/host-b/sessions/work/image"


def _head(conn: socket.socket) -> bytes:
    answer = b""
    while b"\r\n\r\n" not in answer:
        more = conn.recv(4096)
        if not more:
            break
        answer += more
    return answer


# ── the body is read after the sign-in, never before ─────────────────────────

def test_a_pasted_image_from_nobody_is_refused_before_its_body_is_read(harness):
    """Only the headers are sent. The refusal arrives with nothing read: the console does not
    wait for a megabyte that may never come, and does not hold it in memory."""
    conn = socket.create_connection(("127.0.0.1", harness.port), timeout=5)
    try:
        conn.sendall(("POST %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                      "Content-Type: image/png\r\nContent-Length: 1048576\r\n\r\n"
                      % (IMAGE, harness.port)).encode())
        answer = _head(conn)
        assert b" 401 " in answer.split(b"\r\n", 1)[0], answer[:200]
    finally:
        conn.close()
    assert [call for call in rereview._FakeBroker.calls if "image" in str(call)] == []


class _Unread:
    """A request body that must not be touched."""

    def __init__(self, data: bytes = b"") -> None:
        self.data = data
        self.reads = 0

    def read(self, count: int = -1) -> bytes:
        self.reads += 1
        out, self.data = self.data[:count], self.data[count:]
        return out


def _upload(harness, length: int, body: bytes, *, signed_in: bool):
    """Run the chat upload against a stand-in request, with the operator check decided here."""
    app = harness.app
    sent = []
    request = types.SimpleNamespace(
        headers={"Content-Length": str(length), "Content-Type": "image/png",
                 "X-Attachment-Name": "a.png"},
        rfile=_Unread(body), close_connection=False,
        _json=lambda status, payload, extra=None: sent.append((status, payload)))

    def owner(work):
        if not signed_in:
            sent.append((401, {"error": "human_authentication_required"}))
            return
        try:
            sent.append((200, work("owner-operator")))
        except app.chat.ChatError as refused:
            sent.append((refused.status, refused.body()))

    request._chat_owner = owner
    app.Handler._chat_upload(request)
    return request, sent


def test_a_chat_upload_from_nobody_reads_nothing_and_closes(harness, monkeypatch):
    request, sent = _upload(harness, 2_000_000, b"x" * 2_000_000, signed_in=False)
    assert sent == [(401, {"error": "human_authentication_required"})]
    assert request.rfile.reads == 0
    assert request.close_connection is True


def test_an_oversized_chat_upload_from_nobody_is_not_drained_either(harness):
    limit = harness.app.chat.ATTACHMENT_IMAGE_BYTES
    request, sent = _upload(harness, limit + 1, b"x" * (limit + 1), signed_in=False)
    assert sent[0][0] == 401
    assert request.rfile.reads == 0 and request.close_connection is True


def test_the_owner_still_uploads_and_still_hears_too_large(harness, monkeypatch):
    app = harness.app
    kept = []
    monkeypatch.setattr(app, "CHAT", types.SimpleNamespace(
        add_attachment=lambda name, mime, data: kept.append((name, mime, data)) or {"id": "a1"}),
        raising=False)
    request, sent = _upload(harness, 9, b"\x89PNG-data", signed_in=True)
    assert sent == [(200, {"id": "a1"})]
    assert kept == [("a.png", "image/png", b"\x89PNG-data")]
    assert request.close_connection is False

    limit = app.chat.ATTACHMENT_IMAGE_BYTES
    request, sent = _upload(harness, limit + 1, b"x" * (limit + 1), signed_in=True)
    assert sent == [(413, {"error": "attachment_too_large",
                           "detail": "an image is limited to 3 MB; a text file to 16 KB",
                           "limit": limit})]
    assert request.rfile.data == b"" and request.close_connection is False

    # Far over the limit: not drained, and the connection is closed.
    request, sent = _upload(harness, 9 * limit, b"x" * 10, signed_in=True)
    assert sent[0][0] == 413 and request.rfile.reads == 0 and request.close_connection is True


# ── a run the assistant no longer knows holds no approval ───────────────────────────

def test_a_run_the_assistant_forgot_gives_up_its_approval(harness):
    chat = harness.app.chat
    calls = []

    class Store:
        def note_relay(self, word):
            pass

        def note_approval(self, thread_id, message_id, run_id, event):
            calls.append(("approval", thread_id, message_id, run_id, event))

        def turn_finished(self, message_id, status, **more):
            calls.append(("finished", message_id, status))

    relay = types.SimpleNamespace(poll=lambda run_id: chat.RelayAnswer(404))
    engine = chat.Engine(Store(), relay, now=lambda: 1000.0)
    engine._poll({"message_id": "m1", "thread_id": "t1", "run_id": "r1",
                  "next_attempt_at": 0, "attempts": 1})
    assert calls == [("approval", "t1", "m1", "r1", None), ("finished", "m1", "unknown")]


# ── a paste survives another paste's tidy-up ─────────────────────────────────

def test_a_paste_survives_a_file_another_paste_just_removed(monkeypatch, tmp_path):
    broker = rereview.load_broker()
    monkeypatch.setattr(broker, "PASTE_DIR", str(tmp_path / "pastes"))
    monkeypatch.setattr(broker, "PASTE_KEEP", 2)
    tmux = rereview.FakeTmux()
    tmux.sessions = {"console-fixes": "shell"}
    monkeypatch.setattr(broker, "tmux", tmux)
    listing = broker.os.listdir
    # The directory names a file that is gone by the time it is looked at.
    monkeypatch.setattr(broker.os, "listdir", lambda where: listing(where) + ["gone-1.png"])
    data = b"\x89PNG\r\n\x1a\n" + b"an image"
    saved = broker.image("fixes", data)["saved"]
    assert pathlib.Path(saved).read_bytes() == data
    assert [args[4] for args in tmux.calls if args[0] == "send-keys"] == [saved + " "]


# ── the destination host answers the console, not every container on the console host ─

SECRET = "s" * 40


class _Upstream:
    """A stand-in for ttyd behind the door: it keeps the request head it was sent and echoes."""

    def __init__(self) -> None:
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.address = self.listener.getsockname()
        self.heads: list[bytes] = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            data = b""
            while b"\r\n\r\n" not in data:
                more = conn.recv(4096)
                if not more:
                    break
                data += more
            self.heads.append(data)
            conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
            more = conn.recv(4096)
            if more:
                conn.sendall(more)
            conn.close()


def _through_the_door(broker, upstream, head: bytes) -> bytes:
    door = socket.create_server(("127.0.0.1", 0))
    threading.Thread(
        target=lambda: broker.gate_one(door.accept()[0], upstream.address), daemon=True).start()
    conn = socket.create_connection(door.getsockname(), timeout=5)
    try:
        conn.sendall(head)
        answer = _head(conn)
        if b" 101 " in answer:
            conn.sendall(b"typed")
            answer += conn.recv(4096)
        return answer
    finally:
        conn.close()
        door.close()


def test_the_web_terminal_door_opens_only_for_the_shared_secret(monkeypatch):
    broker = rereview.load_broker()
    monkeypatch.setattr(broker, "TOKEN", SECRET)
    upstream = _Upstream()
    request = b"GET /api/service-jobs/terminals/host-b/tty/ws HTTP/1.1\r\nHost: host-b\r\n"
    for head in (request + b"\r\n",
                 request + b"X-Console-Terminal-Token: " + b"w" * 40 + b"\r\n\r\n"):
        assert b" 401 " in _through_the_door(broker, upstream, head)
    assert upstream.heads == [], "a caller without the secret never reaches the web terminal"
    answer = _through_the_door(
        broker, upstream, request + b"X-Console-Terminal-Token: " + SECRET.encode() + b"\r\n\r\n")
    assert b" 101 " in answer and answer.endswith(b"typed")
    assert len(upstream.heads) == 1 and upstream.heads[0].startswith(request)
    assert b"console-terminal-token" not in upstream.heads[0].lower(), "the secret stops at the door"
    # No secret loaded is nobody let in, never everybody.
    monkeypatch.setattr(broker, "TOKEN", None)
    assert b" 401 " in _through_the_door(
        broker, upstream, request + b"X-Console-Terminal-Token: " + SECRET.encode() + b"\r\n\r\n")


def test_the_broker_answers_only_a_call_that_carries_the_secret(monkeypatch):
    broker = rereview.load_broker()
    monkeypatch.setattr(broker, "TOKEN", SECRET)
    monkeypatch.setattr(broker, "sessions", lambda: [])
    ended = []
    monkeypatch.setattr(broker, "end", lambda name: ended.append(name) or {"ended": True})
    server = rereview.ThreadingHTTPServer(("127.0.0.1", 0), broker.Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def ask(method, path, token=None):
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        try:
            conn.request(method, path, headers={broker.TOKEN_HEADER: token} if token else {})
            answer = conn.getresponse()
            return answer.status, json.loads(answer.read())
        finally:
            conn.close()

    try:
        assert ask("GET", "/health")[0] == 200
        assert ask("GET", "/sessions") == (401, {"error": "token_required",
                                                 "detail": "this broker answers the console only"})
        assert ask("DELETE", "/sessions/work", "w" * 40)[0] == 401
        assert ended == []
        assert ask("GET", "/sessions", SECRET)[0] == 200
        assert ask("DELETE", "/sessions/work", SECRET) == (200, {"ended": True})
    finally:
        server.shutdown()
        server.server_close()


def test_the_broker_does_not_start_without_a_usable_secret(monkeypatch, tmp_path, capsys):
    broker = rereview.load_broker()
    short = tmp_path / "short"
    short.write_text("too-short\n")
    monkeypatch.setattr(broker, "reconcile", lambda: pytest.fail("started without a secret"))
    for path in (str(tmp_path / "absent"), str(short)):
        monkeypatch.setattr(broker, "TOKEN_FILE", path)
        assert broker.main() == 1
    assert "not starting" in capsys.readouterr().err
    good = tmp_path / "good"
    good.write_text(SECRET + "\n")
    assert broker.read_token(str(good)) == SECRET


def test_the_app_sends_the_secret_and_a_browser_cannot_supply_one(tmp_path):
    terminals = _load("console_terminals_for_audit", CONSOLE_DIR / "terminals.py")
    good = tmp_path / "terminal.token"
    good.write_text(SECRET + "\n")
    assert terminals.read_token(str(good)) == SECRET
    assert terminals.read_token(str(tmp_path / "absent")) == ""
    assert terminals.read_token("") == ""
    sent = []

    class Conn:
        def request(self, method, path, body=None, headers=None):
            sent.append(dict(headers or {}))

        def getresponse(self):
            return types.SimpleNamespace(status=200, read=lambda count=-1: b'{"sessions": []}')

        def close(self):
            pass

    held = terminals.Terminals({"host-b": ("127.0.0.1", 1)}, connect=lambda host, port: Conn(),
                               token=SECRET)
    held._call("host-b", "GET", "/sessions")
    assert sent == [{"X-Console-Terminal-Token": SECRET}]
    assert terminals.Terminals({"host-b": ("127.0.0.1", 1)}).secret_headers() == {}

    # The relay adds the app's header and never passes on one a browser sent under that name.
    ours, theirs = socket.socketpair()
    client, other = socket.socketpair()
    try:
        other.close()
        terminals.relay(client, ours, "GET", "/tty/",
                        {"Host": "h", "X-Console-Terminal-Token": "x" * 40},
                        extra=held.secret_headers())
        head = theirs.recv(4096).decode()
    finally:
        for sock in (ours, theirs, client):
            sock.close()
    assert head.count("X-Console-Terminal-Token") == 1
    assert "X-Console-Terminal-Token: " + SECRET in head
