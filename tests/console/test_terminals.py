"""The console's Terminals tab: the console's client of the destination's broker, the relay to its
web terminal, and the broker's own checks of what reaches tmux."""
from __future__ import annotations

import importlib.util
import json
import pathlib
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "local_observe" / "console"))
import terminals  # noqa: E402


def load_broker():
    spec = importlib.util.spec_from_file_location(
        "console_terminal_broker", REPO / "local_observe" / "console" / "terminal_broker.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeBroker(BaseHTTPRequestHandler):
    calls: list = []
    sessions = [{"name": "fixes", "start": "claude", "created": 10, "activity": 20,
                 "attached": True, "running": "claude", "size": "80x24"},
                {"name": "Not A Name", "start": "shell"}]

    def log_message(self, *args):
        return

    def _answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._answer(200, {"sessions": self.sessions, "max": 12, "starts": ["shell", "claude", "bogus"]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeBroker.calls.append(("POST", self.path, body))
        if body.get("name") == "taken":
            self._answer(409, {"error": "name_taken", "detail": "a terminal with this name is already running"})
        else:
            self._answer(200, {"created": True})

    def do_DELETE(self):
        FakeBroker.calls.append(("DELETE", self.path, None))
        self._answer(200, {"ended": True})


@pytest.fixture()
def broker():
    FakeBroker.calls = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeBroker)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def test_destinations_are_only_plain_http_addresses_with_a_port():
    hosts = terminals.parse_hosts(
        "host-b=http://192.0.2.110:7682, bad=https://x:1, Nope=http://x:2, empty=, noport=http://x")
    assert hosts == {"host-b": ("192.0.2.110", 7682)}
    assert terminals.Terminals({}).overview() == {"configured": False, "destinations": []}


def test_the_overview_lists_what_the_broker_runs_and_drops_what_it_cannot_name(broker):
    view = terminals.Terminals({"host-b": ("127.0.0.1", broker)}).overview()
    dest = view["destinations"][0]
    assert view["configured"] and dest["reachable"] and dest["starts"] == ["shell", "claude"]
    assert [item["name"] for item in dest["sessions"]] == ["fixes"]
    assert dest["tty"] == "/api/service-jobs/terminals/host-b/tty/"
    assert "size" not in dest["sessions"][0]


def test_an_unreachable_destination_says_so_and_is_not_an_error():
    spare = socket.socket()
    spare.bind(("127.0.0.1", 0))
    port = spare.getsockname()[1]
    spare.close()
    dest = terminals.Terminals({"host-b": ("127.0.0.1", port)}).overview()["destinations"][0]
    assert dest["reachable"] is False and dest["sessions"] == [] and "did not answer" in dest["reason"]


def test_names_starts_and_keys_are_checked_before_anything_is_sent(broker):
    held = terminals.Terminals({"host-b": ("127.0.0.1", broker)})
    for body in ({"name": "Bad Name"}, {"name": "ok", "start": "zsh"}, {"name": "ok", "cmd": "x"},
                 {"name": "a" * 32}, {"name": "-lead"}, "fixes"):
        with pytest.raises(terminals.TerminalError) as refused:
            held.create("host-b", body)
        assert refused.value.status == 400
    for keys in ({"keys": ["rm -rf /"]}, {"keys": []}, {"keys": ["Up"] * 17}, {"keys": "Up"}, {}):
        with pytest.raises(terminals.TerminalError):
            held.keys("host-b", "fixes", keys)
    with pytest.raises(terminals.TerminalError) as refused:
        held.end("host-b", "../x")
    assert refused.value.status == 404
    with pytest.raises(terminals.TerminalError) as refused:
        held.create("elsewhere", {"name": "ok"})
    assert refused.value.error == "no_such_destination"
    assert FakeBroker.calls == []


def test_a_good_request_reaches_the_broker_and_its_refusal_comes_back_as_said(broker):
    held = terminals.Terminals({"host-b": ("127.0.0.1", broker)})
    assert held.create("host-b", {"name": "fixes-2", "start": "codex"}) == {"created": True}
    assert held.keys("host-b", "fixes", {"keys": ["C-c", "Up"]}) == {"created": True}
    assert held.end("host-b", "fixes") == {"ended": True}
    assert FakeBroker.calls == [
        ("POST", "/sessions", {"name": "fixes-2", "start": "codex"}),
        ("POST", "/sessions/fixes/keys", {"keys": ["C-c", "Up"]}),
        ("DELETE", "/sessions/fixes", None)]
    with pytest.raises(terminals.TerminalError) as refused:
        held.create("host-b", {"name": "taken"})
    assert (refused.value.status, refused.value.error) == (409, "name_taken")


def test_a_websocket_is_joined_only_for_a_page_of_this_app():
    assert terminals.same_origin({"Origin": "https://harness.example", "Host": "harness.example"})
    assert not terminals.same_origin({"Origin": "https://evil.example", "Host": "harness.example"})
    assert not terminals.same_origin({"Host": "harness.example"})


def test_the_relay_passes_bytes_both_ways_and_never_the_sign_in():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    seen = {}

    def upstream_side():
        conn, _ = listener.accept()
        data = b""
        while b"\r\n\r\n" not in data:
            data += conn.recv(4096)
        seen["request"] = data.decode("latin-1")
        conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
        seen["frame"] = conn.recv(16)
        conn.sendall(b"pong")
        conn.close()

    threading.Thread(target=upstream_side, daemon=True).start()
    browser, app_side = socket.socketpair()
    upstream = socket.create_connection(listener.getsockname())
    headers = {"Host": "harness.example", "Origin": "https://harness.example", "Upgrade": "websocket",
               "Connection": "keep-alive, Upgrade", "Sec-WebSocket-Key": "abc",
               "Cookie": "lo_console_session=SECRET", "Authorization": "Basic SECRET"}
    worker = threading.Thread(target=terminals.relay, daemon=True, args=(
        app_side, upstream, "GET", "/api/service-jobs/terminals/host-b/tty/ws", headers, 5))
    worker.start()
    browser.settimeout(5)
    assert browser.recv(64).startswith(b"HTTP/1.1 101")
    browser.sendall(b"ping")
    assert browser.recv(16) == b"pong"
    worker.join(5)
    assert not worker.is_alive()
    assert seen["frame"] == b"ping"
    request = seen["request"]
    assert request.startswith("GET /api/service-jobs/terminals/host-b/tty/ws HTTP/1.1\r\n")
    assert "SECRET" not in request and "Cookie" not in request and "Authorization" not in request
    assert "Upgrade: websocket" in request and "Sec-WebSocket-Key: abc" in request
    for sock in (browser, app_side, upstream, listener):
        sock.close()


def test_the_broker_lets_nothing_but_names_and_listed_keys_reach_tmux(monkeypatch):
    broker_module = load_broker()
    ran = []

    class Done:
        returncode, stdout, stderr = 0, "", ""

    def fake_tmux(*args):
        ran.append(args)
        done = Done()
        if args[0] == "list-sessions":
            done.stdout = "console-fixes\t1\t2\t1\tclaude\tclaude\t80x24\nmine\t1\t2\t0\t\tbash\t80x24\n"
        return done

    monkeypatch.setattr(broker_module, "tmux", fake_tmux)
    assert [item["name"] for item in broker_module.sessions()] == ["fixes"]
    for body in ({"name": "x; rm -rf /"}, {"name": "ok", "start": "bash -c x"}, {"name": "fixes"}):
        with pytest.raises(broker_module.Refused):
            broker_module.create(body)
    with pytest.raises(broker_module.Refused):
        broker_module.keys("fixes", {"keys": ["echo hi"]})
    with pytest.raises(broker_module.Refused):
        broker_module.end("mine")
    assert all(call[0] == "list-sessions" for call in ran)
    assert broker_module.keys("fixes", {"keys": ["C-c"]}) == {"sent": 1}
    assert ran[-1] == ("send-keys", "-t", "=console-fixes:", "C-c")
    assert broker_module.end("fixes") == {"ended": True, "name": "fixes"}
    assert ran[-1] == ("kill-session", "-t", "=console-fixes")


def test_recorded_terminals_come_back_after_a_restart_and_ended_ones_do_not(monkeypatch, tmp_path):
    """A terminal lasts until the operator ends it, across a restart of the destination host."""
    broker_module = load_broker()
    monkeypatch.setattr(broker_module, "STATE_DIR", str(tmp_path))
    monkeypatch.setattr(broker_module, "program", lambda name: "/usr/bin/" + name)
    state = {"sessions": set(), "launched": []}

    class Done:
        def __init__(self, code=0, out=""):
            self.returncode, self.stdout, self.stderr = code, out, ""

    def fake_tmux(*args):
        if args[0] == "has-session":
            return Done(0 if args[2][1:] in state["sessions"] else 1)
        if args[0] == "list-sessions":
            if not state["sessions"]:
                return Done(1)
            if args[2] == "#{session_name}":
                return Done(0, "".join(name + chr(10) for name in sorted(state["sessions"])))
            return Done(0, "".join(chr(9).join([name, "1", "2", "0", "shell", "bash", "80x24", ""]) + chr(10)
                                    for name in sorted(state["sessions"])))
        if args[0] == "new-session":
            state["sessions"].add(args[3])
            state["launched"].append(args)
        if args[0] == "kill-session":
            state["sessions"].discard(args[2][1:])
        return Done()

    monkeypatch.setattr(broker_module, "tmux", fake_tmux)
    broker_module.create({"name": "work", "start": "shell"})
    broker_module.create({"name": "agent", "start": "claude"})
    broker_module.create({"name": "closed", "start": "shell"})
    assert broker_module.KEEPER in state["sessions"]
    # The operator leaves one shell: tmux still runs, so its record goes and it never comes back.
    state["sessions"].discard("console-closed")
    broker_module.reconcile()
    assert sorted(broker_module.load_records()) == ["agent", "work"]
    # The operator ends one in the console.
    broker_module.end("work")
    assert sorted(broker_module.load_records()) == ["agent"]
    # The machine restarts: no tmux server at all.
    state["sessions"].clear()
    state["launched"].clear()
    broker_module.reconcile()
    assert state["sessions"] == {broker_module.KEEPER, "console-agent"}
    # The record names a conversation whose transcript is not on this host, so none is
    # resumed: the last screen stays and the operator is given the provider's own command.
    assert "--continue" not in state["launched"][-1][-1]
    assert "agent.screen" in state["launched"][-1][-1]
    assert "claude --resume" in state["launched"][-1][-1]
    assert broker_module.load_records()["agent"]["restored"] > 0
    # tmux not answering is not evidence that anything ended.
    monkeypatch.setattr(broker_module, "tmux", lambda *args: Done(0 if args[0] == "has-session" else 1))
    broker_module.reconcile()
    assert sorted(broker_module.load_records()) == ["agent"]


def test_scrolling_back_and_a_pasted_image_reach_tmux_only_as_named_things(monkeypatch, tmp_path):
    """Scroll up in the terminal, and paste a clipboard image into it: both reach tmux only as
    named things."""
    broker_module = load_broker()
    monkeypatch.setattr(broker_module, "PASTE_DIR", str(tmp_path / "pastes"))
    ran = []

    class Done:
        returncode, stderr = 0, ""
        stdout = chr(9).join(["console-fixes", "1", "2", "0", "shell", "bash", "80x24", ""]) + chr(10)

    monkeypatch.setattr(broker_module, "tmux", lambda *args: ran.append(args) or Done())
    assert broker_module.keys("fixes", {"keys": ["ScrollUp"]}) == {"sent": 1}
    assert ran[-2] == ("copy-mode", "-e", "-t", "=console-fixes:")
    assert ran[-1] == ("send-keys", "-X", "-t", "=console-fixes:", "halfpage-up")
    with pytest.raises(broker_module.Refused):
        broker_module.keys("fixes", {"keys": ["ScrollUp", "rm"]})

    # tmux's answer to a scroll is read. Already at the live screen is nothing to
    # do, not a failure; a command tmux refused is said, where it used to be reported as sent.
    class Answer:
        def __init__(self, code=0, out="", err=""):
            self.returncode, self.stdout, self.stderr = code, out, err

    def live_screen(*args):
        ran.append(args)
        if args[0] == "display-message":
            return Answer(out="0" + chr(10))
        return Done()

    monkeypatch.setattr(broker_module, "tmux", live_screen)
    before = len(ran)
    assert broker_module.keys("fixes", {"keys": ["ScrollEnd"]}) == {"sent": 0, "live": True}
    assert broker_module.keys("fixes", {"keys": ["ScrollDown"]}) == {"sent": 0, "live": True}
    assert not [call for call in ran[before:] if call[0] == "send-keys"]

    def scrolled_back(*args):
        ran.append(args)
        if args[0] == "display-message":
            return Answer(out="1" + chr(10))
        return Done()

    monkeypatch.setattr(broker_module, "tmux", scrolled_back)
    assert broker_module.keys("fixes", {"keys": ["ScrollEnd"]}) == {"sent": 1}
    assert ran[-1] == ("send-keys", "-X", "-t", "=console-fixes:", "cancel")

    def refuses(*args):
        ran.append(args)
        if args[0] in ("copy-mode", "display-message"):
            return Answer(code=1, err="no server running" + chr(10))
        return Done()

    monkeypatch.setattr(broker_module, "tmux", refuses)
    for key in ("ScrollUp", "ScrollDown", "ScrollEnd"):
        with pytest.raises(broker_module.Refused) as not_scrolled:
            broker_module.keys("fixes", {"keys": [key]})
        assert not_scrolled.value.error == "not_scrolled"
        assert "no server running" in not_scrolled.value.detail
    monkeypatch.setattr(broker_module, "tmux", lambda *args: ran.append(args) or Done())

    with pytest.raises(broker_module.Refused) as refused:
        broker_module.image("fixes", b"#!/bin/sh" + chr(10).encode() + b"echo hi")
    assert refused.value.error == "not_an_image"
    png = bytes([0x89]) + b"PNG" + bytes([13, 10, 26, 10]) + b"rest"
    saved = broker_module.image("fixes", png)["saved"]
    assert saved.startswith(str(tmp_path)) and saved.endswith(".png")
    assert pathlib.Path(saved).read_bytes() == png
    assert ran[-1] == ("send-keys", "-l", "-t", "=console-fixes:", saved + " ")
    held = terminals.Terminals({"host-b": ("127.0.0.1", 9)})
    for destination, name, data in (("elsewhere", "fixes", png), ("host-b", "fixes", b""),
                                    ("host-b", "../x", png)):
        with pytest.raises(terminals.TerminalError):
            terminals.send_image(held, destination, name, data)


def test_a_name_is_judged_whole_before_tmux_is_asked_anything(monkeypatch):
    broker_module = load_broker()
    ran = []
    monkeypatch.setattr(broker_module, "tmux", lambda *args: ran.append(args))
    for name in ("fixes\n", "fixes\nother", "\nfixes", "a" * 32, "", "-a", "Fixes"):
        with pytest.raises(broker_module.Refused) as refused:
            broker_module.create({"name": name})
        assert refused.value.error == "invalid_name", repr(name)
    assert ran == []
    for name in ("a", "a" * 31, "0-9-z"):
        assert broker_module.NAME.fullmatch(name), name
    assert not broker_module.NAME.fullmatch("a" * 31 + "\n")


def test_a_refused_body_is_never_left_unread_on_a_kept_connection():
    import http.client
    broker_module = load_broker()
    broker_module.token_ok = lambda value: True
    server = ThreadingHTTPServer(("127.0.0.1", 0), broker_module.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        for length, status in (("-5", 400), (str(broker_module.MAX_BODY + 1), 413), ("many", 411)):
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
            conn.putrequest("POST", "/sessions")
            conn.putheader("Content-Length", length)
            conn.endheaders()
            answer = conn.getresponse()
            answer.read()
            assert answer.status == status, length
            assert answer.getheader("Connection", "").lower() == "close" or answer.will_close, length
            conn.close()
    finally:
        server.shutdown()
        server.server_close()



def test_the_kind_of_a_terminal_is_what_runs_under_it_not_what_started_it(monkeypatch, tmp_path):
    """An agent terminal is the agent under a shell, so tmux names `bash` for it
    whether the agent is running or has exited. The processes under the pane are what is true."""
    import os
    import shutil
    import time
    import subprocess

    broker_module = load_broker()
    # Nothing under this test process is an agent: a terminal started as one is a shell now,
    # and a start the broker does not know keeps its own name.
    assert broker_module.running_kind(os.getpid(), "claude") == "shell"
    assert broker_module.running_kind(os.getpid(), "shell") == "shell"
    assert broker_module.running_kind(os.getpid(), "gemini") == "gemini"
    # A process the kernel knows as `codex` under it: the terminal is a Codex terminal,
    # whatever it was started as.
    fake = tmp_path / "codex"
    shutil.copy(shutil.which("sleep"), fake)
    child = subprocess.Popen([str(fake), "30"])
    try:
        for _ in range(50):
            try:
                if open("/proc/%d/comm" % child.pid).read().strip() == "codex":
                    break
            except OSError:
                pass
            time.sleep(0.05)
        assert broker_module.running_kind(os.getpid(), "shell") == "codex"
        assert broker_module.running_kind(os.getpid(), "claude") == "codex"
    finally:
        child.kill()
        child.wait()

    class Done:
        returncode, stderr = 0, ""
        stdout = ("console-fixes\t1\t2\t1\tclaude\tbash\t80x24\t0\t%d\n" % os.getpid()
                  + "console-old\t1\t2\t0\tshell\tbash\t80x24\n")

    monkeypatch.setattr(broker_module, "tmux", lambda *args: Done())
    listed = {item["name"]: item for item in broker_module.sessions()}
    # The list says the kind where tmux gave a pane to look under, and says nothing where it
    # did not: the app then goes by what the terminal was started as.
    assert listed["fixes"]["kind"] == "shell" and listed["fixes"]["start"] == "claude"
    assert "kind" not in listed["old"]
