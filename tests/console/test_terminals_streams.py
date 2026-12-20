"""The Terminals feature's stream, conversation, capacity and paste rules.

(8) The relay the console opens to a destination's web terminal is bound to the operator
session that opened it and re-checked on a bounded interval, so a logout, an expired sign-in
or a revoked login closes the stream within seconds while heartbeat traffic flows, and the
tmux session behind it keeps running. (9) A terminal's provider conversation is persisted by
exact id and a restart resumes that id, never whichever conversation the folder touched last;
when the id cannot be established the last screen is kept and the operator is asked to choose.
(10) The capacity check and the slot a creation takes are one atomic step, so two devices
cannot both take the last slot, and a failed launch keeps nothing. (11) Each pasted image is
its own exclusively created file, so two pastes in the same second cannot overwrite each
other.

Nothing here reaches the installation: the console is loaded from the real files behind a fake
identity service, the destination's web terminal is a loopback stand-in that echoes, the
broker's tmux is a fake server, and no real coding agent session is started.
"""

from __future__ import annotations

import base64
import datetime
import importlib.util
import io
import json
import os
import pathlib
import re
import socket
import sys
import threading
import time
import types
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]
CONSOLE_DIR = REPO / "local_observe" / "console"
BROKER = REPO / "local_observe" / "console" / "terminal_broker.py"

#: The synthetic operator credential the service-job and inbox tests also use.
HUMAN = "Basic Zml4dHVyZS1vd25lcjpmaXh0dXJlLXBhc3N3b3Jk"
IDENTITY = {"identity": "owner-operator", "role": "human"}
TERMINAL_WS = "/api/service-jobs/terminals/host-b/tty/ws"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_broker():
    return _load("console_terminal_broker_rereview", BROKER)


# ── an open terminal stream closes with the operator's sign-in ────────


class _Reply(io.BytesIO):
    status = 200


class _NativeIdentity:
    """The identity service's ``/v1/me``: it names the credential as the operator while it may."""

    def __init__(self) -> None:
        self.valid = True
        self.busy = False
        self.calls = 0

    def open(self, request, timeout):
        self.calls += 1
        if self.busy:
            raise urllib.error.HTTPError(request.full_url, 503, "busy", {}, None)
        claim = IDENTITY if self.valid and request.get_header("Authorization") == HUMAN else \
            {"identity": "assistant", "role": "agent"}
        return _Reply(json.dumps(claim).encode())


class _FakeWebPush(types.ModuleType):
    """``webpush`` as app.py imports it: the keypair generator and the one send seam."""

    def __init__(self) -> None:
        super().__init__("webpush")

    def generate_vapid_keys(self):
        return "PUB", "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n"

    def send_push(self, *args, **kwargs):
        return {"status": 201, "reason": "Created"}


class _FakeBroker(BaseHTTPRequestHandler):
    """The destination's broker: it lists terminals and records anything that would end one."""

    calls: list = []
    sessions: list = [{"name": "work", "start": "shell", "created": 10, "activity": 20,
                       "attached": False, "running": "bash", "size": "80x24"}]

    def log_message(self, *args):
        return

    def _answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._answer(200, {"sessions": list(self.sessions), "max": 12,
                           "starts": ["shell", "claude", "codex"]})

    def do_DELETE(self):
        _FakeBroker.calls.append(("DELETE", self.path))
        self._answer(200, {"ended": True})


class _FakeTtyd:
    """A stand-in for the destination's web terminal: it upgrades, echoes, and ends nothing."""

    def __init__(self) -> None:
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.closed = 0
        self.bytes = 0
        self.running = True
        self._acceptor = threading.Thread(target=self._accept, daemon=True)
        self._acceptor.start()

    def _accept(self) -> None:
        while self.running:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            if not self.running:            # the wake-up connection stop() makes, or a late caller
                conn.close()
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn) -> None:
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                more = conn.recv(4096)
                if not more:
                    return
                data += more
            conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                         b"Connection: Upgrade\r\n\r\n")
            while True:
                more = conn.recv(4096)
                if not more:
                    self.closed += 1
                    return
                self.bytes += len(more)
                conn.sendall(more)
        except OSError:
            self.closed += 1
        finally:
            conn.close()

    def stop(self) -> None:
        """End the accept loop BEFORE this returns, and only then let the port go.

        Closing a listener does not wake a thread already blocked in accept() on Linux: the
        kernel socket stays open and listening for as long as that call is parked. The next
        fixture in the same pytest process to ask for an ephemeral port could then be handed
        this one's, and its first caller was answered by THIS loop with `101 Switching
        Protocols`. That is how tests/unit/test_mail_archive_web.py's sync trigger read 502 in
        about half the CI runs. So: wake the loop with one connection,
        wait for it to leave, then close.
        """
        self.running = False
        try:
            socket.create_connection(("127.0.0.1", self.port), timeout=2).close()
        except OSError:
            pass
        self._acceptor.join(5)
        self.listener.close()
        assert not self._acceptor.is_alive(), "the fake web terminal's accept loop outlived stop()"


class _Heartbeat(threading.Thread):
    """Ordinary terminal traffic: a frame out and its echo back, over and over."""

    def __init__(self, conn: socket.socket) -> None:
        super().__init__(daemon=True)
        self.conn = conn
        self.beats = 0
        self.ended_at = None
        self.ended = threading.Event()

    def run(self) -> None:
        self.conn.settimeout(5)
        while True:
            try:
                self.conn.sendall(b"hb")
                echo = self.conn.recv(64)
            except OSError:
                break
            if not echo:
                break
            self.beats += 1
            time.sleep(0.05)
        self.ended_at = time.monotonic()
        self.ended.set()


def _load_app(monkeypatch, tmp_path):
    """The real app, with its environment pointed entirely at the temp directory."""
    monkeypatch.setenv("LO_CONSOLE_DEVICES", "pixel")
    monkeypatch.setenv("LO_CONSOLE_STORE", str(tmp_path / "data" / "subscriptions.json"))
    monkeypatch.setenv("LO_CONSOLE_KEYS", str(tmp_path / "data" / "vapid.json"))
    monkeypatch.setenv("LO_CONSOLE_SUBJECT", "mailto:ops@console.example")
    monkeypatch.setenv("LO_CONSOLE_SETTINGS_FILE", str(tmp_path / "data" / "console.json"))
    monkeypatch.setenv("LO_CONSOLE_LINK_DOMAINS", "console.example")
    monkeypatch.setenv("LO_CONSOLE_PUBLIC_URL", "https://console.example")
    monkeypatch.setenv("LO_CONSOLE_SESSION_FILE", "")
    monkeypatch.setenv("LO_CONSOLE_WEBHOOK_BASE", "")
    monkeypatch.setenv("LO_CONSOLE_WEBHOOK_SECRET", "test-secret")
    monkeypatch.setenv("LO_CONSOLE_HUMAN_IDENTITY_URL", "https://operator.example.test/v1/me")
    monkeypatch.setenv("LO_CONSOLE_HUMAN_IDENTITY", "owner-operator")
    monkeypatch.setenv("LO_CONSOLE_INBOX_ENABLED", "1")
    monkeypatch.setenv("LO_CONSOLE_INBOX_DB", str(tmp_path / "data" / "inbox.sqlite3"))
    monkeypatch.setenv("LO_CONSOLE_INBOX_ADMIN_TOKEN_FILE", str(tmp_path / "admin.token"))
    monkeypatch.setenv("LO_CONSOLE_INBOX_READERS_FILE", str(tmp_path / "readers.json"))
    monkeypatch.setitem(sys.modules, "webpush", _FakeWebPush())
    monkeypatch.setitem(sys.modules, "inbox", _load("assistant_inbox_rereview", CONSOLE_DIR / "inbox.py"))
    terminals_module = _load("console_terminals_rereview", CONSOLE_DIR / "terminals.py")
    monkeypatch.setitem(sys.modules, "terminals", terminals_module)
    monkeypatch.setitem(sys.modules, "settings",
                        _load("lo_console_settings_rereview", CONSOLE_DIR / "settings.py"))
    return _load("lo_console_rereview", CONSOLE_DIR / "app.py")


class _App:
    """One loaded app on a real loopback port, aimed at a fake broker and a fake web terminal."""

    def __init__(self, monkeypatch, tmp_path):
        self.app = _load_app(monkeypatch, tmp_path)
        self.native = _NativeIdentity()
        monkeypatch.setattr(self.app, "IDENTITY_OPENER", self.native)
        # Every operator check asks the identity service; the busy answer is not retried here.
        monkeypatch.setattr(self.app, "VERIFY_REUSE_S", 0.0)
        monkeypatch.setattr(self.app, "VERIFY_BUSY_RETRIES", 0)
        # A few checks a second, so "within the bound" is a test-sized wait. The app's own
        # default is asserted below.
        self.terminals = sys.modules["terminals"]
        monkeypatch.setattr(self.terminals, "RELAY_OWNER_S", 0.25, raising=False)
        monkeypatch.setattr(self.app, "STREAM_REVERIFY_S", 0.25, raising=False)
        _FakeBroker.calls = []
        _FakeBroker.sessions = [{"name": "work", "start": "shell", "created": 10, "activity": 20,
                                 "attached": False, "running": "bash", "size": "80x24"}]
        self.broker = ThreadingHTTPServer(("127.0.0.1", 0), _FakeBroker)
        self.broker.daemon_threads = True
        threading.Thread(target=self.broker.serve_forever, daemon=True).start()
        self.ttyd = _FakeTtyd()
        monkeypatch.setattr(self.app, "TERMINALS", self.terminals.Terminals(
            {"host-b": ("127.0.0.1", self.broker.server_address[1])},
            ttys={"host-b": ("127.0.0.1", self.ttyd.port)}))
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self.app.Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.port = self.server.server_address[1]

    def cookie(self) -> str:
        """Sign the operator in through the console itself, as the page's first press does."""
        conn = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        try:
            conn.sendall(("GET /api/service-jobs/inbox/needs HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                          "Authorization: %s\r\nConnection: close\r\n\r\n"
                          % (self.port, HUMAN)).encode())
            answer = b""
            while True:
                more = conn.recv(4096)
                if not more:
                    break
                answer += more
        finally:
            conn.close()
        assert answer.split(b"\r\n", 1)[0].endswith(b" 200 OK"), answer[:200]
        found = re.search(rb"lo_console_session=([0-9a-f]{64})", answer)
        assert found, answer[:400]
        return found.group(1).decode()

    def open_terminal(self, cookie: str):
        """Open the relay as the page does: one upgrade request carrying the session cookie."""
        conn = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        conn.sendall((
            "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nOrigin: http://127.0.0.1:%d\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Key: %s\r\n"
            "Cookie: lo_console_session=%s\r\n\r\n"
            % (TERMINAL_WS, self.port, self.port,
               base64.b64encode(b"the sample nonce").decode(), cookie)).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            more = conn.recv(4096)
            if not more:
                break
            head += more
        assert head.startswith(b"HTTP/1.1 101"), head[:200]
        return conn

    def stop(self) -> None:
        for server in (self.server, self.broker):
            server.shutdown()
            server.server_close()
        self.ttyd.stop()


@pytest.fixture()
def harness(monkeypatch, tmp_path):
    loaded = _App(monkeypatch, tmp_path)
    yield loaded
    loaded.stop()


def test_the_app_re_checks_an_open_stream_often_enough_to_be_prompt():
    shipped = _load("console_terminals_bound_rereview", CONSOLE_DIR / "terminals.py")
    assert 0 < shipped.RELAY_OWNER_S <= 5.0


def test_a_stream_closes_with_the_sign_in_and_the_terminal_keeps_running(harness):
    """Logout, expiry and revocation each end the stream; the tmux session is untouched."""
    app = harness.app
    results = {}
    for stop in ("logout", "expiry", "revocation"):
        cookie = harness.cookie()
        conn = harness.open_terminal(cookie)
        heart = _Heartbeat(conn)
        heart.start()
        try:
            time.sleep(0.4)
            assert heart.beats >= 3, (stop, heart.beats)     # traffic is flowing when it stops
            if stop == "logout":
                app._forget_credential(cookie)               # the logout route's own call
            elif stop == "expiry":
                with app._review_session_lock:
                    app._review_sessions[cookie] = (HUMAN, time.time() - 1)
            else:
                # An identity service that cannot answer is not a revoked login: the stream
                # stays open while it is asked again, and closes once the login is refused.
                harness.native.busy = True
                assert not heart.ended.wait(0.8), "a busy identity check closed the stream"
                harness.native.busy = False
                harness.native.valid = False
            began = time.monotonic()
            assert heart.ended.wait(2.0), "%s did not close the stream" % stop
            results[stop] = (heart.ended_at - began, heart.beats)
        finally:
            conn.close()
        assert results[stop][0] <= 1.5, (stop, results[stop])
        assert results[stop][1] >= 3, (stop, results[stop])
        # Closing the stream ends nothing on the destination.
        assert _FakeBroker.calls == []
        assert [item["name"] for item in _FakeBroker.sessions] == ["work"]
    # The tmux session behind the stream is still there for a new sign-in to attach to.
    assert harness.ttyd.closed >= 3
    assert harness.app.TERMINALS.overview()["destinations"][0]["sessions"][0]["name"] == "work"


def test_an_open_stream_asks_the_identity_service_once_a_minute_not_every_check(harness, monkeypatch):
    """Signing out and expiry are the app's own table, read at every check. The identity
    service is a password check per question, so an open terminal asks it on its own slower
    clock: a stream left open all day must not become thousands of password checks."""
    app = harness.app
    assert 0 < app.STREAM_REVERIFY_S <= 60.0
    asked = []
    monkeypatch.setattr(app, "_credential_still_owner", lambda credential: asked.append(1) or True)
    clock = [1000.0]
    monkeypatch.setattr(app.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(app, "STREAM_REVERIFY_S", 60.0)
    cookie = harness.cookie()
    check = app._stream_owner_check(cookie, None)
    for _ in range(11):                          # eleven checks, five seconds apart
        clock[0] += 5.0
        assert check() is True
    assert asked == []
    clock[0] += 5.0                              # the twelfth is a minute after the stream opened
    assert check() is True and asked == [1]
    app._forget_credential(cookie)               # signed out: closed at once, nothing asked
    clock[0] += 5.0
    assert check() is False and asked == [1]
    assert app._stream_owner_check(None, None) is None


def test_a_revoked_login_forgets_the_session_as_well_as_the_stream(harness):
    app = harness.app
    cookie = harness.cookie()
    conn = harness.open_terminal(cookie)
    heart = _Heartbeat(conn)
    heart.start()
    try:
        harness.native.valid = False
        assert heart.ended.wait(2.0)
    finally:
        conn.close()
    assert cookie not in app._review_sessions


# ── a restart attaches a named terminal to its own conversation ────

CLAUDE_ONE = "11111111-1111-4111-8111-111111111111"
CLAUDE_TWO = "22222222-2222-4222-8222-222222222222"
CODEX_ONE = "0a1b2c3d-1111-4111-8111-aaaaaaaaaaaa"
CODEX_TWO = "0b2c3d4e-2222-4222-8222-bbbbbbbbbbbb"


class _Done:
    def __init__(self, code: int = 0, out: str = "", err: str = "") -> None:
        self.returncode, self.stdout, self.stderr = code, out, err


class FakeTmux:
    """tmux's own server, in memory: sessions by name and every command it was given."""

    def __init__(self, delay: float = 0.0, on_new=None) -> None:
        self.sessions: dict[str, str] = {}
        self.calls: list[tuple] = []
        self.delay = delay
        self.on_new = on_new
        self.lock = threading.Lock()

    @staticmethod
    def _name(target: str) -> str:
        """A tmux target (``=console-x``, ``console-x`` or ``=console-x:``) as a terminal name."""
        return target.lstrip("=").split(":", 1)[0][len("console-"):]

    def __call__(self, *args):
        with self.lock:
            self.calls.append(args)
            if args[0] == "new-session":
                if self.delay:
                    time.sleep(self.delay)
                name = args[args.index("-s") + 1]
                self.sessions[name] = ""
                if self.on_new is not None:
                    self.on_new(name)
            elif args[0] == "has-session":
                return _Done(0 if self._name(args[2]) in self.sessions else 1)
            elif args[0] == "list-sessions":
                if not self.sessions:
                    return _Done(1)
                if "#{session_name}" in args:
                    return _Done(0, "".join(name + "\n" for name in sorted(self.sessions)))
                rows = []
                for name in sorted(self.sessions):
                    rows.append("\t".join([name, "1", "2", "0", self.sessions[name] or "shell",
                                           "bash", "80x24", ""]) + "\n")
                return _Done(0, "".join(rows))
            elif args[0] == "kill-session":
                self.sessions.pop(args[2].lstrip("="), None)
            elif args[0] == "set-option" and "@console_start" in args:
                self.sessions[args[2]] = args[args.index("@console_start") + 1]
            return _Done()

    def launched(self) -> dict[str, str]:
        """The command each ``new-session`` was given, by terminal name."""
        out = {}
        for args in self.calls:
            if args[0] == "new-session":
                out[args[args.index("-s") + 1][len("console-"):]] = args[-1]
        return out


def claude_folder(workdir: pathlib.Path) -> pathlib.Path:
    return workdir / "claude" / re.sub(r"[^A-Za-z0-9]", "-", str(workdir))


def write_claude(workdir: pathlib.Path, conversation: str, when: float) -> pathlib.Path:
    folder = claude_folder(workdir)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (conversation + ".jsonl")
    path.write_text(json.dumps({"type": "mode", "sessionId": conversation}) + "\n",
                    encoding="utf-8")
    os.utime(path, (when, when))
    return path


def write_codex(sessions: pathlib.Path, workdir: pathlib.Path, conversation: str,
                when: float, written_at: float | None = None) -> pathlib.Path:
    """One Codex rollout: the conversation started at ``when``, last written at ``written_at``."""
    day = time.strftime("%Y/%m/%d", time.gmtime(when))
    folder = sessions / day
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / ("rollout-%s-%s.jsonl"
                     % (time.strftime("%Y-%m-%dT%H-%M-%S", time.gmtime(when)), conversation))
    started = datetime.datetime.fromtimestamp(when, datetime.timezone.utc)
    path.write_text(json.dumps({"type": "session_meta", "payload": {
        "id": conversation, "session_id": conversation, "cwd": str(workdir),
        "timestamp": started.isoformat().replace("+00:00", "Z")}}) + "\n", encoding="utf-8")
    written = when if written_at is None else written_at
    os.utime(path, (written, written))
    return path


def _broker_for_restart(monkeypatch, tmp_path, workdir: pathlib.Path):
    broker = load_broker()
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(broker, "STATE_DIR", str(state))
    monkeypatch.setattr(broker, "CLAUDE_PROJECTS", str(workdir / "claude"), raising=False)
    monkeypatch.setattr(broker, "CODEX_SESSIONS", str(workdir / "codex"), raising=False)
    monkeypatch.setattr(broker, "WORKDIR", str(workdir))
    monkeypatch.setattr(broker, "program", lambda name: "/usr/bin/" + name)
    return broker


@pytest.mark.parametrize("order", ["oldest-first", "newest-first"])
def test_two_terminals_in_one_folder_resume_their_own_claude_conversation(
        monkeypatch, tmp_path, order):
    workdir = tmp_path / "git"
    workdir.mkdir()
    broker = _broker_for_restart(monkeypatch, tmp_path, workdir)
    first, second = (CLAUDE_ONE, CLAUDE_TWO) if order == "oldest-first" \
        else (CLAUDE_TWO, CLAUDE_ONE)
    write_claude(workdir, first, time.time() - 60)
    write_claude(workdir, second, time.time())
    broker.save_records({"alpha": {"start": "claude", "created": 1, "cwd": str(workdir),
                                   "conversation": CLAUDE_ONE},
                         "beta": {"start": "claude", "created": 2, "cwd": str(workdir),
                                  "conversation": CLAUDE_TWO}})
    tmux = FakeTmux()
    monkeypatch.setattr(broker, "tmux", tmux)
    broker.reconcile()
    launched = tmux.launched()
    assert "--resume %s" % CLAUDE_ONE in launched["alpha"]
    assert "--resume %s" % CLAUDE_TWO in launched["beta"]
    assert CLAUDE_TWO not in launched["alpha"] and CLAUDE_ONE not in launched["beta"]
    assert "--continue" not in " ".join(launched.values())
    assert "--session-id" not in " ".join(launched.values())


@pytest.mark.parametrize("order", ["oldest-first", "newest-first"])
def test_two_terminals_in_one_folder_resume_their_own_codex_conversation(
        monkeypatch, tmp_path, order):
    workdir = tmp_path / "git"
    workdir.mkdir()
    broker = _broker_for_restart(monkeypatch, tmp_path, workdir)
    first, second = (CODEX_ONE, CODEX_TWO) if order == "oldest-first" else (CODEX_TWO, CODEX_ONE)
    write_codex(workdir / "codex", workdir, first, time.time() - 60)
    write_codex(workdir / "codex", workdir, second, time.time())
    broker.save_records({"alpha": {"start": "codex", "created": 1, "cwd": str(workdir),
                                   "conversation": CODEX_ONE},
                         "beta": {"start": "codex", "created": 2, "cwd": str(workdir),
                                  "conversation": CODEX_TWO}})
    tmux = FakeTmux()
    monkeypatch.setattr(broker, "tmux", tmux)
    broker.reconcile()
    launched = tmux.launched()
    assert "resume %s" % CODEX_ONE in launched["alpha"]
    assert "resume %s" % CODEX_TWO in launched["beta"]
    assert CODEX_TWO not in launched["alpha"] and CODEX_ONE not in launched["beta"]
    assert "resume --last" not in " ".join(launched.values())


@pytest.mark.parametrize("start, command", [("claude", "claude --resume"),
                                            ("codex", "codex resume --last")])
def test_a_terminal_without_an_identified_conversation_keeps_the_screen_and_asks(
        monkeypatch, tmp_path, start, command):
    workdir = tmp_path / "git"
    workdir.mkdir()
    broker = _broker_for_restart(monkeypatch, tmp_path, workdir)
    # A record without a conversation id: it names the folder and the provider only.
    broker.save_records({"legacy": {"start": start, "created": 7, "cwd": str(workdir)}})
    screen = pathlib.Path(broker.screen_path("legacy"))
    screen.write_text("the last screen of the terminal\n", encoding="utf-8")
    tmux = FakeTmux()
    monkeypatch.setattr(broker, "tmux", tmux)
    broker.reconcile()
    launched = tmux.launched()["legacy"]
    assert str(screen) in launched                    # the last screen is kept
    assert command in launched                        # the operator is given the explicit choice
    assert "--continue" not in launched and "resume --last" not in launched.replace(command, "")
    assert "--resume" not in launched.replace(command, "")
    assert broker.load_records()["legacy"]["start"] == start


def test_a_conversation_that_is_gone_is_not_replaced_by_a_guess(monkeypatch, tmp_path):
    workdir = tmp_path / "git"
    workdir.mkdir()
    broker = _broker_for_restart(monkeypatch, tmp_path, workdir)
    write_claude(workdir, CLAUDE_TWO, time.time())     # the folder's newest, not this terminal's
    broker.save_records({"alpha": {"start": "claude", "created": 1, "cwd": str(workdir),
                                   "conversation": CLAUDE_ONE}})
    tmux = FakeTmux()
    monkeypatch.setattr(broker, "tmux", tmux)
    broker.reconcile()
    launched = tmux.launched()["alpha"]
    assert CLAUDE_TWO not in launched and CLAUDE_ONE not in launched
    assert "claude --resume" in launched


def test_a_new_claude_terminal_records_the_conversation_it_was_given(monkeypatch, tmp_path):
    workdir = tmp_path / "git"
    workdir.mkdir()
    broker = _broker_for_restart(monkeypatch, tmp_path, workdir)
    monkeypatch.setattr(broker, "MAX_SESSIONS", 4)
    tmux = FakeTmux()
    monkeypatch.setattr(broker, "tmux", tmux)
    broker.create({"name": "claude-one", "start": "claude"})
    assigned = broker.load_records()["claude-one"]["conversation"]
    assert assigned and len(assigned) == 36
    assert "--session-id " + assigned in tmux.launched()["claude-one"]
    # Codex names its own conversation later, so a new Codex terminal starts without one and
    # its creation does not wait for a record Codex has not written yet.
    began = time.monotonic()
    broker.create({"name": "codex-one", "start": "codex"})
    assert time.monotonic() - began < 2.0
    assert broker.load_records()["codex-one"]["conversation"] == ""


def _codex_fixture(monkeypatch, tmp_path, processes):
    workdir = tmp_path / "git"
    workdir.mkdir()
    broker = _broker_for_restart(monkeypatch, tmp_path, workdir)
    monkeypatch.setattr(broker, "codex_process",
                        lambda name: processes(workdir).get(name))
    return broker, workdir


def test_a_codex_terminal_is_bound_to_the_conversation_its_own_process_started(
        monkeypatch, tmp_path):
    """Codex writes its record only at the first message, minutes after the terminal was made.
    The conversation is the one that began when THIS terminal's Codex process started."""
    now = time.time()
    broker, workdir = _codex_fixture(monkeypatch, tmp_path, lambda folder: {
        "alpha": (now - 900.0, str(folder)), "beta": (now - 300.0, str(folder))})
    # An older conversation in the same folder is still being written now, and a headless
    # Codex run began in the same folder between the two terminals: neither is a terminal's.
    write_codex(workdir / "codex", workdir, "0a1b2c3d-9999-4999-8999-999999999999",
                now - 5000, written_at=now)
    write_codex(workdir / "codex", workdir, "0a1b2c3d-8888-4888-8888-888888888888", now - 600)
    write_codex(workdir / "codex", workdir, CODEX_ONE, now - 899.0, written_at=now - 10)
    write_codex(workdir / "codex", workdir, CODEX_TWO, now - 298.9, written_at=now - 200)
    records = {"alpha": {"start": "codex", "created": int(now - 912), "cwd": str(workdir)},
               "beta": {"start": "codex", "created": int(now - 301), "cwd": str(workdir),
                        "conversation": ""},
               "shell": {"start": "shell", "created": 1, "cwd": str(workdir)}}
    assert broker.bind_codex(records) is True
    assert records["alpha"]["conversation"] == CODEX_ONE
    assert records["beta"]["conversation"] == CODEX_TWO
    assert "conversation" not in records["shell"]
    assert broker.bind_codex(records) is False          # nothing left to bind


def test_a_codex_conversation_that_could_be_two_terminals_is_bound_to_neither(
        monkeypatch, tmp_path):
    now = time.time()
    broker, workdir = _codex_fixture(monkeypatch, tmp_path, lambda folder: {
        "alpha": (now - 100.0, str(folder)), "beta": (now - 99.0, str(folder)),
        "gamma": (now - 100.0, str(folder / "elsewhere"))})
    write_codex(workdir / "codex", workdir, CODEX_ONE, now - 98.5)
    records = {name: {"start": "codex", "created": int(now - 110), "cwd": str(workdir)}
               for name in ("alpha", "beta", "gamma")}
    assert broker.bind_codex(records) is False
    assert all(not record.get("conversation") for record in records.values())
    # Two conversations and two terminals a second apart are still not told apart by guessing.
    write_codex(workdir / "codex", workdir, CODEX_TWO, now - 99.5)
    assert broker.bind_codex(records) is False
    # A conversation another terminal already holds is never given to a second one.
    held = {"alpha": {"start": "codex", "created": 1, "cwd": str(workdir),
                      "conversation": CODEX_ONE},
            "beta": {"start": "codex", "created": 2, "cwd": str(workdir)}}
    monkeypatch.setattr(broker, "codex_process", lambda name: (now - 99.0, str(workdir)))
    assert broker.bind_codex(held) is True
    assert held["beta"]["conversation"] == CODEX_TWO


def test_codex_conversations_are_checked_against_what_is_on_disk(monkeypatch, tmp_path):
    workdir = tmp_path / "git"
    workdir.mkdir()
    broker = _broker_for_restart(monkeypatch, tmp_path, workdir)
    other = tmp_path / "elsewhere"
    other.mkdir()
    write_codex(workdir / "codex", other, CODEX_TWO, time.time())
    assert broker.conversation_exists("codex", str(other), CODEX_TWO)
    assert not broker.conversation_exists("codex", str(other), CLAUDE_ONE)


# ── two devices must not both claim the same final slot ───────────


def _at_once(work, names):
    """Run one creation per name, all entering together, and collect their outcomes."""
    barrier = threading.Barrier(len(names))
    results = []
    lock = threading.Lock()

    def run(name):
        barrier.wait()
        try:
            answer = work(name)
            with lock:
                results.append(("created", name, answer))
        except Exception as refused:               # noqa: BLE001 - the broker's own refusal
            with lock:
                results.append(("refused", name, getattr(refused, "error", repr(refused))))

    threads = [threading.Thread(target=run, args=(name,)) for name in names]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
        assert not thread.is_alive()
    return results


def test_two_devices_at_once_cannot_both_take_the_last_slot(monkeypatch, tmp_path):
    broker = _broker_for_restart(monkeypatch, tmp_path, tmp_path / "git")
    (tmp_path / "git").mkdir()
    monkeypatch.setattr(broker, "MAX_SESSIONS", 1)
    tmux = FakeTmux(delay=0.2)                      # a slow launch widens the window the slot must close
    monkeypatch.setattr(broker, "tmux", tmux)
    results = _at_once(lambda name: broker.create({"name": name, "start": "shell"}),
                       ["one", "two"])
    assert [item[0] for item in results].count("created") == 1, results
    assert sorted(item[2] for item in results if item[0] == "refused") == ["too_many"]
    created = [item[1] for item in results if item[0] == "created"][0]
    assert sorted(tmux.sessions) == [broker.KEEPER, "console-" + created]
    assert sorted(broker.load_records()) == [created]
    assert getattr(broker, "_pending", set()) == set()


def test_two_devices_at_once_with_one_name_get_one_terminal(monkeypatch, tmp_path):
    broker = _broker_for_restart(monkeypatch, tmp_path, tmp_path / "git")
    (tmp_path / "git").mkdir()
    monkeypatch.setattr(broker, "MAX_SESSIONS", 4)
    tmux = FakeTmux(delay=0.2)
    monkeypatch.setattr(broker, "tmux", tmux)
    results = _at_once(lambda name: broker.create({"name": "same", "start": "shell"}), ["a", "b"])
    assert [item[0] for item in results].count("created") == 1, results
    assert [item[2] for item in results if item[0] == "refused"] == ["name_taken"]
    assert sorted(tmux.sessions) == [broker.KEEPER, "console-same"]
    assert sorted(broker.load_records()) == ["same"]


def test_a_creation_that_fails_keeps_no_slot_and_no_session(monkeypatch, tmp_path):
    broker = _broker_for_restart(monkeypatch, tmp_path, tmp_path / "git")
    (tmp_path / "git").mkdir()
    monkeypatch.setattr(broker, "MAX_SESSIONS", 1)
    tmux = FakeTmux()
    monkeypatch.setattr(broker, "tmux", tmux)
    # The provider is not installed: the launch fails before tmux is asked for anything.
    monkeypatch.setattr(broker, "program", lambda name: None)
    with pytest.raises(broker.Refused) as refused:
        broker.create({"name": "one", "start": "claude"})
    assert refused.value.error == "program_missing"
    assert getattr(broker, "_pending", set()) == set()
    assert "console-one" not in tmux.sessions
    assert broker.load_records() == {}
    # A launch that failed after tmux had made the session leaves nothing untracked either.
    def launch_then_fail(name, start, workdir, restored=False, conversation=""):
        broker.tmux("new-session", "-d", "-s", broker.PREFIX + name, "-x", "80", "-y", "50",
                    "-c", workdir)
        raise broker.Refused(500, "not_started", "tmux refused the rest")

    real_launch = broker.launch
    monkeypatch.setattr(broker, "launch", launch_then_fail)
    with pytest.raises(broker.Refused):
        broker.create({"name": "two", "start": "shell"})
    assert "console-two" not in tmux.sessions
    assert broker.load_records() == {}
    # The slot the failures held is free again, so the operator's retry works.
    monkeypatch.setattr(broker, "launch", real_launch)
    monkeypatch.setattr(broker, "program", lambda name: "/usr/bin/" + name)
    assert broker.create({"name": "three", "start": "shell"})["created"] is True
    assert sorted(tmux.sessions) == [broker.KEEPER, "console-three"]
    assert sorted(broker.load_records()) == ["three"]


# ── two image pastes in one second must not overwrite each other ───────────


class _FrozenClock:
    """One second, frozen: the clock no longer keeps two pastes' names apart."""

    def strftime(self, fmt, t=None):
        return "20261121-120000"

    def gmtime(self, t=None):
        return time.gmtime(0)

    def time(self):
        return 1_800_000_000.0

    def monotonic(self):
        return 50.0


def test_two_pastes_in_one_second_are_two_intact_files(monkeypatch, tmp_path):
    broker = load_broker()
    monkeypatch.setattr(broker, "PASTE_DIR", str(tmp_path / "pastes"))
    monkeypatch.setattr(broker, "PASTE_KEEP", 2)
    monkeypatch.setattr(broker, "time", _FrozenClock())
    tmux = FakeTmux()
    tmux.sessions = {"console-fixes": "shell", "console-other": "shell"}
    monkeypatch.setattr(broker, "tmux", tmux)
    first = b"\x89PNG\r\n\x1a\n" + b"the first image"
    second = b"\x89PNG\r\n\x1a\n" + b"the second image"
    one = broker.image("fixes", first)
    two = broker.image("other", second)
    assert one["saved"] != two["saved"]
    assert pathlib.Path(one["saved"]).read_bytes() == first
    assert pathlib.Path(two["saved"]).read_bytes() == second
    typed = [(args[3], args[4]) for args in tmux.calls if args[0] == "send-keys"]
    assert typed == [("=console-fixes:", one["saved"] + " "),
                     ("=console-other:", two["saved"] + " ")]
    # The same terminal twice in that same second must still produce two files.
    again = broker.image("fixes", first)
    assert again["saved"] != one["saved"]
    assert pathlib.Path(again["saved"]).read_bytes() == first
    # The bound still holds: PASTE_KEEP files stay, and the paste just made is one of them.
    # (Which of two older pastes written in the same instant goes is not asserted: on a
    # filesystem that stamps them alike neither is the older one.)
    kept = sorted(item.name for item in (tmp_path / "pastes").iterdir())
    assert len(kept) == 2 and pathlib.Path(again["saved"]).name in kept


def test_a_paste_never_truncates_a_file_the_name_already_fits(monkeypatch, tmp_path):
    broker = load_broker()
    monkeypatch.setattr(broker, "PASTE_DIR", str(tmp_path / "pastes"))
    monkeypatch.setattr(broker, "time", _FrozenClock())
    tmux = FakeTmux()
    tmux.sessions = {"console-fixes": "shell"}
    monkeypatch.setattr(broker, "tmux", tmux)
    (tmp_path / "pastes").mkdir()
    taken = tmp_path / "pastes" / "fixes-20261121-120000-0.png"
    taken.write_bytes(b"already here")
    data = b"\x89PNG\r\n\x1a\n" + b"new image"
    saved = broker.image("fixes", data)["saved"]
    assert saved != str(taken)
    assert taken.read_bytes() == b"already here"
    assert pathlib.Path(saved).read_bytes() == data
    assert oct(pathlib.Path(saved).stat().st_mode & 0o777) == "0o600"
