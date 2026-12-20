"""Tests for ``worker_client.py``: the agent side of the inbox.

The client is what a synthetic job and the launchers use: it registers a job through the
admin file, registers a run, publishes progress, asks the operator a question and then waits
for the answer with a cursor kept in a state file. These tests run the real script (loaded by
path rather than imported, because it is a standalone program) against the real ``app.py`` on
a loopback port with a temporary database, so the answer the client receives is the one the
real store wrote, not a fixture's idea of one.

Nothing here needs the push service, the agent harness or a second host: ``webpush`` is a
recording stand-in, as in the container tests.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import threading
import types
import urllib.error
from http.server import ThreadingHTTPServer

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONSOLE_DIR = os.path.join(REPO, "local_observe", "console")
CLIENT = os.path.join(REPO, "local_observe", "console", "worker_client.py")

HUMAN = "Basic Zml4dHVyZS1vd25lcjpmaXh0dXJlLXBhc3N3b3Jk"
IDENTITY = {"identity": "owner-operator", "role": "human"}
ADMIN = "admin-token-for-the-client-test"


class _FakeWebPush(types.ModuleType):
    def __init__(self) -> None:
        super().__init__("webpush")
        self.generated = 0

    def generate_vapid_keys(self):
        self.generated += 1
        return "PUB-%d" % self.generated, "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n"

    def send_push(self, *args, **kwargs):
        return {"status": 201, "reason": "Created"}


class _Reply(io.BytesIO):
    status = 200


class _NativeIdentity:
    def __init__(self) -> None:
        self.calls: list = []

    def open(self, request, timeout):
        assert request.full_url == "https://operator.example.test/v1/me"
        self.calls.append(request)
        claim = IDENTITY if request.get_header("Authorization") == HUMAN else \
            {"identity": "assistant", "role": "agent"}
        return _Reply(json.dumps(claim).encode())


def _load(name, filename, folder=CONSOLE_DIR):
    spec = importlib.util.spec_from_file_location(name, os.path.join(folder, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _app(monkeypatch, tmp_path):
    (tmp_path / "admin.token").write_text(ADMIN + "\n", encoding="utf-8")
    monkeypatch.setenv("LO_CONSOLE_DEVICES", "pixel")
    monkeypatch.setenv("LO_CONSOLE_STORE", str(tmp_path / "data" / "subscriptions.json"))
    monkeypatch.setenv("LO_CONSOLE_KEYS", str(tmp_path / "data" / "vapid.json"))
    monkeypatch.setenv("LO_CONSOLE_SUBJECT", "mailto:ops@console.example")
    monkeypatch.setenv("LO_CONSOLE_SETTINGS_FILE", str(tmp_path / "data" / "console.json"))
    monkeypatch.setenv("LO_CONSOLE_LINK_DOMAINS", "console.example")
    monkeypatch.setenv("LO_CONSOLE_PUBLIC_URL", "https://console.example")
    monkeypatch.setenv("LO_CONSOLE_WEBHOOK_BASE", "")
    monkeypatch.setenv("LO_CONSOLE_WEBHOOK_SECRET", "test-secret")
    monkeypatch.setenv("LO_CONSOLE_HUMAN_IDENTITY_URL", "https://operator.example.test/v1/me")
    monkeypatch.setenv("LO_CONSOLE_HUMAN_IDENTITY", "owner-operator")
    monkeypatch.setenv("LO_CONSOLE_INBOX_ENABLED", "1")
    monkeypatch.setenv("LO_CONSOLE_INBOX_DB", str(tmp_path / "data" / "inbox.sqlite3"))
    monkeypatch.setenv("LO_CONSOLE_INBOX_ADMIN_TOKEN_FILE", str(tmp_path / "admin.token"))
    monkeypatch.setitem(sys.modules, "webpush", _FakeWebPush())
    monkeypatch.setitem(sys.modules, "inbox", _load("assistant_inbox_for_client", "inbox.py"))
    monkeypatch.setitem(sys.modules, "terminals", _load("console_terminals_for_client", "terminals.py"))
    monkeypatch.setitem(sys.modules, "settings", _load("lo_console_settings_for_client", "settings.py"))
    app = _load("lo_console_for_client", "app.py")
    monkeypatch.setattr(app, "IDENTITY_OPENER", _NativeIdentity())
    server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return app, server


@pytest.fixture()
def console(monkeypatch, tmp_path):
    app, server = _app(monkeypatch, tmp_path)
    ns = types.SimpleNamespace(
        app=app, tmp=tmp_path, port=server.server_address[1],
        base="http://127.0.0.1:%d" % server.server_address[1],
        client=_load("assistant_inbox_client", "worker_client.py", REPO + "/local_observe/console"))
    yield ns
    server.shutdown()
    server.server_close()


def _owner(ns, method, path, body=None):
    """One operator call over real HTTP (the same verifier the review page uses)."""
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", ns.port, timeout=10)
    data = None if body is None else json.dumps(body).encode()
    conn.request(method, path, body=data,
                 headers={"Authorization": HUMAN, "Content-Type": "application/json"})
    response = conn.getresponse()
    payload = response.read()
    conn.close()
    return response.status, (json.loads(payload) if payload else None)


def _run_client(ns, *args):
    return ns.client.main(["--base", ns.base, "--json"] + list(args))


def _json_lines(captured: str) -> list:
    return [json.loads(line) for line in captured.splitlines() if line.strip()]


def test_the_client_registers_a_job_asks_and_receives_exactly_one_answer(console, capsys):
    tmp = console.tmp
    token_file = str(tmp / "run.token")
    state_file = str(tmp / "run.json")
    assert _run_client(
        console, "register-job", "--title", "Synthetic job", "--host", "host-d",
        "--session", "pi-session-1", "--pr", "https://git.example/pr/1",
        "--admin-token-file", str(tmp / "admin.token"), "--token-out", token_file,
        "--state-file", state_file) == 0
    minted = _json_lines(capsys.readouterr().out)[-1]
    assert minted["job_id"].startswith("job_") and minted["token_file"] == token_file
    if os.name == "posix":
        # chmod has no meaning on Windows, so this rule is only checkable on a POSIX host;
        # the container and every worker host are POSIX.
        assert os.stat(token_file).st_mode & 0o077 == 0, \
            "the run token file is not readable by others"
    assert os.stat(token_file).st_size > 20

    assert _run_client(console, "register-run", "--agent-kind", "pi", "--host", "host-d",
                       "--launch-mode", "local", "--title", "Night shift",
                       "--token-file", token_file, "--state-file", state_file) == 0
    run = _json_lines(capsys.readouterr().out)[-1]["run"]
    assert run["run_id"].startswith("run_") and run["state"] == "working"

    assert _run_client(console, "progress", "--text", "Reading the diff",
                       "--token-file", token_file, "--state-file", state_file) == 0
    progress = _json_lines(capsys.readouterr().out)[-1]
    assert progress["run"]["state"] == "working"
    assert progress["job"]["progress"]["text"] == "Reading the diff"

    assert _run_client(
        console, "ask", "--text", "May I delete the staging copy?",
        "--responses", "approve,deny", "--recommend", "approve",
        "--recommend-reason", "It is a copy; the canonical tree is untouched",
        "--blocked", "Nothing else would run", "--blocking",
        "--token-file", token_file, "--state-file", state_file) == 0
    request = _json_lines(capsys.readouterr().out)[-1]["request"]
    assert request["blocking"] is True and request["revision"] == 1

    status, answered = _owner(console, "POST",
                              "/api/service-jobs/inbox/requests/%s/answer"
                              % request["request_id"],
                              {"revision": 1, "answer": "approve", "idempotency_key": "k-1"})
    assert status == 200 and answered["delivery"]["state"] == "saved"

    assert _run_client(console, "wait", "--timeout", "5", "--token-file", token_file,
                       "--state-file", state_file) == 0
    received = _json_lines(capsys.readouterr().out)
    assert len(received) == 1, received
    assert received[0]["request_id"] == request["request_id"]
    assert received[0]["response"] == "approve"
    assert received[0]["delivery"]["state"] == "saved"
    with open(state_file, encoding="utf-8") as handle:
        state = json.load(handle)
    assert state["cursor"] == received[0]["seq"]

    # The cursor did its job: the same answer is not handed over a second time.
    assert _run_client(console, "wait", "--timeout", "1", "--token-file", token_file,
                       "--state-file", state_file) == 2
    assert capsys.readouterr().out.strip() == ""

    # The client acknowledged receipt, so the operator's item says so.
    status, read = _owner(console, "GET",
                          "/api/service-jobs/inbox/requests/%s" % request["request_id"])
    assert status == 200 and read["request"]["delivery"]["state"] == "received"


@pytest.mark.parametrize("ack_mode", [["--no-ack"], []], ids=["no-ack", "default"])
def test_the_client_reports_a_failed_handover_so_the_owner_can_see_it(console, capsys, ack_mode):
    """The worker's own failure report reaches the operator with either wait mode.

    ``--no-ack`` leaves the answer saved, so the report is the first one. The default wait
    hands the answer over and reports receipt, and the worker then says it did not take it:
    the operator must still see the failed dispatch.
    """
    tmp = console.tmp
    token_file = str(tmp / "run.token")
    state_file = str(tmp / "run.json")
    assert _run_client(console, "register-job", "--title", "Synthetic job",
                       "--admin-token-file", str(tmp / "admin.token"),
                       "--token-out", token_file, "--state-file", state_file) == 0
    capsys.readouterr()
    assert _run_client(console, "register-run", "--agent-kind", "assistant", "--host", "host-a",
                       "--token-file", token_file, "--state-file", state_file) == 0
    capsys.readouterr()
    assert _run_client(console, "ask", "--text", "Question", "--responses", "yes,no",
                       "--optional", "--token-file", token_file,
                       "--state-file", state_file) == 0
    request = _json_lines(capsys.readouterr().out)[-1]["request"]
    assert request["blocking"] is False
    status, answered = _owner(console, "POST",
                              "/api/service-jobs/inbox/requests/%s/answer"
                              % request["request_id"],
                              {"revision": 1, "answer": "yes", "idempotency_key": "k-2"})
    assert status == 200
    assert _run_client(console, "wait", "--timeout", "5", *ack_mode, "--token-file",
                       token_file, "--state-file", state_file) == 0
    answer = _json_lines(capsys.readouterr().out)[-1]
    assert _run_client(console, "ack", "--answer-id", answer["answer_id"],
                       "--status", "failed", "--detail", "the session had already exited",
                       "--token-file", token_file, "--state-file", state_file) == 0
    assert _json_lines(capsys.readouterr().out)[-1]["answer"]["delivery"]["state"] == \
        "dispatch_failed"
    status, read = _owner(console, "GET",
                          "/api/service-jobs/inbox/requests/%s" % request["request_id"])
    assert status == 200
    assert read["request"]["delivery"]["state"] == "dispatch_failed"
    assert read["request"]["delivery"]["label"] == "dispatch failed"


def test_the_client_refuses_plain_http_to_another_host_and_missing_credentials(console, capsys,
                                                                             monkeypatch):
    tmp = console.tmp
    client = console.client
    # No admin file in the environment for this test: the missing-credential path is real.
    monkeypatch.delenv("LO_CONSOLE_INBOX_ADMIN_TOKEN_FILE", raising=False)
    monkeypatch.delenv("LO_CONSOLE_WORKER_TOKEN_FILE", raising=False)
    # A run token is never put on a clear wire to another host.
    assert client.main(["--base", "http://harness.example", "register-run",
                        "--agent-kind", "pi", "--token-file", str(tmp / "run.token")]) == 3
    assert "use https" in capsys.readouterr().err
    # register-job with neither the admin file nor an operator credential is refused.
    assert client.main(["--base", console.base, "register-job", "--title", "x",
                        "--token-out", str(tmp / "run.token")]) == 3
    assert "admin-token-file" in capsys.readouterr().err
    # A missing token file is a configuration problem, not a refused request.
    assert client.main(["--base", console.base, "progress", "--text", "x",
                        "--token-file", str(tmp / "absent.token"),
                        "--state-file", str(tmp / "absent.json")]) == 3
    assert "run token" in capsys.readouterr().err
    # An empty operator credential file is refused before anything is dialled.
    credential = tmp / "owner.credential"
    credential.write_text("\n", encoding="utf-8")
    assert client.main(["--base", console.base, "register-job", "--title", "x",
                        "--owner-credential-file", str(credential),
                        "--token-out", str(tmp / "run.token")]) == 3
    assert "empty" in capsys.readouterr().err


def test_the_client_can_mint_with_the_owners_own_login(console, capsys):
    """The operator-authenticated mint is the second offered route, and it works."""
    tmp = console.tmp
    credential = tmp / "owner.credential"
    credential.write_text(HUMAN + "\n", encoding="utf-8")
    assert _run_client(console, "register-job", "--title", "Owner minted",
                       "--owner-credential-file", str(credential),
                       "--token-out", str(tmp / "run.token"),
                       "--state-file", str(tmp / "run.json")) == 0
    minted = _json_lines(capsys.readouterr().out)[-1]
    assert minted["job_id"].startswith("job_")


@pytest.mark.skipif(os.name != "posix", reason="file modes are a POSIX matter")
def test_the_run_token_is_private_from_its_first_byte_whatever_the_umask(console, tmp_path):
    client = console.client
    before = os.umask(0)
    try:
        path = client._write_token(str(tmp_path / "run.token"), "synthetic-token-one", force=False)
        assert os.stat(path).st_mode & 0o777 == 0o600
        with pytest.raises(client.ClientError, match="already exists"):
            client._write_token(path, "synthetic-token-two", force=False)
        assert open(path, encoding="utf-8").read() == "synthetic-token-one\n"
        client._write_token(path, "synthetic-token-three", force=True)
        assert os.stat(path).st_mode & 0o777 == 0o600
        assert open(path, encoding="utf-8").read() == "synthetic-token-three\n"
        client.save_state(str(tmp_path / "state.json"), {"cursor": 4})
        client.save_state(str(tmp_path / "state.json"), {"cursor": 5})
        assert os.stat(tmp_path / "state.json").st_mode & 0o777 == 0o600
        assert client.load_state(str(tmp_path / "state.json")) == {"cursor": 5}
    finally:
        os.umask(before)


@pytest.mark.skipif(os.name != "posix", reason="file modes are a POSIX matter")
def test_a_token_file_that_cannot_be_made_private_is_refused_not_kept(console, tmp_path, monkeypatch):
    client = console.client
    # a filesystem that ignores the mode it was asked for
    monkeypatch.setattr(client.stat, "S_IMODE", lambda mode: 0o644)
    with pytest.raises(client.ClientError, match="could not be made private"):
        client._write_token(str(tmp_path / "run.token"), "synthetic-token", force=False)
    monkeypatch.undo()
    assert not (tmp_path / "run.token").exists()


def _two_questions(console, capsys):
    """A registered job and run with two open questions. Returns the files and both requests."""
    tmp = console.tmp
    files = ["--token-file", str(tmp / "run.token"), "--state-file", str(tmp / "run.json")]
    assert _run_client(console, "register-job", "--title", "Synthetic job", "--host", "host-d",
                       "--session", "pi-session-1", "--admin-token-file", str(tmp / "admin.token"),
                       "--token-out", str(tmp / "run.token"), "--state-file", str(tmp / "run.json")) == 0
    assert _run_client(console, "register-run", "--agent-kind", "pi", "--host", "host-d",
                       "--launch-mode", "local", "--title", "Night shift", *files) == 0
    requests = []
    for text in ("First question?", "Second question?"):
        assert _run_client(console, "ask", "--text", text, "--responses", "yes,no", "--optional", *files) == 0
        requests.append(_json_lines(capsys.readouterr().out)[-1]["request"])
    return files, requests


def _answer(console, request, value, key):
    status, answered = _owner(console, "POST", "/api/service-jobs/inbox/requests/%s/answer" % request["request_id"],
                              {"revision": request["revision"], "answer": value, "idempotency_key": key})
    assert status == 200, answered


def _delivery(console, request):
    status, read = _owner(console, "GET", "/api/service-jobs/inbox/requests/%s" % request["request_id"])
    assert status == 200, read
    return read["request"]["delivery"]["state"]


def test_two_questions_answered_out_of_order_each_reach_their_own_waiter(console, capsys):
    files, (first, second) = _two_questions(console, capsys)
    _answer(console, second, "no", "k-2")           # the second question is answered first
    # The waiter for the first question gets nothing, and does not consume the other answer.
    assert _run_client(console, "wait", "--timeout", "1", "--request-id", first["request_id"], *files) == 2
    assert _json_lines(capsys.readouterr().out) == []
    assert _delivery(console, second) == "saved"
    _answer(console, first, "yes", "k-1")
    assert _run_client(console, "wait", "--timeout", "5", "--request-id", first["request_id"], *files) == 0
    got = _json_lines(capsys.readouterr().out)
    assert [(item["request_id"], item["response"]) for item in got] == [(first["request_id"], "yes")]
    assert (_delivery(console, first), _delivery(console, second)) == ("received", "saved")
    assert _run_client(console, "wait", "--timeout", "5", "--request-id", second["request_id"], *files) == 0
    got = _json_lines(capsys.readouterr().out)
    assert [(item["request_id"], item["response"]) for item in got] == [(second["request_id"], "no")]
    assert _delivery(console, second) == "received"
    # Nothing is handed over twice, to a bound waiter or to a plain one.
    for extra in (["--request-id", first["request_id"]], ["--request-id", second["request_id"]], []):
        assert _run_client(console, "wait", "--timeout", "1", *extra, *files) == 2
        assert _json_lines(capsys.readouterr().out) == []


@pytest.mark.parametrize("stop_in", ["hand-over", "acknowledgement"])
def test_a_stop_between_two_answers_in_one_page_loses_neither(console, capsys, monkeypatch, stop_in):
    files, (first, second) = _two_questions(console, capsys)
    _answer(console, first, "yes", "k-1")
    _answer(console, second, "no", "k-2")
    client = console.client
    seen = {"emit": 0, "ack": 0}
    real_emit, real_call = client._emit, client._call

    def stopping_emit(args, out, obj, sentence):
        seen["emit"] += 1
        if stop_in == "hand-over" and seen["emit"] == 2:
            raise KeyboardInterrupt
        return real_emit(args, out, obj, sentence)

    def failing_call(base, path, method="GET", body=None, headers=None, **kwargs):
        if path.endswith("/ack"):
            seen["ack"] += 1
            if stop_in == "acknowledgement" and seen["ack"] == 2:
                return 503, {"error": "busy"}
        return real_call(base, path, method, body, headers, **kwargs)

    monkeypatch.setattr(client, "_emit", stopping_emit)
    monkeypatch.setattr(client, "_call", failing_call)
    try:
        code = _run_client(console, "wait", "--timeout", "5", *files)
    except KeyboardInterrupt:
        code = "stopped"
    assert code != 0
    monkeypatch.setattr(client, "_emit", real_emit)
    monkeypatch.setattr(client, "_call", real_call)
    before = [item["response"] for item in _json_lines(capsys.readouterr().out) if "response" in item]
    if stop_in == "acknowledgement":
        # The second answer was printed before its acknowledgement failed, so it is re-delivered.
        assert before == ["yes", "no"]
    else:
        # KeyboardInterrupt during print: the second answer was not printed yet.
        assert before == ["yes"]
    assert _run_client(console, "wait", "--timeout", "5", *files) == 0
    after = [item["response"] for item in _json_lines(capsys.readouterr().out) if "response" in item]
    assert after == ["no"]                           # the second answer again, the first is not repeated
    assert _run_client(console, "wait", "--timeout", "1", *files) == 2
    assert (_delivery(console, first), _delivery(console, second)) == ("received", "received")


def _answered_question(console, capsys, key):
    """One registered run whose optional question the operator has answered: files, request."""
    tmp = console.tmp
    files = ["--token-file", str(tmp / "run.token"), "--state-file", str(tmp / "run.json")]
    assert _run_client(console, "register-job", "--title", "Synthetic job",
                       "--admin-token-file", str(tmp / "admin.token"),
                       "--token-out", str(tmp / "run.token"),
                       "--state-file", str(tmp / "run.json")) == 0
    assert _run_client(console, "register-run", "--agent-kind", "assistant", "--host", "host-a",
                       *files) == 0
    assert _run_client(console, "ask", "--text", "Question", "--responses", "yes,no",
                       "--optional", *files) == 0
    request = _json_lines(capsys.readouterr().out)[-1]["request"]
    _answer(console, request, "yes", key)
    return files, request


def _handover_failure(monkeypatch, client, *, always: bool):
    """Make the client's hand-over raise; with `always` it keeps raising, else only the first."""
    real_emit, seen = client._emit, {"emit": 0}

    def failing(args, out, obj, sentence):
        seen["emit"] += 1
        if always or seen["emit"] == 1:
            raise OSError(32, "Broken pipe")
        return real_emit(args, out, obj, sentence)

    monkeypatch.setattr(client, "_emit", failing)
    return real_emit


def test_a_default_wait_reports_a_failed_handover_rather_than_receipt(console, capsys, monkeypatch):
    """The default wait acknowledges only after the answer was handed over."""
    files, request = _answered_question(console, capsys, "k-3")
    client = console.client
    _handover_failure(monkeypatch, client, always=True)
    assert _run_client(console, "wait", "--timeout", "5", *files) == 1
    capsys.readouterr()
    assert _delivery(console, request) == "dispatch_failed"
    status, read = _owner(console, "GET",
                          "/api/service-jobs/inbox/requests/%s" % request["request_id"])
    assert status == 200
    assert read["request"]["delivery"]["label"] == "dispatch failed"


def test_no_ack_leaves_the_answer_saved(console, capsys):
    """`--no-ack` is unchanged: nothing is reported until the worker says so itself."""
    files, request = _answered_question(console, capsys, "k-5")
    assert _run_client(console, "wait", "--timeout", "5", "--no-ack", *files) == 0
    capsys.readouterr()
    assert _delivery(console, request) == "saved"


def test_a_repeated_handover_failure_stays_dispatch_failed(console, capsys, monkeypatch):
    files, request = _answered_question(console, capsys, "k-6")
    client = console.client
    _handover_failure(monkeypatch, client, always=True)
    for _ in range(2):
        assert _run_client(console, "wait", "--timeout", "2", *files) == 1
        capsys.readouterr()
        assert _delivery(console, request) == "dispatch_failed"
    # The second failure report moved nothing; the answer is still there to try again.
    state = json.loads((console.tmp / "run.json").read_text(encoding="utf-8"))
    assert state.get("handled", []) == []


def test_a_successful_retry_after_a_failed_handover_reaches_received(console, capsys, monkeypatch):
    files, request = _answered_question(console, capsys, "k-7")
    client = console.client
    real_emit = _handover_failure(monkeypatch, client, always=False)
    assert _run_client(console, "wait", "--timeout", "2", *files) == 1
    capsys.readouterr()
    assert _delivery(console, request) == "dispatch_failed"
    # The worker tries again with the hand-over working: received, and the answer once.
    monkeypatch.setattr(client, "_emit", real_emit)
    assert _run_client(console, "wait", "--timeout", "5", *files) == 0
    assert [item["response"] for item in _json_lines(capsys.readouterr().out)] == ["yes"]
    assert _delivery(console, request) == "received"


def test_a_stale_failure_after_a_resumed_answer_moves_nothing(console, capsys):
    files, request = _answered_question(console, capsys, "k-8")
    assert _run_client(console, "wait", "--timeout", "5", *files) == 0
    answer = _json_lines(capsys.readouterr().out)[-1]
    assert _delivery(console, request) == "received"
    assert _run_client(console, "progress", "--text", "Carrying on", *files) == 0
    capsys.readouterr()
    assert _delivery(console, request) == "resumed"
    # A failure report that arrives after the run has resumed work is stale.
    assert _run_client(console, "ack", "--answer-id", answer["answer_id"],
                       "--status", "failed", "--detail", "the session had already exited",
                       *files) == 0
    assert _json_lines(capsys.readouterr().out)[-1]["answer"]["delivery"]["state"] == "resumed"
    assert _delivery(console, request) == "resumed"
