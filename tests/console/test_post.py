"""Tests for ``post.py`` — the producer side of the Chat tab.

The client posts one message as a named producer and revises it later. These tests run the
SHIPPED script (loaded by path, because its filename has a hyphen) against a small fake server
on loopback, so what is asserted is the request the console would receive and the answer the
client makes of it. Nothing here needs the assistant, a host or a database.

The fake server answers the two producer routes only; the route contract itself belongs to the
console and is covered by the console's own unit tests for ``chat.py``. What is pinned here is
the client's half: the body it sends, the id it reuses on a retry, the token it never puts in an
argument or a message, and the exit code for each class of failure.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import threading

import pytest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CLIENT = os.path.join(REPO, "local_observe", "console", "post.py")
TOKEN = "producer-token-for-the-post-client-test"
MAIN_THREAD = "thr_main000000000000"


def _load():
    spec = importlib.util.spec_from_file_location("console_chat_post", CLIENT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Answer:
    """The two producer routes, recording every request on the way through."""

    def __init__(self) -> None:
        self.calls: list = []
        self.status = 200
        self.payload: dict = {}
        self.seen: set = set()


def _handler(answer: _Answer):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            return

        def _reply(self, status: int, obj: dict) -> None:
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
            answer.calls.append((self.path, dict(self.headers), body))
            if answer.status != 200:
                return self._reply(answer.status, answer.payload)
            if self.path == "/api/chat/producer/messages":
                producer_id = body["producer_message_id"]
                replayed = producer_id in answer.seen
                answer.seen.add(producer_id)
                message = {
                    "message_id": "msg_0123456789abcdef",
                    "thread_id": body.get("thread_id") or MAIN_THREAD,
                    "seq": 1, "author": "night-fixer", "kind": body.get("kind", "text"),
                    "text": body["text"], "revision": 1, "reply_to": body.get("reply_to", ""),
                    "client_message_id": producer_id, "status": "posted",
                }
                reply = {"message": message, "replayed": replayed}
                if body.get("push"):
                    reply["push"] = {"sent": 2, "failed": 0}
                return self._reply(200, reply)
            if self.path == "/api/chat/producer/messages/msg_0123456789abcdef/revise":
                return self._reply(200, {"message": {
                    "message_id": "msg_0123456789abcdef", "thread_id": MAIN_THREAD,
                    "seq": 1, "text": body["text"], "revision": body["revision"] + 1}})
            return self._reply(404, {"error": "not_found"})

    return Handler


@pytest.fixture()
def producer(monkeypatch, tmp_path):
    answer = _Answer()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(answer))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    token_file = tmp_path / "producer.token"
    token_file.write_text(TOKEN + "\n", encoding="utf-8")
    monkeypatch.delenv("LO_CONSOLE_CHAT_BASE", raising=False)
    monkeypatch.delenv("LO_CONSOLE_CHAT_TOKEN_FILE", raising=False)
    port = server.server_address[1]
    ns = type("Producer", (), {})()
    ns.answer = answer
    ns.token_file = str(token_file)
    ns.base = "http://127.0.0.1:%d" % port
    ns.client = _load()
    yield ns
    server.shutdown()
    server.server_close()


def _run(ns, *args, stdin=None):
    return ns.client.main(["--base", ns.base] + list(args))


def _last_json(captured: str) -> dict:
    lines = [line for line in captured.splitlines() if line.strip()]
    return json.loads(lines[-1])


def test_post_sends_one_message_and_prints_the_id_it_generated(producer, capsys):
    assert _run(producer, "--json", "post", "--text", "The nightly fixer finished",
                "--token-file", producer.token_file) == 0
    posted = _last_json(capsys.readouterr().out)
    assert posted["replayed"] is False
    path, headers, body = producer.answer.calls[-1]
    assert path == "/api/chat/producer/messages"
    assert headers["Authorization"] == "Bearer " + TOKEN
    assert body["text"] == "The nightly fixer finished"
    assert body["kind"] == "text"
    assert "push" not in body, "a push is opt-in, and the default must not send one"
    # The id is generated, printed, and is the one the request carried.
    assert body["producer_message_id"] == posted["producer_message_id"]
    assert 8 <= len(posted["producer_message_id"]) <= 64
    assert posted["message"]["message_id"] == "msg_0123456789abcdef"
    # The token is never echoed back at the caller.
    assert TOKEN not in capsys.readouterr().out


def test_a_retry_with_the_same_id_is_reported_as_replayed_and_posts_nothing_new(producer, capsys):
    assert _run(producer, "--json", "post", "--text", "Reading the diff",
                "--kind", "progress", "--message-id", "fixer-20261120-1",
                "--token-file", producer.token_file) == 0
    first = _last_json(capsys.readouterr().out)
    assert first["replayed"] is False
    assert _run(producer, "--json", "post", "--text", "Reading the diff",
                "--kind", "progress", "--message-id", "fixer-20261120-1",
                "--token-file", producer.token_file) == 0
    second = _last_json(capsys.readouterr().out)
    assert second["replayed"] is True
    assert second["producer_message_id"] == "fixer-20261120-1"
    assert producer.answer.calls[-1][2]["producer_message_id"] == "fixer-20261120-1"


def test_push_link_and_job_fields_are_sent_only_when_asked_for(producer, capsys):
    assert _run(producer, "--json", "post", "--text", "The pull request is ready",
                "--link", "/?service_job_plan=0123456789abcdef0123456789abcdef",
                "--job-id", "job_0123456789abcdef", "--push",
                "--token-file", producer.token_file) == 0
    posted = _last_json(capsys.readouterr().out)
    assert posted["push"] == {"sent": 2, "failed": 0}
    body = producer.answer.calls[-1][2]
    assert body["push"] is True
    assert body["link"] == "/?service_job_plan=0123456789abcdef0123456789abcdef"
    assert body["job_id"] == "job_0123456789abcdef"
    assert "reply_to" not in body and "request_id" not in body and "thread_id" not in body


def test_the_text_can_come_from_stdin_and_a_trailing_newline_is_not_the_message(producer,
                                                                              monkeypatch,
                                                                              capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("the assistant's answer is in the app\n"))
    assert _run(producer, "--json", "post", "--token-file", producer.token_file) == 0
    capsys.readouterr()
    assert producer.answer.calls[-1][2]["text"] == "the assistant's answer is in the app"


def test_revise_sends_the_revision_the_caller_holds(producer, capsys):
    assert _run(producer, "--json", "revise", "--message-id", "msg_0123456789abcdef",
                "--revision", "1", "--text", "Two files changed",
                "--token-file", producer.token_file) == 0
    revised = _last_json(capsys.readouterr().out)
    assert revised["message"]["revision"] == 2
    path, headers, body = producer.answer.calls[-1]
    assert path == "/api/chat/producer/messages/msg_0123456789abcdef/revise"
    assert headers["Authorization"] == "Bearer " + TOKEN
    assert body == {"text": "Two files changed", "revision": 1}


def test_a_stale_revision_is_a_refusal_naming_the_current_one(producer, capsys):
    producer.answer.status = 409
    producer.answer.payload = {"error": "stale_revision", "revision": 4,
                               "detail": "someone else revised this message"}
    assert _run(producer, "revise", "--message-id", "msg_0123456789abcdef",
                "--revision", "1", "--text", "stale",
                "--token-file", producer.token_file) == 1
    err = capsys.readouterr().err
    assert "revision 4" in err and "stale_revision" in err
    assert TOKEN not in err


def test_an_unreachable_app_is_one_failure_and_not_a_usage_error(producer, monkeypatch, capsys):
    client = _load()
    assert client.main(["--base", "http://127.0.0.1:1", "post", "--text", "x",
                        "--token-file", producer.token_file]) == 1
    assert "could not be reached" in capsys.readouterr().err


def test_the_client_refuses_before_dialling(producer, monkeypatch, tmp_path, capsys):
    client = producer.client
    before = list(producer.answer.calls)
    # Plain http to another host would put the token on a clear wire.
    assert client.main(["--base", "http://harness.example", "post", "--text", "x",
                        "--token-file", producer.token_file]) == 3
    assert "use https" in capsys.readouterr().err
    # A missing token file is a configuration problem, not a refused request.
    assert _run(producer, "post", "--text", "x",
                "--token-file", str(tmp_path / "absent.token")) == 3
    assert "producer token" in capsys.readouterr().err
    # Nothing was dialled, so the token cannot have been sent anywhere.
    assert producer.answer.calls == before
    # A bad producer id and an oversized text are usage problems too.
    assert _run(producer, "post", "--text", "x", "--message-id", "short",
                "--token-file", producer.token_file) == 3
    assert "8 to 64 characters" in capsys.readouterr().err
    assert _run(producer, "post", "--text", "x" * 8001,
                "--token-file", producer.token_file) == 3
    assert "at most 8000" in capsys.readouterr().err
    assert _run(producer, "post", "--text", "   ",
                "--token-file", producer.token_file) == 3
    assert "empty" in capsys.readouterr().err
    assert producer.answer.calls == before


def test_a_listed_private_address_is_the_only_other_plain_http_origin(producer, capsys, monkeypatch):
    """An assistant may post from its own container to the console over a private network that
    only the two share. The operator lists that address in the console's environment; everything
    else over plain http stays refused, which the test above holds.
    """
    monkeypatch.setenv("LO_CONSOLE_POST_PLAIN_HTTP_HOSTS", "192.0.2.3")
    client = _load()
    assert client._base("http://192.0.2.3:4178") == "http://192.0.2.3:4178"
    assert client._base("https://console.example") == "https://console.example"
    # Same address spelled as another host is still another host.
    assert client.main(["--base", "http://192.0.2.4:4178", "post", "--text", "x",
                        "--token-file", producer.token_file]) == 3
    assert "use https" in capsys.readouterr().err


def test_the_token_is_read_from_a_file_or_the_environment_and_never_from_argv(producer,
                                                                             monkeypatch,
                                                                             capsys):
    monkeypatch.setenv("LO_CONSOLE_CHAT_TOKEN_FILE", producer.token_file)
    assert _run(producer, "post", "--text", "from the environment") == 0
    capsys.readouterr()
    assert producer.answer.calls[-1][1]["Authorization"] == "Bearer " + TOKEN
    # There is no argument that takes the value: the only token options are file paths.
    parser = producer.client.build_parser()
    for action in parser._actions:
        assert action.dest not in ("token", "producer_token")
    for name in ("post", "revise"):
        sub = next(a for a in parser._actions
                   if hasattr(a, "choices") and a.choices and name in a.choices)
        for action in sub.choices[name]._actions:
            assert action.dest != "token"
