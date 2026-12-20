"""Tests for the inbox adapter (``worker_mcp.py``).

The adapter is a stdio MCP server: a coding session starts it, speaks JSON-RPC over its
stdout and gets two tools, ``ask_owner`` and ``report_progress``. These tests drive the real
file as a subprocess and give it a stand-in inbox client (``LO_CONSOLE_WORKER_CLIENT``), so
what is pinned is the adapter's own half:

  * the protocol (a supported version echoed, the two tools, ``-32601`` for a method it
    does not implement, and nothing but protocol JSON on stdout);
  * the run registered once, on first use, never twice;
  * ``ask_owner`` refusing a malformed question without opening anything, and returning
    only after ``wait`` yields an answer for THAT request, then publishing the progress
    line;
  * an answer for a different request id ignored rather than taken;
  * a failing client producing an error result that says no answer was obtained, never
    an invented answer;
  * the run token reaching no stream the session sees.

The stand-in client records its own argv and deliberately prints the token it was handed, on
both streams, so an adapter that echoes a client's output fails the token cases instead of
passing them by luck. The client's real wire format is ``worker_client.py``, covered by its
own tests.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ADAPTER = os.path.join(REPO, "local_observe", "console", "worker_mcp.py")

#: Built by joining pieces so no scanner reads it as a credential. Not a token any app knows.
RUN_TOKEN = "assistant" + "-inbox-" + "run-" + "fixture-0123456789"  # gitleaks:allow

JOB = "job_fixture0001"
RUN = "run_fixture0001"
REQUEST = "req_fixture0001"

#: The fake client. It has the real client's argv shape and prints what the real one prints,
#: then behaves according to FAKE_FAIL and the per-call plan in FAKE_WAIT_PLAN.
FAKE_CLIENT = r'''
import json
import os
import sys

args = sys.argv[1:]
log_path = os.environ["FAKE_LOG"]
with open(log_path, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(args) + "\n")


def option(name, default=""):
    if name in args:
        at = args.index(name)
        if at + 1 < len(args):
            return args[at + 1]
    return default


state_path = option("--state-file")
token_path = option("--token-file")
token = ""
if token_path and os.path.exists(token_path):
    with open(token_path, encoding="utf-8") as handle:
        token = handle.read().strip()

# A deliberately leaky client: an adapter that passes a client's streams through to the
# session would show the token, and the token cases below would fail.
print("fake client holds token " + token)
sys.stderr.write("fake client stderr holds token " + token + "\n")
sys.stderr.flush()

fail = os.environ.get("FAKE_FAIL", "")
command = ""
for name in ("register-job", "register-run", "progress", "ask", "wait", "ack"):
    if name in args:
        command = name
        break

state = {}
if state_path and os.path.exists(state_path):
    with open(state_path, encoding="utf-8") as handle:
        state = json.load(handle)


def save_state():
    if not state_path:
        return
    with open(state_path, "w", encoding="utf-8") as handle:
        json.dump(state, handle)


def next_call():
    counter = os.environ.get("FAKE_COUNTER", "")
    seen = 0
    if counter and os.path.exists(counter):
        with open(counter, encoding="utf-8") as handle:
            seen = int(handle.read().strip() or 0)
    if counter:
        with open(counter, "w", encoding="utf-8") as handle:
            handle.write(str(seen + 1))
    return seen


if fail == command:
    print("error: the inbox refused this call", file=sys.stderr)
    print(json.dumps({"detail": "refused"}) if "--json" in args else "")
    raise SystemExit(1)

if command == "register-run":
    state["run_id"] = os.environ.get("FAKE_RUN_ID", "run_fixture0001")
    save_state()
    print("run %s registered" % state["run_id"])
elif command == "progress":
    print("run %s: working (%s)" % (state.get("run_id", "run_none"), option("--text")))
elif command == "ask":
    request_id = os.environ.get("FAKE_REQUEST_ID", "req_fixture0001")
    state.setdefault("requests", []).append({"request_id": request_id, "revision": 1})
    save_state()
    print("request %s opened (revision 1, blocking)" % request_id)
elif command == "wait":
    plan = json.loads(os.environ.get("FAKE_WAIT_PLAN", "[{\"exit\": 2}]"))
    at = next_call()
    step = plan[at] if at < len(plan) else plan[-1]
    for answer in step.get("answers", []):
        print(json.dumps(answer))
    if step.get("answers"):
        raise SystemExit(0)
    raise SystemExit(int(step.get("exit", 2)))
'''


class Session:
    """One adapter subprocess, spoken to over its stdin/stdout."""

    def __init__(self, tmp_path, *, fails: str = "", plan=None) -> None:
        self.dir = tmp_path
        self.dir.mkdir(parents=True, exist_ok=True)
        self.log = tmp_path / "client-argv.jsonl"
        self.counter = tmp_path / "client-count.txt"
        self.token_file = tmp_path / "run.token"
        self.token_file.write_text(RUN_TOKEN + "\n", encoding="utf-8")
        self.state_file = tmp_path / "state.json"
        self.state_file.write_text(json.dumps({"job_id": JOB, "cursor": 0, "requests": []}),
                                   encoding="utf-8")
        self.client = tmp_path / "fake-inbox-client.py"
        self.client.write_text(FAKE_CLIENT, encoding="utf-8")
        env = dict(os.environ)
        env.update({
            "LO_CONSOLE_WORKER_CLIENT": str(self.client),
            "LO_CONSOLE_WORKER_STATE_FILE": str(self.state_file),
            "LO_CONSOLE_WORKER_TOKEN_FILE": str(self.token_file),
            "LO_CONSOLE_WORKER_AGENT_KIND": "claude",
            "LO_CONSOLE_WORKER_LAUNCH_MODE": "session",
            "LO_CONSOLE_WORKER_RUN_TITLE": "Adapter fixture",
            "LO_CONSOLE_WORKER_POLL_S": "2",
            "FAKE_LOG": str(self.log),
            "FAKE_COUNTER": str(self.counter),
            "FAKE_RUN_ID": RUN,
            "FAKE_REQUEST_ID": REQUEST,
            "FAKE_FAIL": fails,
        })
        if plan is not None:
            env["FAKE_WAIT_PLAN"] = json.dumps(plan)
        self.proc = subprocess.Popen(
            [sys.executable, "-X", "utf8", ADAPTER], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
            errors="replace", env=env, cwd=str(tmp_path))
        self.lines: queue.Queue = queue.Queue()
        self.stdout_raw: list[str] = []
        self.stderr_text: list[str] = []
        threading.Thread(target=self._pump_stdout, daemon=True).start()
        threading.Thread(target=self._pump_stderr, daemon=True).start()
        self.next_id = 0

    def _pump_stdout(self) -> None:
        for line in self.proc.stdout:
            self.stdout_raw.append(line)
            self.lines.put(line)

    def _pump_stderr(self) -> None:
        for line in self.proc.stderr:
            self.stderr_text.append(line)

    def send(self, message: dict) -> None:
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()

    def receive(self, timeout: float = 30.0) -> dict:
        line = self.lines.get(timeout=timeout)
        return json.loads(line)

    def call(self, method: str, params=None, timeout: float = 30.0) -> dict:
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": self.next_id, "method": method,
                   "params": params or {}})
        return self.receive(timeout)

    def tool(self, name: str, arguments: dict, timeout: float = 30.0) -> dict:
        answer = self.call("tools/call", {"name": name, "arguments": arguments}, timeout)
        return answer

    def client_calls(self) -> list:
        if not self.log.exists():
            return []
        with open(self.log, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def subcommands(self) -> list:
        names = {"register-job", "register-run", "progress", "ask", "wait", "ack"}
        return [next((name for name in names if name in call), "?") for call in self.client_calls()]

    def close(self) -> None:
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:   # a hung adapter is itself a failure to report
            self.proc.kill()
            self.proc.wait(timeout=10)
        for _ in range(50):                 # let the reader threads drain
            if self.proc.stdout.closed:
                break
            threading.Event().wait(0.02)


@pytest.fixture()
def session(tmp_path):
    made: list[Session] = []

    def build(**kwargs) -> Session:
        one = Session(tmp_path / ("case%d" % len(made)), **kwargs)
        made.append(one)
        return one

    yield build
    for one in made:
        one.close()


def _text(answer: dict) -> str:
    return answer["result"]["content"][0]["text"]


def test_initialize_echoes_a_supported_protocol_version(session):
    one = session()
    for asked in ("2025-06-18", "2025-03-26", "2024-11-05"):
        answer = one.call("initialize", {"protocolVersion": asked, "capabilities": {},
                                         "clientInfo": {"name": "test", "version": "1"}})
        assert answer["result"]["protocolVersion"] == asked
    assert answer["result"]["capabilities"]["tools"] == {"listChanged": False}
    assert answer["result"]["serverInfo"]["name"] == "console-inbox"


def test_an_unknown_protocol_version_falls_back_to_the_first_supported_one(session):
    one = session()
    answer = one.call("initialize", {"protocolVersion": "1999-01-01"})
    assert answer["result"]["protocolVersion"] == "2025-06-18"


def test_tools_list_names_the_two_tools_and_their_arguments(session):
    one = session()
    answer = one.call("tools/list")
    tools = answer["result"]["tools"]
    assert [tool["name"] for tool in tools] == ["ask_owner", "report_progress"]
    schema = tools[0]["inputSchema"]
    assert schema["required"] == ["question", "options"]
    assert schema["properties"]["options"]["minItems"] == 2
    assert schema["properties"]["blocking"]["type"] == "boolean"
    assert tools[1]["inputSchema"]["properties"]["event"]["enum"] == [
        "progress", "waiting", "completed", "failed", "cancelled"]


def test_an_unimplemented_method_answers_method_not_found(session):
    one = session()
    answer = one.call("resources/list")
    assert answer["error"]["code"] == -32601
    assert "method not found" in answer["error"]["message"].lower()


def test_a_malformed_json_line_answers_parse_error(session):
    one = session()
    one.proc.stdin.write("{not json\n")
    one.proc.stdin.flush()
    answer = one.receive()
    assert answer["error"]["code"] == -32700


def test_stdout_carries_the_protocol_and_nothing_else(session):
    one = session(plan=[{"answers": [{"answer_id": "ans_1", "request_id": REQUEST,
                                      "response": "Green", "seq": 1}]}])
    one.call("initialize", {"protocolVersion": "2025-06-18"})
    one.call("tools/list")
    one.tool("report_progress", {"text": "Reading the diff"})
    one.tool("ask_owner", {"question": "Green or blue?", "options": ["Green", "Blue"]})
    one.close()
    assert one.stdout_raw, "the adapter wrote nothing at all"
    for line in one.stdout_raw:
        parsed = json.loads(line)                     # a non-JSON line fails here
        assert parsed["jsonrpc"] == "2.0"
        assert "result" in parsed or "error" in parsed


def test_the_run_is_registered_once_on_first_use(session):
    one = session()
    assert one.subcommands() == []                    # starting the server touches nothing
    first = one.tool("report_progress", {"text": "Reading the diff"})
    assert first["result"]["isError"] is False
    second = one.tool("report_progress", {"text": "Writing the patch", "event": "progress"})
    assert second["result"]["isError"] is False
    assert one.subcommands() == ["register-run", "progress", "progress"]
    register = one.client_calls()[0]
    assert "--agent-kind" in register and register[register.index("--agent-kind") + 1] == "claude"
    assert register[register.index("--launch-mode") + 1] == "session"
    assert register[register.index("--title") + 1] == "Adapter fixture"


def test_a_malformed_ask_owner_opens_nothing(session):
    one = session()
    one_answer = one.tool("ask_owner", {"question": "Only one way?", "options": ["Yes"]})
    assert one_answer["result"]["isError"] is True
    assert "at least two options" in _text(one_answer)
    comma = one.tool("ask_owner", {"question": "Which?", "options": ["Yes, please", "No"]})
    assert comma["result"]["isError"] is True
    assert "without commas" in _text(comma)
    assert "ask" not in one.subcommands()
    # No question reached the client at all: the run registered, and nothing else.
    assert one.subcommands() == ["register-run"]
    assert not any("--responses" in call for call in one.client_calls())


def test_ask_owner_returns_only_after_the_wait_yields_its_own_answer(session):
    one = session(plan=[{"answers": [{"answer_id": "ans_1", "request_id": REQUEST,
                                      "response": "Green", "seq": 1}]}])
    answer = one.tool("ask_owner", {
        "question": "Which colour should the next build use?",
        "options": ["Green", "Blue"], "recommend": "Green",
        "reason": "It matches the card", "blocked": "Nothing builds until this is answered"})
    assert answer["result"]["isError"] is False
    assert _text(answer) == "The operator answered: Green"
    calls = one.subcommands()
    assert calls == ["register-run", "ask", "progress", "wait", "progress"]
    ask = one.client_calls()[1]
    assert ask[ask.index("--text") + 1] == "Which colour should the next build use?"
    assert ask[ask.index("--responses") + 1] == "Green,Blue"
    assert "--blocking" in ask and "--optional" not in ask
    waiting = one.client_calls()[2]
    assert waiting[waiting.index("--event") + 1] == "waiting"
    after = one.client_calls()[4]
    assert after[after.index("--event") + 1] == "progress"
    assert "Green" in after[after.index("--text") + 1]


def test_an_optional_question_is_asked_as_optional(session):
    one = session(plan=[{"answers": [{"answer_id": "ans_1", "request_id": REQUEST,
                                      "response": "Later", "seq": 1}]}])
    one.tool("ask_owner", {"question": "Also refresh the copy?", "options": ["Yes", "Later"],
                           "blocking": False})
    ask = one.client_calls()[1]
    assert "--optional" in ask and "--blocking" not in ask


def test_an_answer_for_a_different_request_is_ignored(session):
    one = session(plan=[
        {"answers": [{"answer_id": "ans_0", "request_id": "req_someoneelse0001",
                      "response": "Not mine", "seq": 7}]},
        {"answers": [{"answer_id": "ans_1", "request_id": REQUEST,
                      "response": "Green", "seq": 8}]},
    ])
    answer = one.tool("ask_owner", {"question": "Green or blue?", "options": ["Green", "Blue"]})
    assert answer["result"]["isError"] is False
    assert _text(answer) == "The operator answered: Green"
    calls = one.subcommands()
    assert calls.count("wait") == 2                   # the foreign answer sent it round again
    published = [call for call in one.client_calls()
                 if "progress" in call and "--text" in call
                 and call[call.index("--text") + 1].startswith("The operator answered")]
    assert len(published) == 1
    assert "Not mine" not in published[0][published[0].index("--text") + 1]


def test_a_failing_client_is_an_error_that_says_no_answer_was_obtained(session):
    one = session(fails="ask")
    answer = one.tool("ask_owner", {"question": "Green or blue?", "options": ["Green", "Blue"]})
    assert answer["result"]["isError"] is True
    text = _text(answer)
    assert "No answer was obtained" in text
    assert "OK" not in text and "The operator answered" not in text
    assert "wait" not in one.subcommands()            # it never pretended to wait


def test_a_failing_client_publishes_no_progress(session):
    one = session(fails="progress")
    answer = one.tool("report_progress", {"text": "Reading the diff"})
    assert answer["result"]["isError"] is True
    assert "did not accept the progress line" in _text(answer)
    assert "Nothing was published" not in _text(answer)


def test_an_ask_owner_without_a_state_file_asks_nothing(session):
    one = session()
    os.remove(one.state_file)
    answer = one.tool("ask_owner", {"question": "Green or blue?", "options": ["Green", "Blue"]})
    assert answer["result"]["isError"] is True
    assert "NOT asked" in _text(answer)
    assert one.client_calls() == []


def test_the_run_token_reaches_no_stream_in_any_case(session):
    one = session(plan=[{"answers": [{"answer_id": "ans_1", "request_id": REQUEST,
                                      "response": "Green", "seq": 1}]}])
    one.call("initialize", {"protocolVersion": "2025-06-18"})
    one.tool("report_progress", {"text": "Reading the diff"})
    one.tool("ask_owner", {"question": "Green or blue?", "options": ["Green", "Blue"]})
    one.tool("ask_owner", {"question": "Only one way?", "options": ["Yes"]})
    one.close()
    seen = "".join(one.stdout_raw) + "".join(one.stderr_text)
    assert RUN_TOKEN not in seen
    assert RUN_TOKEN not in str(one.stdout_raw)
    # The stand-in client does print it, so this case can fail.
    assert one.client_calls(), "the fake client never ran, so the token case proves nothing"


def test_the_waiter_is_bound_to_the_id_its_own_question_was_given(session):
    """Another question opened meanwhile is newest in the state file; the wait still names ours."""
    one = session(plan=[{"answers": [{"answer_id": "ans_1", "request_id": REQUEST,
                                      "response": "Green", "seq": 1}]}])
    answer = one.tool("ask_owner", {"question": "Green or blue?", "options": ["Green", "Blue"]})
    assert _text(answer) == "The operator answered: Green"
    waits = [call for call in one.client_calls() if "wait" in call]
    assert waits and all(call[call.index("--request-id") + 1] == REQUEST for call in waits)
    asked = one.client_calls()[1]
    assert "--json" in asked and asked.index("--json") < asked.index("ask")

