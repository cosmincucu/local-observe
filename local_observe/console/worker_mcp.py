#!/usr/bin/env python3
"""console-worker-mcp — the console inbox as two tools for a coding session.

A coding agent loads this as a stdio MCP server and gets the two tools listed in TOOLS:

    the question tool (question, options, recommend?, reason?, blocked?, blocking?)
        Opens the question under **Needs you** in the console, marks the run as
        waiting, and returns only when the operator has answered there. No time limit.
    the progress tool (text, event?)
        One line of evidenced progress under **Running** (or a terminal event).

It is the same adapter for every coding agent and every launch mode: the session's own
configuration starts it, so an interactive session, a headless one-shot invocation and a
non-interactive run all reach the inbox the same way, and nothing here can read or steer
another session. Everything goes through `worker_client.py` (one implementation of the
wire format); this file adds only the MCP framing and the wait.

Environment (the launcher sets these; no secret is passed as an argument):

    LO_CONSOLE_WORKER_BASE         https://console.example
    LO_CONSOLE_WORKER_TOKEN_FILE   the job's run token file
    LO_CONSOLE_WORKER_STATE_FILE   this run's state file; needs job_id, gets run_id on first use
    LO_CONSOLE_WORKER_AGENT_KIND   which coding agent the run is: claude, codex, pi,
                                   or the assistant itself (default: claude)
    LO_CONSOLE_WORKER_LAUNCH_MODE  session | local | ci | container | manual | unknown
    LO_CONSOLE_WORKER_RUN_TITLE    what the operator would call this run
    LO_CONSOLE_WORKER_PARENT_RUN   run id of the session that started this one, if any
    LO_CONSOLE_WORKER_CLIENT       path of worker_client.py (default: beside this file)
    LO_CONSOLE_WORKER_POLL_S       seconds between polls while waiting (default 5, minimum 2)

Standard library only. stdout carries the protocol and nothing else; diagnostics go to stderr.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CLIENT = os.environ.get("LO_CONSOLE_WORKER_CLIENT") or os.path.join(HERE, "worker_client.py")
STATE = os.environ.get("LO_CONSOLE_WORKER_STATE_FILE", "")
TOKEN = os.environ.get("LO_CONSOLE_WORKER_TOKEN_FILE", "")
KIND = os.environ.get("LO_CONSOLE_WORKER_AGENT_KIND", "claude")
MODE = os.environ.get("LO_CONSOLE_WORKER_LAUNCH_MODE", "unknown")
TITLE = os.environ.get("LO_CONSOLE_WORKER_RUN_TITLE", "")
PARENT = os.environ.get("LO_CONSOLE_WORKER_PARENT_RUN", "")
POLL_S = max(2.0, float(os.environ.get("LO_CONSOLE_WORKER_POLL_S", "5") or 5))
PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")

_out_lock = threading.Lock()

TOOLS = [
    {
        "name": "ask_owner",
        "description": (
            "Ask the operator one question through the console inbox and wait for the answer. "
            "Use it only for a choice that is not yours to make: it spends money, deletes or moves "
            "data, changes who can access what, or the task leaves two materially different "
            "outcomes open. A reversible choice inside the task is yours: take the option the "
            "task or the repository's conventions imply and carry on. Finish everything that does "
            "not depend on the answer first. The call returns when the operator has answered; there is no "
            "time limit and waiting costs nothing, so do not re-ask and do not guess."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "question": {"type": "string",
                             "description": "The exact question, in plain words, with the facts needed to decide."},
                "options": {"type": "array", "items": {"type": "string"}, "minItems": 2, "maxItems": 8,
                            "description": "The answers the operator can pick. Short, no commas."},
                "recommend": {"type": "string", "description": "The option you recommend (one of options)."},
                "reason": {"type": "string", "description": "Why you recommend it, in one sentence."},
                "blocked": {"type": "string", "description": "What cannot proceed until the operator answers."},
                "blocking": {"type": "boolean",
                             "description": "False when work continues without the answer. Default true."},
            },
            "required": ["question", "options"],
            "additionalProperties": False,
        },
    },
    {
        "name": "report_progress",
        "description": (
            "Publish one line of evidenced progress for this run to the console inbox's Running view, "
            "or its final state. Say what is done and verified, not what you intend."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "One line, plain words."},
                "event": {"type": "string", "enum": ["progress", "waiting", "completed", "failed", "cancelled"],
                          "description": "Default progress. completed, failed and cancelled end the run."},
            },
            "required": ["text"],
            "additionalProperties": False,
        },
    },
]


def log(text: str) -> None:
    sys.stderr.write(f"console-worker-mcp: {text}\n")
    sys.stderr.flush()


def send(message: dict) -> None:
    with _out_lock:
        sys.stdout.write(json.dumps(message, separators=(",", ":")) + "\n")
        sys.stdout.flush()


def client(*args: str, timeout: float = 90) -> tuple[int, str, str]:
    """One call of the inbox client. Returns (exit code, stdout, stderr)."""
    command = [sys.executable, "-X", "utf8", CLIENT, *args]
    if TOKEN:
        command += ["--token-file", TOKEN]
    command += ["--state-file", STATE]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout,
                              stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return 124, "", f"the inbox client did not finish in {timeout:.0f} s"
    except OSError as exc:
        return 127, "", f"the inbox client could not be started: {exc}"
    return done.returncode, done.stdout.strip(), done.stderr.strip()


def state() -> dict:
    try:
        with open(STATE, encoding="utf-8") as handle:
            value = json.load(handle)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def ensure_run() -> str | None:
    """Register this session as a run of its job once. Returns an error text, or None."""
    if not STATE:
        return "LO_CONSOLE_WORKER_STATE_FILE is not set, so this session is not attached to an inbox job"
    current = state()
    if not current.get("job_id"):
        return f"the state file {STATE} names no job_id"
    if current.get("run_id"):
        return None
    args = ["register-run", "--agent-kind", KIND, "--launch-mode", MODE,
            "--host", socket.gethostname().lower()]
    if TITLE:
        args += ["--title", TITLE]
    if PARENT:
        args += ["--parent-run-id", PARENT]
    code, out, err = client(*args)
    if code != 0:
        return f"this run could not be registered with the console inbox (exit {code}): {err or out}"
    return None


def text_result(text: str, *, error: bool = False) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": error}


def tool_report_progress(args: dict) -> dict:
    problem = ensure_run()
    if problem:
        return text_result(problem + ". Nothing was published.", error=True)
    event = args.get("event") or "progress"
    code, out, err = client("progress", "--event", event, "--text", str(args.get("text", ""))[:500])
    if code != 0:
        return text_result(f"The inbox did not accept the progress line (exit {code}): {err or out}",
                           error=True)
    return text_result(f"Published to the console inbox ({event}).")


def tool_ask_owner(args: dict, progress_token, request_id) -> dict:
    problem = ensure_run()
    if problem:
        return text_result(problem + ". The question was NOT asked; do not assume an answer.", error=True)
    question = str(args.get("question", "")).strip()
    options = [str(o).strip() for o in (args.get("options") or []) if str(o).strip()]
    if not question or len(options) < 2 or any("," in o for o in options):
        return text_result("Give a question and at least two options without commas. "
                           "The question was NOT asked.", error=True)
    ask = ["ask", "--text", question, "--responses", ",".join(options)]
    if args.get("recommend"):
        ask += ["--recommend", str(args["recommend"])]
    if args.get("reason"):
        ask += ["--recommend-reason", str(args["reason"])]
    if args.get("blocked"):
        ask += ["--blocked", str(args["blocked"])]
    ask.append("--optional" if args.get("blocking") is False else "--blocking")
    code, out, err = client("--json", *ask)
    if code != 0:
        return text_result(f"The question could not be opened in the console inbox (exit {code}): "
                           f"{err or out}. No answer was obtained; do not assume one.", error=True)
    # The waiter is bound to the id its own question was given. The state file's newest
    # request is only the fallback for a client that does not print one: with two questions
    # open at once it can be the other question.
    wanted = ""
    for line in out.splitlines():
        try:
            opened = json.loads(line)
        except ValueError:
            continue
        if isinstance(opened, dict) and isinstance(opened.get("request"), dict):
            wanted = str(opened["request"].get("request_id") or "")
    if not wanted:
        listed = state().get("requests") or []
        wanted = listed[-1].get("request_id") if listed else ""
    client("progress", "--event", "waiting", "--text", ("Waiting for the operator: " + question)[:300])
    started = time.monotonic()
    while True:
        # One bounded wait at a time; this loop, not the client, is what has no time limit.
        bound = ["--request-id", wanted] if wanted else []
        code, out, err = client("--json", "wait", "--follow", "--timeout", "45", "--poll", str(POLL_S),
                                *bound, timeout=120)
        for line in out.splitlines():
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if isinstance(item, dict) and item.get("response") is not None and (
                    not wanted or item.get("request_id") == wanted):
                client("progress", "--event", "progress",
                       "--text", f"The operator answered: {item['response']}. Work resumed."[:300])
                return text_result(f"The operator answered: {item['response']}")
        if code not in (0, 2):
            log(f"wait exit {code}: {err[:200]}")
            time.sleep(min(60.0, POLL_S * 4))
        if progress_token is not None:
            send({"jsonrpc": "2.0", "method": "notifications/progress",
                  "params": {"progressToken": progress_token, "progress": int(time.monotonic() - started),
                             "message": "waiting for the operator's answer in the console inbox"}})


def handle(message: dict) -> None:
    method = message.get("method")
    ident = message.get("id")
    params = message.get("params") or {}
    if method == "initialize":
        asked = params.get("protocolVersion")
        send({"jsonrpc": "2.0", "id": ident, "result": {
            "protocolVersion": asked if asked in PROTOCOLS else PROTOCOLS[0],
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "console-inbox", "version": "1"},
            "instructions": "Tools for asking the operator through the console inbox and reporting progress there."}})
    elif method == "ping":
        send({"jsonrpc": "2.0", "id": ident, "result": {}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": ident, "result": {"tools": TOOLS}})
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        token = (params.get("_meta") or {}).get("progressToken")

        def work() -> None:
            try:
                if name == "ask_owner":
                    result = tool_ask_owner(args, token, ident)
                elif name == "report_progress":
                    result = tool_report_progress(args)
                else:
                    send({"jsonrpc": "2.0", "id": ident, "error": {"code": -32602, "message": "unknown tool"}})
                    return
            except Exception as exc:  # a tool failure is an answer, never a dead server
                result = text_result(f"The inbox tool failed: {type(exc).__name__}: {exc}. "
                                     "No answer was obtained.", error=True)
            send({"jsonrpc": "2.0", "id": ident, "result": result})

        # Its own thread: a question can wait for hours and the client must still get pings answered.
        threading.Thread(target=work, daemon=True).start()
    elif ident is not None:
        send({"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": "method not found"}})
    # notifications (no id) need no answer


def main() -> int:
    log(f"started for a {KIND} run ({MODE}); state file {STATE or '(none)'}")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            continue
        if isinstance(message, dict):
            handle(message)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
