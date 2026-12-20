#!/usr/bin/env python3
"""worker_client.py — the agent side of the console inbox.

A run registers itself, says what it is doing, asks the operator a question when it
genuinely needs one, and then waits for the answer with a cursor so a bridge that
restarts resumes where it left off instead of reading the same answer twice.

    worker_client.py register-job --title "Night fixer" --host worker.example ... --token-out run.token
    worker_client.py register-run --agent-kind pi --host worker.example --state-file run.json
    worker_client.py progress --text "Reading the diff" --state-file run.json
    worker_client.py ask --text "May I delete the staging copy?" \\
        --responses approve,deny --recommend approve \\
        --recommend-reason "It is a copy; the canonical tree is untouched" \\
        --blocked "Nothing else would run" --blocking --state-file run.json
    worker_client.py wait --timeout 3600 --state-file run.json

HOW IT IS AUTHENTICATED. ``register-job`` mints a run token, which needs either the
admin file on the container host (``--admin-token-file``) or the operator's own
credential in a file (a ``Basic …`` or ``Bearer …`` value read from that path and never
printed). Every other command presents that run token, read from ``--token-file``, as a
bearer credential; it is scoped to one job, it can never submit an operator answer, and
it is revocable with the operator's sign-in. No command here holds a provider credential
or has any control over a terminal.

TRANSPORT. ``--base`` is https everywhere, and plain http only to this machine
(loopback), so a token is never put on a clear wire. Redirects are refused rather
than followed, because urllib would re-send the token to whatever host a ``Location``
names.

EXIT CODES. 0 success (``wait`` received an answer), 1 a refusal or a failed call,
2 ``wait`` reached its timeout with nothing new, 3 usage, configuration or credential
problem. Stdlib only: this file runs on a worker host with nothing installed.

HANDING OVER. ``wait`` prints an answer and then, unless ``--no-ack`` is given, tells the
inbox that this run received it. Receipt is only reported after the hand-over returned;
when printing the answer fails, the run reports a failed dispatch instead, so the
operator sees that the answer did not reach the run rather than that it did.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost", "::ffff:127.0.0.1"})
MAX_BODY = 1 << 20


class ClientError(Exception):
    """One refusal or failure, with the exit code it should end the command with."""

    def __init__(self, message: str, code: int = 1) -> None:
        super().__init__(message)
        self.code = code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Follow nothing: the token must not be re-sent to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener() -> urllib.request.OpenerDirector:
    """Explicit handlers only, so file:// and ftp:// are not even installed."""
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(_NoRedirect())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    return opener


OPENER = _opener()


def _base(value: str) -> str:
    """The one origin this client will talk to, https anywhere, http only to loopback."""
    if not value:
        raise ClientError("--base (or LO_CONSOLE_WORKER_BASE) is required", 3)
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ClientError("--base must be an http or https origin", 3)
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ClientError("--base must be an origin with no credentials, query or fragment", 3)
    if parsed.scheme == "http" and parsed.hostname not in LOOPBACK:
        raise ClientError(
            "a run token is not sent over plain http to another host: use https", 3)
    return value.rstrip("/")


def _file_secret(path: str | None, what: str) -> str:
    """One single-line secret read from a file path. Never printed, never logged."""
    if not path:
        raise ClientError(f"{what} needs a file path", 3)
    try:
        value = Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ClientError(f"could not read the {what} file {path}: {exc.strerror or exc}", 3) from None
    if not value:
        raise ClientError(f"the {what} file {path} is empty", 3)
    if len(value) > 8192:
        raise ClientError(f"the {what} file {path} is implausibly long", 3)
    return value


def _call(base: str, path: str, method: str, body, headers, timeout: float = 30):
    """One request. Returns ``(status, object)``; a transport failure is an error."""
    payload = None if body is None else json.dumps(body).encode("utf-8")
    sent = dict(headers)
    if payload is not None:
        sent["Content-Type"] = "application/json"
    request = urllib.request.Request(base + path, data=payload, method=method, headers=sent)
    try:
        response = OPENER.open(request, timeout=timeout)
    except urllib.error.HTTPError as err:
        body_bytes = err.read(MAX_BODY)
        return err.code, _decode(body_bytes)
    except (OSError, urllib.error.URLError) as exc:
        raise ClientError(
            f"the inbox could not be reached: {getattr(exc, 'reason', exc)}", 1) from None
    with response:
        return response.status, _decode(response.read(MAX_BODY))


def _decode(raw: bytes):
    if len(raw) > MAX_BODY:
        return None
    try:
        return json.loads(raw.decode("utf-8")) if raw else None
    except (ValueError, UnicodeDecodeError):
        return None


def _refusal(status: int, answer) -> ClientError:
    if not isinstance(answer, dict):
        return ClientError(f"the inbox answered {status} without a readable body", 1)
    reason = answer.get("detail") or answer.get("error") or f"status {status}"
    return ClientError(f"{reason} ({answer.get('error') or status})", 1)


def _run_headers(token: str) -> dict:
    return {"Authorization": "Bearer " + token}


# ── the state file ─────────────────────────────────────────────────────────────

def load_state(path: str | None) -> dict:
    if not path:
        return {}
    file = Path(path)
    if not file.exists():
        return {}
    try:
        loaded = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ClientError(f"the state file {path} is not readable JSON", 3) from None
    return loaded if isinstance(loaded, dict) else {}


def save_state(path: str | None, state: dict) -> None:
    """Write the state atomically and 0600: it holds ids, not secrets, but it is ours."""
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_name(target.name + ".tmp")
    temp.unlink(missing_ok=True)
    _create_private(temp, json.dumps(state, sort_keys=True, indent=2))
    os.replace(temp, target)


def _create_private(target: Path, content: str) -> None:
    """Create `target` exclusively, readable by this account only from its first byte.

    The mode is given at creation, so no umask can leave the file open to others even for a
    moment, and an existing file is never written into. A file that still ends up readable
    by others (a filesystem that ignores modes) is removed and reported, not accepted.
    """
    try:
        handle = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise ClientError(f"{target} already exists", 3) from None
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(handle, 0o600)
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            handle = None
            out.write(content)
    finally:
        if handle is not None:
            os.close(handle)
    if os.name == "posix" and stat.S_IMODE(os.stat(target).st_mode) & 0o077:
        target.unlink(missing_ok=True)
        raise ClientError(f"{target} could not be made private to this account; nothing was kept", 3)


def _write_token(path: str, token: str, *, force: bool) -> str:
    """Keep the run token in a file only this account can read."""
    target = Path(path)
    if target.exists() and not force:
        raise ClientError(f"{path} already exists; pass --force to replace a live token", 3)
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        _create_private(target, token + "\n")          # exclusive: a racing writer loses
        return str(target)
    # --force: the replacement is created private beside the old token, then swapped in.
    temp = target.with_name(target.name + ".tmp")
    temp.unlink(missing_ok=True)
    _create_private(temp, token + "\n")
    os.replace(temp, target)
    return str(target)


# ── commands ───────────────────────────────────────────────────────────────────

def register_job(args, out=None) -> int:
    base = _base(args.base or os.environ.get("LO_CONSOLE_WORKER_BASE", ""))
    headers = {}
    if args.admin_token_file or os.environ.get("LO_CONSOLE_INBOX_ADMIN_TOKEN_FILE"):
        headers["X-Console-Inbox-Admin"] = _file_secret(
            args.admin_token_file or os.environ["LO_CONSOLE_INBOX_ADMIN_TOKEN_FILE"], "admin token")
    elif args.owner_credential_file:
        credential = _file_secret(args.owner_credential_file, "owner credential")
        if not credential.startswith(("Basic ", "Bearer ")):
            raise ClientError(
                "the operator credential file must hold a Basic or Bearer value", 3)
        headers["Authorization"] = credential
    else:
        raise ClientError(
            "register-job needs --admin-token-file or --owner-credential-file", 3)
    body = {"title": args.title, "host": args.host, "session": args.session,
            "card": args.card, "pr": args.pr, "label": args.label}
    status, answer = _call(base, "/api/service-jobs/inbox/tokens", "POST", body, headers)
    if status != 200 or not isinstance(answer, dict) or not answer.get("token"):
        raise _refusal(status, answer)
    token_file = _write_token(args.token_out, answer["token"], force=args.force)
    state = load_state(args.state_file)
    state.update({"job_id": answer["job_id"], "token_id": answer["token_id"],
                  "run_id": None, "cursor": 0, "requests": []})
    save_state(args.state_file, state)
    _emit(args, out, {"job_id": answer["job_id"], "token_id": answer["token_id"],
                      "token_file": token_file},
          f"job {answer['job_id']} registered; run token written to {token_file}")
    return 0


def register_run(args, out=None) -> int:
    base, token, state = _run_context(args)
    job_id = _job_id(state)
    body = {"agent_kind": args.agent_kind, "host": args.host, "title": args.title,
            "launch_mode": args.launch_mode, "run_id": args.run_id,
            "parent_run_id": args.parent_run_id or state.get("parent_run_id"),
            "accepts_answers": not args.view_only}
    status, answer = _call(base, f"/api/inbox/jobs/{job_id}/runs", "POST", body,
                           _run_headers(token))
    if status != 200 or not isinstance(answer, dict) or "run" not in answer:
        raise _refusal(status, answer)
    run = answer["run"]
    state["run_id"] = run["run_id"]
    save_state(args.state_file, state)
    _emit(args, out, {"run": run, "created": answer.get("created")},
          (f"run {run['run_id']} registered" if answer.get("created")
           else f"run {run['run_id']} was already registered"))
    return 0


def send_event(args, out=None) -> int:
    base, token, state = _run_context(args)
    _job_id(state)                      # refuses a state file with no job, as every run command does
    run_id = _run_id(state)
    body = {"event": args.event, "text": args.text}
    status, answer = _call(base, f"/api/inbox/runs/{run_id}/events", "POST", body,
                           _run_headers(token))
    if status != 200 or not isinstance(answer, dict):
        raise _refusal(status, answer)
    _emit(args, out, answer, f"run {run_id}: {answer['run']['state']}"
          + (f" ({args.text})" if args.text else ""))
    return 0


def ask(args, out=None) -> int:
    base, token, state = _run_context(args)
    _job_id(state)                      # refuses a state file with no job, as every run command does
    run_id = _run_id(state)
    responses = [item.strip() for item in (args.responses or "").split(",") if item.strip()]
    if not responses:
        raise ClientError("--responses lists the answers the operator may give", 3)
    body = {"kind": args.kind, "text": args.text, "allowed_responses": responses,
            "recommendation": args.recommend, "recommendation_reason": args.recommend_reason,
            "blocked": args.blocked, "continues": args.continues,
            "blocking": args.blocking,
            "provider_request_id": args.provider_request_id}
    status, answer = _call(base, f"/api/inbox/runs/{run_id}/requests", "POST", body,
                           _run_headers(token))
    if status != 200 or not isinstance(answer, dict) or "request" not in answer:
        raise _refusal(status, answer)
    request = answer["request"]
    state.setdefault("requests", []).append(
        {"request_id": request["request_id"], "revision": request["revision"]})
    save_state(args.state_file, state)
    _emit(args, out, {"request": request},
          f"request {request['request_id']} opened (revision {request['revision']}, "
          + ("blocking" if request["blocking"] else "optional") + ")")
    return 0


def wait(args, out=None) -> int:
    base, token, state = _run_context(args)
    _job_id(state)                      # refuses a state file with no job, as every run command does
    run_id = _run_id(state)
    cursor = int(state.get("cursor") or 0)
    wanted = getattr(args, "request_id", "") or ""
    deadline = time.monotonic() + args.timeout
    while True:
        status, answer = _call(
            base, f"/api/inbox/runs/{run_id}/answers?after={cursor}", "GET", None,
            _run_headers(token), timeout=args.call_timeout)
        if status != 200 or not isinstance(answer, dict):
            raise _refusal(status, answer)
        received = answer.get("answers") or []
        handled = [str(done) for done in state.get("handled") or []]
        delivered = 0
        for item in received:
            answer_id = str(item.get("answer_id") or "")
            if answer_id in handled:
                continue                # handed over earlier; only the cursor still has to pass it
            if wanted and item.get("request_id") != wanted:
                continue                # another waiter's answer: not acknowledged, not passed
            # One answer at a time, in this order: hand it over, say it was received, then
            # record it. Receipt is only claimed once the hand-over returned, so the operator
            # is never told an answer reached this run when it did not. A hand-over that fails
            # is reported as a failed dispatch, and a stop anywhere leaves this answer, and
            # every later one in the page, to be read again.
            try:
                _emit(args, out, item,
                      f"answer {item['answer_id']} for {item['request_id']}: {item['response']}")
            except Exception as failed:
                if args.ack:
                    _handover_failed(base, run_id, answer_id, token, failed)
                raise ClientError(f"answer {answer_id} was not handed over ({failed}); it is "
                                  "still in the inbox", 1) from None
            if args.ack:
                ack_status, ack = _call(
                    base, f"/api/inbox/runs/{run_id}/answers/{answer_id}/ack", "POST",
                    {"status": "received"}, _run_headers(token))
                if ack_status != 200:
                    raise _refusal(ack_status, ack)
            handled.append(answer_id)
            state["handled"] = handled[-HANDLED_KEPT:]
            state["last_answer"] = item
            state["cursor"] = cursor = _passed(cursor, received, handled)
            save_state(args.state_file, state)
            delivered += 1
        if delivered:
            return 0
        if not args.follow:
            if not args.json:
                print("no answer yet", file=sys.stderr)
            return 2
        if time.monotonic() >= deadline:
            if not args.json:
                print(f"no answer yet after {args.timeout:.0f}s", file=sys.stderr)
            return 2
        time.sleep(args.poll)


#: How many handed-over answer ids the state file remembers.
HANDLED_KEPT = 200


def _handover_failed(base: str, run_id: str, answer_id: str, token: str, failed: Exception) -> None:
    """Report that this run did not take an answer, so the operator sees a failed dispatch.

    This report is best effort: if it cannot be sent, the delivery stays ``saved`` and the
    console shows it as unconfirmed, which is also the truth. The reason goes to stderr,
    where a ``--json`` command's diagnostics belong.
    """
    detail = f"the answer could not be handed over: {failed}"[:600]
    try:
        status, answer = _call(base, f"/api/inbox/runs/{run_id}/answers/{answer_id}/ack", "POST",
                               {"status": "failed", "detail": detail}, _run_headers(token))
    except ClientError as unreachable:
        print(f"the inbox was not told the answer was not handed over: {unreachable}",
              file=sys.stderr)
        return
    if status != 200:
        print(f"the inbox was not told the answer was not handed over: {_refusal(status, answer)}",
              file=sys.stderr)


def _passed(cursor: int, page: list, handled: list) -> int:
    """The cursor after every answer at the head of `page` that has been handed over.

    It stops at the first answer that has not: a waiter bound to one question leaves other
    questions' answers in place, and the cursor must not step over them.
    """
    for item in page:
        if str(item.get("answer_id") or "") not in handled:
            break
        cursor = max(cursor, int(item.get("seq") or cursor))
    return cursor


def ack(args, out=None) -> int:
    base, token, state = _run_context(args)
    run_id = _run_id(state)
    status, answer = _call(
        base, f"/api/inbox/runs/{run_id}/answers/{args.answer_id}/ack", "POST",
        {"status": args.status, "detail": args.detail}, _run_headers(token))
    if status != 200 or not isinstance(answer, dict):
        raise _refusal(status, answer)
    _emit(args, out, answer,
          f"answer {args.answer_id} marked {answer['answer']['delivery']['state']}")
    return 0


# ── shared plumbing ────────────────────────────────────────────────────────────

def _job_id(state: dict) -> str:
    job_id = state.get("job_id")
    if not job_id:
        raise ClientError("no job is registered in the state file: run register-job first", 3)
    return job_id


def _run_id(state: dict) -> str:
    run_id = state.get("run_id")
    if not run_id:
        raise ClientError("no run is registered in the state file: run register-run first", 3)
    return run_id


def _run_context(args):
    base = _base(args.base or os.environ.get("LO_CONSOLE_WORKER_BASE", ""))
    token_file = args.token_file or os.environ.get("LO_CONSOLE_WORKER_TOKEN_FILE")
    token = _file_secret(token_file, "run token")
    return base, token, load_state(args.state_file)


def _emit(args, out, obj, sentence: str) -> None:
    # `out` is None by default and resolved here, so a test capture is honoured:
    # a default bound to sys.stdout at import time would bypass pytest's capture.
    stream = out or sys.stdout
    if args.json:
        print(json.dumps(obj, sort_keys=True), file=stream)
    else:
        print(sentence, file=stream)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Register a job and its runs with the console inbox, ask the operator a "
                    "question, and wait for the answer with a cursor.")
    parser.add_argument("--base", default=os.environ.get("LO_CONSOLE_WORKER_BASE", ""),
                        help="origin of the console (https, or http to this machine)")
    parser.add_argument("--json", action="store_true", help="print one JSON object per line")
    sub = parser.add_subparsers(dest="command", required=True)

    job = sub.add_parser("register-job", help="mint a job's run token and write it to a file")
    job.add_argument("--title", required=True, help="what the operator would call this job")
    job.add_argument("--host", default="", help="the host the job runs on")
    job.add_argument("--session", default="", help="the originating session, if there is one")
    job.add_argument("--card", default="", help="card link (http or https)")
    job.add_argument("--pr", default="", help="pull request link (http or https)")
    job.add_argument("--label", default="", help="a short label for the token")
    job.add_argument("--admin-token-file",
                     default=os.environ.get("LO_CONSOLE_INBOX_ADMIN_TOKEN_FILE", ""),
                     help="the container host's admin token file")
    job.add_argument("--owner-credential-file", default="",
                     help="a file holding the operator's own Basic or Bearer credential")
    job.add_argument("--token-out", required=True, help="where to write the run token")
    job.add_argument("--force", action="store_true", help="replace an existing token file")
    job.add_argument("--state-file", default="", help="where to keep the run state")
    job.set_defaults(func=register_job)

    run = sub.add_parser("register-run", help="register this run under its job")
    run.add_argument("--agent-kind", required=True,
                     choices=["claude", "codex", "pi", "assistant"])
    run.add_argument("--host", default="")
    run.add_argument("--title", default="")
    run.add_argument("--launch-mode", default="unknown",
                     choices=["session", "local", "ci", "container", "manual", "unknown"])
    run.add_argument("--run-id", default="", help="re-register this exact run id")
    run.add_argument("--parent-run-id", default="", help="the run that started this one")
    run.add_argument("--view-only", action="store_true",
                     help="this run takes no answers and opens no requests")
    run.add_argument("--token-file", default="")
    run.add_argument("--state-file", default="")
    run.set_defaults(func=register_run)

    event = sub.add_parser("progress", help="publish progress, a wait, or a terminal event")
    event.add_argument("--event", default="progress",
                       choices=["progress", "waiting", "completed", "failed", "cancelled"])
    event.add_argument("--text", default="", help="the last evidenced progress, in one line")
    event.add_argument("--token-file", default="")
    event.add_argument("--state-file", default="")
    event.set_defaults(func=send_event)

    question = sub.add_parser("ask", help="open a question the operator has to answer")
    question.add_argument("--kind", default="question", choices=["question", "approval"])
    question.add_argument("--text", required=True, help="the exact question, in words")
    question.add_argument("--responses", required=True,
                          help="comma-separated list of the answers the operator may give")
    question.add_argument("--recommend", default="", help="the answer you recommend")
    question.add_argument("--recommend-reason", default="", help="why you recommend it")
    question.add_argument("--blocked", default="",
                          help="what cannot carry on until the operator answers")
    question.add_argument("--continues", default="",
                          help="what carries on meanwhile (optional requests)")
    question.add_argument("--blocking", dest="blocking", action="store_true", default=True)
    question.add_argument("--optional", dest="blocking", action="store_false",
                          help="nothing is blocked; the operator may answer later")
    question.add_argument("--provider-request-id", default="",
                          help="for an exact approval: the review screen's own id")
    question.add_argument("--token-file", default="")
    question.add_argument("--state-file", default="")
    question.set_defaults(func=ask)

    waiting = sub.add_parser("wait", help="wait for an answer with the saved cursor")
    waiting.add_argument("--timeout", type=float, default=3600,
                         help="how long to wait for a new answer (seconds)")
    waiting.add_argument("--poll", type=float, default=5, help="seconds between polls")
    waiting.add_argument("--call-timeout", type=float, default=30)
    waiting.add_argument("--follow", action="store_true",
                         help="keep polling until --timeout (default: one poll)")
    waiting.add_argument("--ack", dest="ack", action="store_true", default=True,
                         help="acknowledge receipt of each answer (default)")
    waiting.add_argument("--no-ack", dest="ack", action="store_false")
    waiting.add_argument("--request-id", default="",
                         help="hand over only the answer to this request; answers to other "
                              "requests are left for their own waiters")
    waiting.add_argument("--token-file", default="")
    waiting.add_argument("--state-file", default="")
    waiting.set_defaults(func=wait)

    acknowledge = sub.add_parser("ack", help="acknowledge one answer, or report a failed handover")
    acknowledge.add_argument("--answer-id", required=True)
    acknowledge.add_argument("--status", default="received", choices=["received", "failed"])
    acknowledge.add_argument("--detail", default="")
    acknowledge.add_argument("--token-file", default="")
    acknowledge.add_argument("--state-file", default="")
    acknowledge.set_defaults(func=ack)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ClientError as refused:
        print(f"error: {refused}", file=sys.stderr)
        return refused.code
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
