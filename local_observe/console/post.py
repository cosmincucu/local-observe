#!/usr/bin/env python3
"""post.py — the producer side of the console's Chat tab.

A job, a worker or a skill uses this to put one line into the assistant's conversation in the
console: a progress line, a finished result, or a link the operator can press. It never changes
anything: an inbox request, a service-job approval and a chat message are separate records, and
"yes" typed into the conversation approves nothing.

    post.py post --text "The nightly fixer finished: nothing to do"
    post.py post --kind progress --text "Reading the diff"
    post.py post --text "The pull request is ready" \\
        --link "/?service_job_plan=0123456789abcdef0123456789abcdef" --push
    post.py revise --message-id msg_0123456789abcdef --revision 1 \\
        --text "The nightly fixer finished: two files changed"

HOW IT IS AUTHENTICATED. One producer token, read from ``--token-file`` (or
``LO_CONSOLE_CHAT_TOKEN_FILE``) and never from an argument, so no token reaches a process list or
a shell history. The console holds only the SHA-256 of that token in its ``producers.json``;
``mint_token.py`` mints and rotates one.

THE PRODUCER'S OWN ID. ``producer_message_id`` makes a retry safe: the same id with the same
text returns the message that is already stored (``replayed``), and nothing is posted twice.
The client generates one when ``--message-id`` is omitted and prints it, so a caller that may
retry keeps the id it was given rather than inventing a second message.

TRANSPORT. ``--base`` is https everywhere, except two places inside the installation where
plain http is what the console actually listens on: this machine (loopback) and the console's
own fixed address on the two-member ``console-chat`` bridge, which the assistant reaches from
its container. Nothing on that bridge leaves the host, and the console has no certificate
there. Everywhere else a token is refused over plain http, and redirects are refused rather
than followed, because urllib would re-send the token to whatever host a ``Location`` names.

EXIT CODES. 0 success, 1 a refusal or a failed call (including ``stale_revision``, whose answer
carries the revision the message is actually at), 3 a usage, configuration or credential
problem. Stdlib only: this file runs on a worker host with nothing installed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

#: Where a token may travel over plain http: this machine, plus any address listed in
#: ``LO_CONSOLE_POST_PLAIN_HTTP_HOSTS`` (comma separated), for a console reached over a private
#: network that only this machine and the console share. Everything else needs https.
LOCAL_PLAIN_HTTP = frozenset({"127.0.0.1", "::1", "localhost", "::ffff:127.0.0.1"} | {
    host.strip().lower() for host in os.environ.get("LO_CONSOLE_POST_PLAIN_HTTP_HOSTS", "").split(",")
    if host.strip()})
MAX_BODY = 1 << 20
#: The console's own limits, checked here so a bad call refuses before anything is dialled.
MAX_TEXT = 8000
MESSAGE_ID = re.compile(r"^[A-Za-z0-9_.:-]{8,64}$")
KINDS = ("text", "progress")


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
    """The one origin this client will talk to, https anywhere, http only inside the installation."""
    if not value:
        raise ClientError("--base (or LO_CONSOLE_CHAT_BASE) is required", 3)
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ClientError("--base must be an http or https origin", 3)
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ClientError("--base must be an origin with no credentials, query or fragment", 3)
    if parsed.scheme == "http" and parsed.hostname not in LOCAL_PLAIN_HTTP:
        raise ClientError(
            "a producer token is not sent over plain http to another host: use https", 3)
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
    if len(value) > 8192 or any(character.isspace() for character in value):
        raise ClientError(f"the {what} file {path} is not one token on one line", 3)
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
        return err.code, _decode(err.read(MAX_BODY))
    except (OSError, urllib.error.URLError) as exc:
        raise ClientError(f"the console could not be reached: "
                          f"{getattr(exc, 'reason', exc)}", 1) from None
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
        return ClientError(f"the console answered {status} without a readable body", 1)
    code = answer.get("error") or str(status)
    reason = answer.get("detail") or code
    if code == "stale_revision" and answer.get("revision") is not None:
        reason = f"{reason}; the message is at revision {answer['revision']}"
    return ClientError(f"{reason} ({code})", 1)


def _headers(token: str) -> dict:
    return {"Authorization": "Bearer " + token}


# ── input handling ─────────────────────────────────────────────────────────────

def _text(args) -> str:
    """The message text from --text or stdin, refused before anything is dialled."""
    if args.text is not None:
        text = args.text
    else:
        text = sys.stdin.read()
        # A here-document or a pipe ends with a newline; it is not part of the message.
        text = text.rstrip("\r\n")
    if not text.strip():
        raise ClientError("the message text is empty", 3)
    if len(text) > MAX_TEXT:
        raise ClientError(
            f"the message text is {len(text)} characters; the app stores at most {MAX_TEXT}",
            3)
    return text


def _producer_id(value: str | None) -> str:
    """The producer's own id: given, or generated and printed so a retry can reuse it."""
    if not value:
        return "pm_" + secrets.token_hex(8)
    if not MESSAGE_ID.match(value):
        raise ClientError(
            "--message-id is 8 to 64 characters of A-Z a-z 0-9 _ . : -", 3)
    return value


def _context(args):
    base = _base(args.base or os.environ.get("LO_CONSOLE_CHAT_BASE", ""))
    token_file = args.token_file or os.environ.get("LO_CONSOLE_CHAT_TOKEN_FILE", "")
    token = _file_secret(token_file, "producer token")
    return base, token


def _emit(args, out, obj, sentence: str) -> None:
    # `out` is None by default and resolved here, so a test capture is honoured:
    # a default bound to sys.stdout at import time would bypass pytest's capture.
    stream = out or sys.stdout
    if args.json:
        print(json.dumps(obj, sort_keys=True), file=stream)
    else:
        print(sentence, file=stream)


# ── commands ───────────────────────────────────────────────────────────────────

def post(args, out=None) -> int:
    base, token = _context(args)
    producer_id = _producer_id(args.message_id)
    body = {"producer_message_id": producer_id, "text": _text(args), "kind": args.kind}
    for name, value in (("thread_id", args.thread_id), ("reply_to", args.reply_to),
                        ("job_id", args.job_id), ("request_id", args.request_id),
                        ("link", args.link)):
        if value:
            body[name] = value
    if args.push:
        body["push"] = True
    status, answer = _call(base, "/api/chat/producer/messages", "POST", body,
                           _headers(token))
    if status != 200 or not isinstance(answer, dict) or "message" not in answer:
        raise _refusal(status, answer)
    message = answer["message"]
    replayed = bool(answer.get("replayed"))
    pushed = answer.get("push")
    result = {"message": message, "replayed": replayed,
              "producer_message_id": producer_id}
    if isinstance(pushed, dict):
        result["push"] = pushed
    if replayed:
        sentence = (f"message {message.get('message_id')} was already stored "
                    f"(producer id {producer_id}); nothing was posted twice")
    else:
        sentence = (f"message {message.get('message_id')} posted to thread "
                    f"{message.get('thread_id')} (kind {args.kind})")
    if isinstance(pushed, dict):
        sentence += f"; push sent to {pushed.get('sent')} device(s), {pushed.get('failed')} failed"
    _emit(args, out, result, sentence)
    return 0


def revise(args, out=None) -> int:
    base, token = _context(args)
    if not MESSAGE_ID.match(args.message_id or ""):
        raise ClientError("--message-id is the message the app stored (msg_...)", 3)
    if args.revision < 1:
        raise ClientError("--revision is the revision the message is currently at", 3)
    body = {"text": _text(args), "revision": args.revision}
    status, answer = _call(
        base, "/api/chat/producer/messages/" + args.message_id + "/revise", "POST", body,
        _headers(token))
    if status != 200 or not isinstance(answer, dict) or "message" not in answer:
        raise _refusal(status, answer)
    message = answer["message"]
    _emit(args, out, {"message": message},
          f"message {message.get('message_id')} revised to revision "
          f"{message.get('revision')}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Post a progress line, a result or a link into the assistant's conversation in "
                    "the console, and revise it if the result changes.")
    parser.add_argument("--base", default=os.environ.get("LO_CONSOLE_CHAT_BASE", ""),
                        help="origin of the console (https, or http to this machine)")
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    sub = parser.add_subparsers(dest="command", required=True)

    send = sub.add_parser("post", help="post one message as this producer")
    send.add_argument("--text", default=None,
                      help="the message text (1 to 8000 characters); read from stdin if omitted")
    send.add_argument("--kind", default="text", choices=list(KINDS),
                      help="text for a result, progress for a line about work in hand")
    send.add_argument("--push", action="store_true",
                      help="also send one push notification to every enrolled device")
    send.add_argument("--link", default="",
                      help="a same-app path or an https URL on a domain the installation allows")
    send.add_argument("--job-id", default="", help="the inbox job this message belongs to")
    send.add_argument("--request-id", default="", help="the inbox request it answers")
    send.add_argument("--reply-to", default="", help="the message_id this one replies to")
    send.add_argument("--thread-id", default="",
                      help="the thread to post into (default: the app's main thread)")
    send.add_argument("--message-id", default="",
                      help="this producer's own id for the message; generated if omitted")
    send.add_argument("--token-file", default="",
                      help="the file holding this producer's token (never the token itself)")
    send.set_defaults(func=post)

    edit = sub.add_parser("revise", help="replace the text of a message this producer wrote")
    edit.add_argument("--message-id", required=True, help="the message_id the app stored")
    edit.add_argument("--revision", type=int, required=True,
                      help="the revision the message is currently at")
    edit.add_argument("--text", default=None,
                      help="the new text (1 to 8000 characters); read from stdin if omitted")
    edit.add_argument("--token-file", default="")
    edit.set_defaults(func=revise)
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
