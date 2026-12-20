#!/usr/bin/env python3
"""A deterministic stand-in for an agent harness, for installation and acceptance tests.

The console talks to an assistant through ``relay.py``, which forwards five operations to an
agent harness. This program answers those five operations with scripted behaviour and no
model, so a clean installation can be exercised end to end: ask, leave, approve from another
device, follow the run to its result. It is a test fixture. It runs nothing, reads nothing
outside its own memory and must not be used as an assistant.

    POST /v1/runs                     {"input": text | parts, "session_id"?}  -> 202 {"run_id", "status"}
    GET  /v1/runs/{run_id}            -> the run's record
    POST /v1/runs/{run_id}/approval   {"choice", "request_id", "execution_generation"?}
    POST /v1/runs/{run_id}/stop       {}
    GET  /health                      -> {"status": "ok"}

What a message does is decided by its first word:

    ``/approve <command>``   the run waits for the operator's approval of ``<command>``, then
                             completes saying what was allowed, or that it was denied. Nothing
                             is executed either way.
    ``/fail <reason>``       the run ends as ``failed`` with that reason.
    ``/slow <polls>``        the run stays ``running`` for that many status reads (default 5),
                             so there is time to leave and come back, or to stop it.
    ``/summary <text>``      the run completes with a read-only summary and records that no
                             tool ran.
    anything else            the run completes with ``Fixture reply: <text>``.

A run completes on its second status read unless its script says otherwise, so a caller
always sees it working first. ``Idempotency-Key`` is required on a submit: the same key with
the same body returns the same run, and the same key with a different body is 409.

Configuration: ``FIXTURE_HARNESS_BIND`` (default 127.0.0.1), ``FIXTURE_HARNESS_PORT`` (default
8642) and ``FIXTURE_HARNESS_KEY_FILE``, a file holding the bearer key the relay must present.
Standard library only.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APPROVAL_CHOICES = ("once", "session", "always", "deny")
MAX_BODY = 10_000_000
RUN_PATH = re.compile(r"/v1/runs/(run_[A-Za-z0-9]{8,64})(?:/(approval|stop))?")


class Harness:
    """Every run this process has been given, and the script each one follows."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.runs: dict[str, dict] = {}
        self.keys: dict[str, tuple[str, str]] = {}      # idempotency key -> (body digest, run id)

    @staticmethod
    def _text(value) -> str:
        """The text of an input: a plain string, or the text parts of one user message."""
        if isinstance(value, str):
            return value
        pieces = []
        if isinstance(value, list):
            for message in value:
                content = message.get("content") if isinstance(message, dict) else None
                for part in content if isinstance(content, list) else []:
                    if isinstance(part, dict) and part.get("type") == "text":
                        pieces.append(str(part.get("text") or ""))
        return "\n".join(pieces)

    def submit(self, key: str, body: dict) -> tuple[int, dict]:
        digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        with self.lock:
            held = self.keys.get(key)
            if held is not None:
                if not hmac.compare_digest(held[0], digest):
                    return 409, {"error": "idempotency_key_reused"}
                run = self.runs[held[1]]
                return 202, {"run_id": run["run_id"], "status": run["status"], "replayed": True}
            text = self._text(body.get("input")).strip()
            if not text:
                return 400, {"error": "invalid_input"}
            run_id = "run_" + secrets.token_hex(16)
            word, _, rest = text.partition(" ")
            rest = rest.strip()
            run = {"object": "run", "run_id": run_id, "status": "queued",
                   "session_id": str(body.get("session_id") or "ses_" + secrets.token_hex(8)),
                   "last_event": "run.queued", "tool_count": 0, "reads": 0,
                   "script": "reply", "text": text, "arg": rest, "generation": 1}
            if word in ("/approve", "/fail", "/slow", "/summary"):
                run["script"] = word[1:]
            if run["script"] == "slow":
                run["remaining"] = int(rest) if rest.isdigit() and 0 < int(rest) <= 10000 else 5
            self.runs[run_id] = run
            self.keys[key] = (digest, run_id)
            return 202, {"run_id": run_id, "status": "queued"}

    @staticmethod
    def _public(run: dict) -> dict:
        shown = {key: run[key] for key in ("object", "run_id", "status", "session_id",
                                           "last_event", "tool_count")}
        for key in ("output", "error", "pending_controls"):
            if key in run:
                shown[key] = run[key]
        return shown

    @staticmethod
    def _complete(run: dict, output: str) -> None:
        run.update(status="completed", output=output, last_event="run.completed")
        run.pop("pending_controls", None)

    def read(self, run_id: str) -> tuple[int, dict]:
        with self.lock:
            run = self.runs.get(run_id)
            if run is None:
                return 404, {"error": "run_not_found"}
            run["reads"] += 1
            if run["status"] == "queued":
                run.update(status="running", last_event="run.started")
            elif run["status"] == "running":
                script = run["script"]
                if script == "reply":
                    self._complete(run, "Fixture reply: " + run["text"])
                elif script == "summary":
                    self._complete(run, "Fixture summary (read-only, no tool ran): " + run["arg"])
                elif script == "fail":
                    run.update(status="failed", last_event="run.failed",
                               error=run["arg"] or "the fixture was asked to fail")
                elif script == "slow":
                    run["remaining"] -= 1
                    if run["remaining"] <= 0:
                        self._complete(run, "Fixture reply after a long run.")
                elif script == "approve":
                    run.update(status="waiting_for_approval", last_event="run.waiting")
                    run["pending_controls"] = [{
                        "kind": "approval",
                        "prompt_id": "apr_" + hashlib.sha256(run_id.encode()).hexdigest()[:24],
                        "execution_generation": run["generation"],
                        "command": run["arg"] or "fixture-command",
                        "description": "The fixture asks to run this command. Nothing is executed.",
                        "choices": list(APPROVAL_CHOICES)}]
            return 200, self._public(run)

    def approve(self, run_id: str, body: dict) -> tuple[int, dict]:
        with self.lock:
            run = self.runs.get(run_id)
            if run is None:
                return 404, {"error": "run_not_found"}
            controls = run.get("pending_controls") or []
            if run["status"] != "waiting_for_approval" or not controls:
                return 409, {"error": "not_waiting"}
            offer = controls[0]
            if body.get("request_id") != offer["prompt_id"] or (
                    "execution_generation" in body
                    and body["execution_generation"] != offer["execution_generation"]):
                return 409, {"error": "stale_request"}
            choice = body.get("choice")
            if choice not in APPROVAL_CHOICES:
                return 400, {"error": "invalid_choice"}
            if choice == "deny":
                self._complete(run, "Denied. Nothing was run: " + offer["command"])
            else:
                run["tool_count"] = 1
                self._complete(run, f"Allowed ({choice}). The fixture executes nothing; "
                                    f"it would have run: {offer['command']}")
            return 200, {"ok": True, "choice": choice}

    def stop(self, run_id: str) -> tuple[int, dict]:
        with self.lock:
            run = self.runs.get(run_id)
            if run is None:
                return 404, {"error": "run_not_found"}
            if run["status"] in ("queued", "running", "waiting_for_approval"):
                run.update(status="cancelled", last_event="run.cancelled",
                           error="Stopped at the operator's request.")
                run.pop("pending_controls", None)
            return 200, {"ok": True, "status": run["status"]}


def handler(harness: Harness, key: str):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args) -> None:
            return

        def _send(self, status: int, body: dict) -> None:
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _authorised(self) -> bool:
            offered = self.headers.get("Authorization", "")
            if hmac.compare_digest(offered.encode(), ("Bearer " + key).encode()):
                return True
            self._send(401, {"error": "unauthorised"})
            return False

        def _body(self):
            try:
                length = int(self.headers.get("Content-Length", "") or 0)
            except ValueError:
                return None
            if length < 0 or length > MAX_BODY:
                return None
            try:
                loaded = json.loads(self.rfile.read(length)) if length else {}
            except ValueError:
                return None
            return loaded if isinstance(loaded, dict) else None

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if not self._authorised():
                return
            if path == "/health":
                self._send(200, {"status": "ok"})
                return
            match = RUN_PATH.fullmatch(path)
            if match and not match.group(2):
                self._send(*harness.read(match.group(1)))
                return
            self._send(404, {"error": "not_found"})

        def do_POST(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if not self._authorised():
                return
            body = self._body()
            if body is None:
                self._send(400, {"error": "invalid_json"})
                return
            if path == "/v1/runs":
                idempotency = self.headers.get("Idempotency-Key", "")
                if not re.fullmatch(r"[A-Za-z0-9_.:\-]{8,128}", idempotency):
                    self._send(400, {"error": "idempotency_key_required"})
                    return
                self._send(*harness.submit(idempotency, body))
                return
            match = RUN_PATH.fullmatch(path)
            if match and match.group(2) == "approval":
                self._send(*harness.approve(match.group(1), body))
                return
            if match and match.group(2) == "stop":
                self._send(*harness.stop(match.group(1)))
                return
            self._send(404, {"error": "not_found"})

    return Handler


def read_key(path: str) -> str:
    """The bearer key the relay presents, from a file. Empty or unreadable stops the start."""
    try:
        with open(path, encoding="utf-8") as handle:
            key = handle.read().strip()
    except OSError as exc:
        raise SystemExit(f"fixture-harness: the key file could not be read ({exc.strerror})") from None
    if len(key) < 16 or any(char.isspace() for char in key):
        raise SystemExit("fixture-harness: the key file must hold one token of at least 16 characters")
    return key


def serve(bind: str, port: int, key: str) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((bind, port), handler(Harness(), key))


def main() -> int:
    key_file = os.environ.get("FIXTURE_HARNESS_KEY_FILE", "").strip()
    if not key_file:
        print("fixture-harness: set FIXTURE_HARNESS_KEY_FILE", file=sys.stderr)
        return 2
    server = serve(os.environ.get("FIXTURE_HARNESS_BIND", "127.0.0.1"),
                   int(os.environ.get("FIXTURE_HARNESS_PORT", "8642")), read_key(key_file))
    print("fixture-harness: a test stand-in, not an assistant; listening on port "
          f"{server.server_address[1]}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
