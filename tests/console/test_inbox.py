"""The inbox in the console: the Needs you and Running views for one assistant session.

These tests load the SHIPPED ``app.py`` and ``inbox.py`` with their environment pointed
at a temporary directory, bind the real ``Handler`` to an ephemeral loopback port and
drive the whole vertical slice over HTTP: a job registers itself with a minted run
token, two runs publish progress, one opens a blocking question and the other an
optional one, the operator signs in with the same native operator login the approval
review uses, answers once, and the agent client reads exactly that answer back with its
cursor while the delivery states advance.

The store is a real SQLite file (the deployment's data directory, here in ``tmp_path``),
so the restart, the racing answers and the online-backup cases are the real thing rather
than a mock of it. ``webpush`` needs ``cryptography``, which is a deployment dependency
and not local-observe's, so it is replaced by a recording stand-in; nothing here sends a
push or reaches the assistant.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import sqlite3
import sys
import threading
import time
import types
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONSOLE_DIR = os.path.join(REPO, "local_observe", "console")
STATIC = os.path.join(CONSOLE_DIR, "static")

#: The synthetic operator: the same fixture login the service-job tests use, verified
#: by a stand-in for the native identity service (no installation login here).
HUMAN = "Basic Zml4dHVyZS1vd25lcjpmaXh0dXJlLXBhc3N3b3Jk"
IDENTITY = {"identity": "owner-operator", "role": "human"}
ADMIN = "admin-token-for-the-test"
PLAN = "0123456789abcdef0123456789abcdef"      # a service-job plan id in the assistant's shape (32 hex)
#: A reader's bearer token. Built from pieces, so no literal here is key-shaped.
READER = "-".join(["fixture", "reader"] + ["0123456789"] * 3)      # gitleaks:allow


class _FakeWebPush(types.ModuleType):
    """``webpush`` as app.py imports it: a keypair generator and one send seam."""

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
    """The ``/v1/me`` seam: it names a credential as a human only when it is HUMAN."""

    def __init__(self) -> None:
        self.calls: list = []
        self.outage = False
        self.busy = 0            # how many of the next checks answer 503 "busy, retry"
        self.answers = 0         # with a status that is neither 200, 401 nor 503

    def open(self, request, timeout):
        assert request.full_url == "https://operator.example.test/v1/me"
        self.calls.append(request)
        if self.busy > 0:
            self.busy -= 1
            raise urllib.error.HTTPError(request.full_url, 503, "busy", {}, None)
        if self.answers:
            raise urllib.error.HTTPError(request.full_url, self.answers, "gateway", {}, None)
        if self.outage:
            raise urllib.error.URLError("synthetic native identity outage")
        claim = IDENTITY if request.get_header("Authorization") == HUMAN else \
            {"identity": "assistant", "role": "agent"}
        return _Reply(json.dumps(claim).encode())


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(CONSOLE_DIR, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_app(monkeypatch, tmp_path, *, enabled=True, db=None, stale="1800",
              unconfirmed="600"):
    monkeypatch.setenv("LO_CONSOLE_DEVICES", "pixel")
    monkeypatch.setenv("LO_CONSOLE_STORE", str(tmp_path / "data" / "subscriptions.json"))
    monkeypatch.setenv("LO_CONSOLE_KEYS", str(tmp_path / "data" / "vapid.json"))
    monkeypatch.setenv("LO_CONSOLE_SUBJECT", "mailto:ops@console.example")
    monkeypatch.setenv("LO_CONSOLE_SETTINGS_FILE", str(tmp_path / "data" / "console.json"))
    monkeypatch.setenv("LO_CONSOLE_LINK_DOMAINS", "console.example")
    monkeypatch.setenv("LO_CONSOLE_WEBHOOK_BASE", "")
    monkeypatch.setenv("LO_CONSOLE_WEBHOOK_SECRET", "test-secret")
    monkeypatch.setenv("LO_CONSOLE_HUMAN_IDENTITY_URL", "https://operator.example.test/v1/me")
    monkeypatch.setenv("LO_CONSOLE_HUMAN_IDENTITY", "owner-operator")
    monkeypatch.setenv("LO_CONSOLE_INBOX_ENABLED", "1" if enabled else "")
    monkeypatch.setenv("LO_CONSOLE_INBOX_DB", str(db or tmp_path / "data" / "inbox.sqlite3"))
    monkeypatch.setenv("LO_CONSOLE_INBOX_ADMIN_TOKEN_FILE", str(tmp_path / "admin.token"))
    monkeypatch.setenv("LO_CONSOLE_INBOX_STALE_AFTER_S", stale)
    monkeypatch.setenv("LO_CONSOLE_INBOX_UNCONFIRMED_AFTER_S", unconfirmed)
    monkeypatch.setenv("LO_CONSOLE_INBOX_READERS_FILE", str(tmp_path / "readers.json"))
    monkeypatch.setitem(sys.modules, "webpush", _FakeWebPush())
    # app.py imports its sibling modules by name, exactly as it does when deployed;
    # here they are loaded from the shipped files.
    monkeypatch.setitem(sys.modules, "inbox", _load("assistant_inbox_under_test", "inbox.py"))
    monkeypatch.setitem(sys.modules, "terminals", _load("console_terminals_under_test", "terminals.py"))
    monkeypatch.setitem(sys.modules, "settings", _load("lo_console_settings_under_test", "settings.py"))
    return _load("lo_console_inbox_under_test", "app.py")


def _serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class _App:
    """One loaded app on a real loopback port, with its own temp database."""

    def __init__(self, monkeypatch, tmp_path, *, enabled=True, db=None, stale="1800",
                 unconfirmed="600"):
        self.tmp = tmp_path
        (tmp_path / "admin.token").write_text(ADMIN + "\n", encoding="utf-8")
        (tmp_path / "readers.json").write_text(json.dumps({
            "assistant": {"sha256": hashlib.sha256(READER.encode()).hexdigest()},
        }), encoding="utf-8")
        if "LO_CONSOLE_PUBLIC_URL" not in os.environ:
            monkeypatch.setenv("LO_CONSOLE_PUBLIC_URL", "https://console.example")
        self.app = _load_app(monkeypatch, tmp_path, enabled=enabled, db=db, stale=stale,
                             unconfirmed=unconfirmed)
        self.native = _NativeIdentity()
        monkeypatch.setattr(self.app, "IDENTITY_OPENER", self.native)
        # Every read is checked in these tests; the short reuse has its own tests below.
        monkeypatch.setattr(self.app, "VERIFY_REUSE_S", 0.0)
        self.server = _serve(self.app.Handler)
        self.port = self.server.server_address[1]
        self.base = "http://127.0.0.1:%d" % self.port

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def pwa(monkeypatch, tmp_path):
    app = _App(monkeypatch, tmp_path)
    yield app
    app.stop()


def _call(ns, method, path, body=None, *, auth=None, headers=None, cookie=None):
    """One request; ``path`` is sent verbatim, so every route shape can be probed."""
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", ns.port, timeout=10)
    data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    sent = {"Content-Type": "application/json"} if data else {}
    if auth:
        sent["Authorization"] = auth
    if cookie:
        sent["Cookie"] = cookie
    sent.update(headers or {})
    conn.request(method, path, body=data, headers=sent)
    response = conn.getresponse()
    payload = response.read()
    fields = response.getheaders()
    conn.close()
    try:
        decoded = json.loads(payload) if payload else None
    except ValueError:
        decoded = payload.decode("utf-8", "replace")
    return response.status, decoded, fields


def _header(fields, name):
    for key, value in fields:
        if key.lower() == name.lower():
            return value
    return None


def _signed_in(ns) -> dict:
    """The operator's header, which also mints the remembered session (Set-Cookie)."""
    return {"Authorization": HUMAN}


def _cookie(ns) -> str:
    status, _, fields = _call(ns, "GET", "/api/service-jobs/inbox/needs", auth=HUMAN)
    assert status == 200
    value = _header(fields, "Set-Cookie")
    assert value and value.startswith("lo_console_session=")
    return value.split(";", 1)[0]


def _mint(ns, **over) -> dict:
    body = {"title": "Night fixer", "host": "host-d", "session": "pi-session-1",
            "card": "https://board.console.example/example/project/issues/1893",
            "pr": "", "label": "fixture"}
    body.update(over)
    status, answer, _ = _call(ns, "POST", "/api/service-jobs/inbox/tokens", body,
                              headers={"X-Console-Inbox-Admin": ADMIN})
    assert status == 200, answer
    return answer


def _run(ns, token, job_id, **over) -> dict:
    body = {"agent_kind": "pi", "host": "host-d", "launch_mode": "local"}
    body.update(over)
    status, answer, _ = _call(ns, "POST", "/api/inbox/jobs/%s/runs" % job_id, body,
                              auth="Bearer " + token)
    assert status == 200, answer
    return answer["run"]


def _event(ns, token, run_id, event="progress", text="", expect=200) -> dict:
    status, answer, _ = _call(ns, "POST", "/api/inbox/runs/%s/events" % run_id,
                              {"event": event, "text": text}, auth="Bearer " + token)
    assert status == expect, answer
    return answer


def _ask(ns, token, run_id, **over) -> dict:
    body = {"kind": "question", "text": "May I delete the staging copy?",
            "allowed_responses": ["approve", "deny"], "recommendation": "approve",
            "recommendation_reason": "It is a copy; the canonical tree is untouched",
            "blocked": "Nothing else in this job would run",
            "continues": "The read-only checks carry on",
            "blocking": True}
    body.update(over)
    if "allowed_responses" in over and "recommendation" not in over:
        body["recommendation"] = ""
        body["recommendation_reason"] = ""
    status, answer, _ = _call(ns, "POST", "/api/inbox/runs/%s/requests" % run_id, body,
                              auth="Bearer " + token)
    assert status == 200, answer
    return answer["request"]


def _answer(ns, request_id, response, *, revision=1, key="key-1", auth=None, cookie=None):
    """One operator press. The default is the operator's header; pass auth/cookie to vary it."""
    if auth is None and cookie is None:
        auth = HUMAN
    return _call(ns, "POST", "/api/service-jobs/inbox/requests/%s/answer" % request_id,
                 {"revision": revision, "answer": response, "idempotency_key": key},
                 auth=auth, cookie=cookie)


def _items(ns, *, cookie=None) -> list:
    status, answer, _ = _call(ns, "GET", "/api/service-jobs/inbox/needs",
                              auth=None if cookie else HUMAN, cookie=cookie)
    assert status == 200, answer
    return answer["requests"]


def _running(ns, *, cookie=None) -> dict:
    status, answer, _ = _call(ns, "GET", "/api/service-jobs/inbox/running",
                              auth=None if cookie else HUMAN, cookie=cookie)
    assert status == 200, answer
    return answer


# ── the switch ─────────────────────────────────────────────────────────────────

def test_the_switch_off_leaves_the_app_exactly_as_it_was(monkeypatch, tmp_path):
    """Off is off: the page is the shipped page, and the assets and every route are 404."""
    off = _App(monkeypatch, tmp_path, enabled=False)
    try:
        status, body, _ = _call(off, "GET", "/")
        assert status == 200
        with open(os.path.join(STATIC, "index.html"), "rb") as handle:
            shipped = handle.read()
        assert body == off.app.inject_presentation(shipped.decode("utf-8")), \
            "with the switch off the page is the shipped page with its settings tag"
        assert "inbox-tab" not in body
        assert "inbox-shell" not in body
        for path in ("/inbox.js", "/inbox.css", "/api/service-jobs/inbox/needs",
                     "/api/service-jobs/inbox/session", "/api/inbox/runs/run_0000000000000000/answers"):
            assert _call(off, "GET", path)[0] == 404, path
        assert _call(off, "POST", "/api/service-jobs/inbox/tokens", {"title": "x"})[0] == 404
        assert _call(off, "POST", "/api/service-jobs/inbox/requests/req_0000000000000000/answer",
                     {})[0] == 404
        # The app's own routes are untouched by the switch being off.
        assert _call(off, "GET", "/health")[0] == 200
        assert _call(off, "GET", "/api/service-jobs/session")[:2] == (200, {"signed_in": False})
    finally:
        off.stop()


def test_enabled_shell_carries_the_two_tabs_and_serves_the_inbox_assets(pwa):
    status, body, _ = _call(pwa, "GET", "/")
    assert status == 200
    text = body if isinstance(body, str) else body.decode()
    for fragment in ('data-inbox-view="needs"', 'data-inbox-view="running"',
                     'data-inbox-view="usage"', 'id="inbox-usage-plans"',
                     'data-inbox-view="terminals"', 'id="inbox-term-frame"',
                     'id="inbox-term-frame-side"', 'id="inbox-term-side-pick"',
                     'id="inbox-view-running"', "/inbox.js", "/inbox.css"):
        assert fragment in text, fragment
    assert "LO_CONSOLE_INBOX_TABS" not in text and "LO_CONSOLE_INBOX_HEAD" not in text
    # The injected block ships hidden and inbox.js reveals it, so a page a service
    # worker cached cannot show dead tabs: with the switch off that script is a 404
    # and nothing reveals the block.
    assert 'id="inbox-shell" hidden' in text
    assert text.count('hidden>') >= 1
    status, asset, fields = _call(pwa, "GET", "/inbox.js")
    assert status == 200 and _header(fields, "Content-Type").startswith("text/javascript")
    assert "textContent" in asset           # the shipped renderer, not a placeholder
    assert _call(pwa, "GET", "/inbox.css")[0] == 200
    assert _call(pwa, "GET", "/api/service-jobs/inbox/session")[:2] == (
        200, {"signed_in": False, "enabled": True, "stale_after_s": 1800,
              "unconfirmed_after_s": 600})


def test_the_shell_markers_are_in_the_repo_page():
    """app.py swaps these two comments; losing them must be a failure, not a page without tabs."""
    text = open(os.path.join(STATIC, "index.html"), encoding="utf-8").read()
    assert "<!-- LO_CONSOLE_INBOX_HEAD -->" in text
    assert "<!-- LO_CONSOLE_INBOX_TABS -->" in text


# ── the whole slice ────────────────────────────────────────────────────────────

def test_a_job_with_two_runs_asks_two_questions_and_the_owner_answers_once(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    parent = _run(pwa, token, job_id, title="Night shift", run_id="run_0123456789abcdef")
    child = _run(pwa, token, job_id, parent_run_id=parent["run_id"], title="Fixer child",
                 agent_kind="claude")
    assert child["parent_run_id"] == parent["run_id"]
    _event(pwa, token, parent["run_id"], "progress", "Reading the diff")
    blocking = _ask(pwa, token, parent["run_id"])
    optional = _ask(pwa, token, child["run_id"], blocking=False, text="Worth a changelog line?",
                    allowed_responses=["yes", "no"], recommendation="no",
                    recommendation_reason="The diff is a comment-only change",
                    blocked="", continues="The fixer carries on with the next card")

    needs = _items(pwa)
    assert [item["request_id"] for item in needs] == [blocking["request_id"],
                                                     optional["request_id"]]
    first = needs[0]
    assert first["blocking"] is True and first["answerable"] is True
    assert first["job"]["title"] == "Night fixer"
    assert first["job"]["card"].startswith("https://board.")
    assert first["job"]["pr"] == ""
    assert first["run"]["agent_kind"] == "pi" and first["run"]["host"] == "host-d"
    assert first["allowed_responses"] == ["approve", "deny"]
    assert first["recommendation"] == "approve"
    assert first["blocked"] and first["continues"]
    assert first["waited_s"] >= 0
    assert needs[1]["blocking"] is False and needs[1]["continues"]

    status, answered, fields = _answer(pwa, blocking["request_id"], "approve")
    assert status == 200, answered
    assert answered["changed"] is True
    assert answered["request"]["state"] == "answered"
    assert answered["delivery"]["state"] == "saved"
    assert _header(fields, "Set-Cookie").startswith("lo_console_session=")

    # One press is one answer: the same key replays it, and a second key reads the winner.
    status, replay, _ = _answer(pwa, blocking["request_id"], "approve", key="key-1")
    assert (status, replay["changed"], replay["replayed"]) == (200, False, True)
    assert replay["answer"]["answer_id"] == answered["answer"]["answer_id"]
    status, second, _ = _answer(pwa, blocking["request_id"], "deny", key="key-2")
    assert (status, second["changed"]) == (200, False)
    assert second["winner"]["answer"]["response"] == "approve"

    # The agent side reads exactly that answer once, with its cursor.
    status, polled, _ = _call(pwa, "GET",
                              "/api/inbox/runs/%s/answers?after=0" % parent["run_id"],
                              auth="Bearer " + token)
    assert status == 200, polled
    assert [item["response"] for item in polled["answers"]] == ["approve"]
    assert polled["answers"][0]["delivery"]["state"] == "saved"
    cursor = polled["cursor"]
    assert cursor == polled["answers"][0]["seq"]
    status, again, _ = _call(pwa, "GET",
                             "/api/inbox/runs/%s/answers?after=%d" % (parent["run_id"], cursor),
                             auth="Bearer " + token)
    assert (status, again["answers"], again["cursor"]) == (200, [], cursor)

    status, acked, _ = _call(
        pwa, "POST", "/api/inbox/runs/%s/answers/%s/ack"
        % (parent["run_id"], answered["answer"]["answer_id"]),
        {"status": "received"}, auth="Bearer " + token)
    assert status == 200 and acked["answer"]["delivery"]["state"] == "received"
    assert acked["changed"] is True
    # The same acknowledgement again is one transition, then nothing.
    status, repeat, _ = _call(
        pwa, "POST", "/api/inbox/runs/%s/answers/%s/ack"
        % (parent["run_id"], answered["answer"]["answer_id"]),
        {"status": "received"}, auth="Bearer " + token)
    assert (status, repeat["changed"], repeat["answer"]["delivery"]["state"]) == (200, False, "received")

    # A later progress event from that run is what says the work carried on.
    _event(pwa, token, parent["run_id"], "progress", "Deleted the staging copy")
    status, read, _ = _call(pwa, "GET",
                            "/api/service-jobs/inbox/requests/%s" % blocking["request_id"],
                            auth=HUMAN)
    assert status == 200
    assert read["request"]["delivery"]["state"] == "resumed"
    assert read["request"]["delivery"]["label"] == "work resumed"

    remaining = _items(pwa)
    assert [item["request_id"] for item in remaining] == [optional["request_id"]]

    running = _running(pwa)
    assert len(running["jobs"]) == 1
    entry = running["jobs"][0]
    assert entry["job"]["progress"]["text"] == "Deleted the staging copy"
    states = {run["run_id"]: run for run in entry["runs"]}
    assert states[parent["run_id"]]["state"] == "working"
    assert states[child["run_id"]]["parent_run_id"] == parent["run_id"]


def test_a_restart_between_save_and_delivery_keeps_the_answer_and_its_delivery(pwa,
                                                                              monkeypatch):
    """The answer survives a restart; nothing advances until the session acknowledges it."""
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id)
    request = _ask(pwa, token, run["run_id"])
    status, answered, _ = _answer(pwa, request["request_id"], "approve")
    assert status == 200 and answered["delivery"]["state"] == "saved"
    pwa.stop()

    restarted = _App(monkeypatch, pwa.tmp, db=pwa.tmp / "data" / "inbox.sqlite3")
    try:
        # The operator's remembered session lives in process memory only, so a restart
        # means a fresh sign-in.
        status, read, _ = _call(restarted, "GET",
                                "/api/service-jobs/inbox/requests/%s" % request["request_id"],
                                auth=HUMAN)
        assert status == 200
        assert read["request"]["delivery"]["state"] == "saved"
        status, polled, _ = _call(
            restarted, "GET", "/api/inbox/runs/%s/answers?after=0" % run["run_id"],
            auth="Bearer " + token)
        assert status == 200 and len(polled["answers"]) == 1
        answer_id = polled["answers"][0]["answer_id"]
        status, acked, _ = _call(
            restarted, "POST", "/api/inbox/runs/%s/answers/%s/ack" % (run["run_id"], answer_id),
            {"status": "received"}, auth="Bearer " + token)
        assert status == 200 and acked["answer"]["delivery"]["state"] == "received"
    finally:
        restarted.stop()


def test_two_racing_answers_produce_one_winner(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id)
    request = _ask(pwa, token, run["run_id"])

    def press(response, key):
        return _answer(pwa, request["request_id"], response, key=key)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda pair: press(*pair), [("approve", "k-a"), ("deny", "k-b")]))
    statuses = sorted(status for status, _, _ in results)
    assert statuses == [200, 200]
    changed = [body for status, body, _ in results if body["changed"]]
    assert len(changed) == 1, results
    winner = changed[0]["answer"]["response"]
    loser = [body for status, body, _ in results if not body["changed"]][0]
    assert loser["winner"]["answer"]["response"] == winner
    with sqlite3.connect(str(pwa.tmp / "data" / "inbox.sqlite3")) as conn:
        rows = conn.execute("SELECT COUNT(*) FROM answers").fetchone()[0]
        deliveries = conn.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0]
    assert (rows, deliveries) == (1, 1)


def test_a_run_token_cannot_answer_and_cannot_touch_another_job(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    other = _mint(pwa, title="Other job")
    run = _run(pwa, token, job_id)
    request = _ask(pwa, token, run["run_id"])

    # There is no agent-side answer route: the operator route wants a human, not a token.
    status, body, _ = _answer(pwa, request["request_id"], "approve",
                              auth="Bearer " + token)
    assert status == 401 and body["error"] == "human_authentication_required"

    # Another job's token is refused on this job's run, and cannot read its answers.
    status, body, _ = _call(pwa, "POST", "/api/inbox/runs/%s/events" % run["run_id"],
                            {"event": "progress", "text": "not mine"},
                            auth="Bearer " + other["token"])
    assert status == 403 and body["error"] == "not_your_run"
    status, body, _ = _call(pwa, "GET",
                            "/api/inbox/runs/%s/answers?after=0" % run["run_id"],
                            auth="Bearer " + other["token"])
    assert status == 403 and body["error"] == "not_your_run"

    # A minted token is stored hashed, and revoking it stops it at once.
    with sqlite3.connect(str(pwa.tmp / "data" / "inbox.sqlite3")) as conn:
        stored = conn.execute("SELECT secret_hash FROM run_tokens WHERE token_id=?",
                              (minted["token_id"],)).fetchone()[0]
    assert stored != token.split(".", 1)[1] and len(stored) == 64
    status, _, _ = _call(pwa, "POST",
                         "/api/service-jobs/inbox/tokens/%s/revoke" % minted["token_id"],
                         {}, auth=HUMAN)
    assert status == 200
    status, body, _ = _call(pwa, "POST", "/api/inbox/runs/%s/events" % run["run_id"],
                            {"event": "progress"}, auth="Bearer " + token)
    assert status == 401


def test_an_unsigned_browser_is_refused_everywhere(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id)
    request = _ask(pwa, token, run["run_id"])
    for method, path, body in (
            ("GET", "/api/service-jobs/inbox/needs", None),
            ("GET", "/api/service-jobs/inbox/running", None),
            ("GET", "/api/service-jobs/inbox/requests/%s" % request["request_id"], None),
            ("POST", "/api/service-jobs/inbox/requests/%s/answer" % request["request_id"],
             {"revision": 1, "answer": "approve", "idempotency_key": "k"}),
            ("POST", "/api/service-jobs/inbox/tokens", {"title": "sneaky"}),
    ):
        status, answer, _ = _call(pwa, method, path, body)
        assert status == 401, (path, status, answer)
        assert answer["error"] == "human_authentication_required"
    # Claiming authority in the body is not a credential either.
    status, answer, _ = _call(pwa, "POST",
                              "/api/service-jobs/inbox/requests/%s/answer" % request["request_id"],
                              {"revision": 1, "answer": "approve", "idempotency_key": "k",
                               "role": "human"})
    assert status == 401
    # And an agent credential is not a human one.
    status, answer, _ = _call(pwa, "GET", "/api/service-jobs/inbox/needs",
                              auth="Bearer " + token)
    assert status == 401


def test_a_remembered_session_answers_without_the_password_but_is_checked_again(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id)
    request = _ask(pwa, token, run["run_id"])
    cookie = _cookie(pwa)
    assert _call(pwa, "GET", "/api/service-jobs/inbox/session",
                 cookie=cookie)[:2] == (200, {"signed_in": True, "enabled": True,
                                              "stale_after_s": 1800,
                                              "unconfirmed_after_s": 600})
    status, answered, _ = _answer(pwa, request["request_id"], "approve", cookie=cookie)
    assert status == 200 and answered["changed"] is True
    # The native service refuses the login: the session is refused and cleared.
    pwa.native.outage = True
    status, answer, fields = _call(pwa, "GET", "/api/service-jobs/inbox/needs", cookie=cookie)
    assert status == 503 and answer["error"] == "native_identity_unavailable"


def test_a_busy_identity_service_never_signs_the_owner_out(pwa, monkeypatch):
    """An identity service checking two passwords at once answers a third 503 "busy".
    That is "could not check", so the sign-in survives it and the session is kept."""
    monkeypatch.setattr(pwa.app.time, "sleep", lambda seconds: None)
    cookie = _cookie(pwa)
    # Busy for longer than the retries: the read fails as 503 and the cookie is NOT cleared.
    pwa.native.busy = 50
    status, answer, fields = _call(pwa, "GET", "/api/service-jobs/inbox/needs", cookie=cookie)
    assert status == 503 and answer["error"] == "native_identity_busy"
    assert _header(fields, "Set-Cookie") is None
    pwa.native.busy = 0
    assert _call(pwa, "GET", "/api/service-jobs/inbox/needs", cookie=cookie)[0] == 200
    # Busy once: the retry inside the app absorbs it and the read succeeds.
    pwa.native.busy = 2
    assert _call(pwa, "GET", "/api/service-jobs/inbox/running", cookie=cookie)[0] == 200
    # A gateway's 502 in front of the identity service is "could not check" too.
    pwa.native.answers = 502
    status, answer, fields = _call(pwa, "GET", "/api/service-jobs/inbox/needs", cookie=cookie)
    assert status == 503 and answer["error"] == "native_identity_unavailable"
    assert _header(fields, "Set-Cookie") is None
    # Only the identity service's own refusal ends the sign-in.
    pwa.native.answers = 401
    status, answer, fields = _call(pwa, "GET", "/api/service-jobs/inbox/needs", cookie=cookie)
    assert status == 401 and "Max-Age=0" in _header(fields, "Set-Cookie")
    pwa.native.answers = 0
    assert _call(pwa, "GET", "/api/service-jobs/inbox/needs", cookie=cookie)[0] == 401


def test_one_page_of_reads_asks_the_identity_service_once_at_a_time(pwa, monkeypatch):
    """Six reads at the same moment go to the identity service one at a time, and a check that
    passed serves the reads waiting behind it; a refusal is never reused."""
    monkeypatch.setattr(pwa.app, "VERIFY_REUSE_S", 2.0)
    cookie = _cookie(pwa)
    pwa.app._forget_verified()
    inside = {"now": 0, "most": 0}
    plain_open = pwa.native.open

    def slow_open(request, timeout):
        inside["now"] += 1
        inside["most"] = max(inside["most"], inside["now"])
        time.sleep(0.05)
        try:
            return plain_open(request, timeout)
        finally:
            inside["now"] -= 1
    monkeypatch.setattr(pwa.native, "open", slow_open)
    before = len(pwa.native.calls)
    with ThreadPoolExecutor(max_workers=6) as pool:
        statuses = list(pool.map(
            lambda _: _call(pwa, "GET", "/api/service-jobs/inbox/needs", cookie=cookie)[0],
            range(6)))
    assert statuses == [200] * 6
    assert inside["most"] == 1
    assert len(pwa.native.calls) - before == 1
    # The reuse ends: the next read is checked again, and a refusal then ends the sign-in.
    clock = {"at": time.monotonic() + 2.5}
    monkeypatch.setattr(pwa.app.time, "monotonic", lambda: clock["at"])
    pwa.native.answers = 401
    assert _call(pwa, "GET", "/api/service-jobs/inbox/needs", cookie=cookie)[0] == 401
    pwa.native.answers = 0
    assert _call(pwa, "GET", "/api/service-jobs/inbox/needs", cookie=cookie)[0] == 401
    # Signing out drops the reuse at once.
    cookie = _cookie(pwa)
    assert _call(pwa, "POST", "/api/service-jobs/logout", {}, cookie=cookie)[0] == 200
    assert pwa.app._verified == {}


def test_withdrawn_and_superseded_requests_change_nothing_when_answered(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id)
    old = _ask(pwa, token, run["run_id"])

    status, replaced, _ = _call(
        pwa, "POST", "/api/inbox/requests/%s/supersede" % old["request_id"],
        {"text": "May I delete the staging copy and the cached image?",
         "blocked": "The rest of the job would run"},
        auth="Bearer " + token)
    assert status == 200 and replaced["changed"] is True
    assert replaced["superseded"]["state"] == "superseded"
    new = replaced["request"]
    assert new["revision"] == 2 and new["state"] == "open"
    assert new["request_id"] != old["request_id"]
    assert new["text"].startswith("May I delete the staging copy and the cached image?")

    # The old revision's terms are gone: answering it returns the winner and changes nothing.
    status, stale, _ = _answer(pwa, old["request_id"], "approve")
    assert status == 200 and stale["changed"] is False
    assert stale["winner"]["request_id"] == new["request_id"]
    assert stale["winner"]["state"] == "open"

    # The wrong revision on the live request is refused WITH its current terms.
    status, refused, _ = _answer(pwa, new["request_id"], "approve", revision=1, key="k2")
    assert status == 409 and refused["error"] == "stale_revision"
    assert refused["current"]["revision"] == 2
    assert refused["current"]["text"] == new["text"]
    assert refused["current"]["allowed_responses"] == new["allowed_responses"]
    status, answered, _ = _answer(pwa, new["request_id"], "approve", revision=2, key="k3")
    assert status == 200 and answered["changed"] is True

    second = _ask(pwa, token, run["run_id"], text="Second question")
    status, withdrawn, _ = _call(
        pwa, "POST", "/api/inbox/requests/%s/withdraw" % second["request_id"], {},
        auth="Bearer " + token)
    assert status == 200 and withdrawn["request"]["state"] == "withdrawn"
    status, nothing, _ = _answer(pwa, second["request_id"], "approve", key="k4")
    assert status == 200 and nothing["changed"] is False
    assert nothing["winner"]["state"] == "withdrawn"

    # An answered request cannot be withdrawn: the answer already stands.
    status, body, _ = _call(pwa, "POST",
                            "/api/inbox/requests/%s/withdraw" % new["request_id"], {},
                            auth="Bearer " + token)
    assert status == 409 and body["error"] == "request_not_open"


def test_a_failed_child_a_job_with_no_pull_request_and_a_view_only_run(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    parent = _run(pwa, token, job_id, title="Night shift", launch_mode="local")
    child = _run(pwa, token, job_id, parent_run_id=parent["run_id"], title="Fixer child")
    viewer = _run(pwa, token, job_id, title="Observer", accepts_answers=False)
    _event(pwa, token, parent["run_id"], "completed", "Batch finished")
    _event(pwa, token, child["run_id"], "failed", "The fixer ran out of time")
    status, body, _ = _call(pwa, "POST", "/api/inbox/runs/%s/requests" % viewer["run_id"],
                            {"text": "Should not be possible", "allowed_responses": ["yes"]},
                            auth="Bearer " + token)
    assert status == 409 and body["error"] == "run_does_not_accept_answers"

    entry = _running(pwa)["jobs"][0]
    assert entry["job"]["pr"] == ""
    assert entry["job"]["card"].startswith("https://board.")
    runs = {run["run_id"]: run for run in entry["runs"]}
    assert runs[parent["run_id"]]["state"] == "completed"
    assert runs[child["run_id"]]["state"] == "failed"
    assert runs[child["run_id"]]["parent_run_id"] == parent["run_id"]
    assert runs[viewer["run_id"]]["view_only"] is True
    assert runs[viewer["run_id"]]["accepts_answers"] is False
    assert runs[parent["run_id"]]["view_only"] is False


def test_a_stale_run_is_no_contact_since_its_last_event_and_an_unknown_outcome(monkeypatch,
                                                                             tmp_path):
    pwa = _App(monkeypatch, tmp_path, stale="0.05")
    try:
        minted = _mint(pwa)
        token, job_id = minted["token"], minted["job_id"]
        run = _run(pwa, token, job_id)
        done = _run(pwa, token, job_id, title="Finished run")
        _event(pwa, token, done["run_id"], "completed", "Done")
        time.sleep(0.2)
        entry = _running(pwa)["jobs"][0]
        runs = {item["run_id"]: item for item in entry["runs"]}
        assert runs[run["run_id"]]["stale"] is True
        assert runs[run["run_id"]]["outcome_unknown"] is True
        assert runs[run["run_id"]]["state_label"] == "outcome unknown"
        assert runs[done["run_id"]]["stale"] is True
        assert runs[done["run_id"]]["outcome_unknown"] is False
        assert runs[done["run_id"]]["state_label"] == "completed"
    finally:
        pwa.stop()


def test_an_unconfirmed_delivery_is_derived_from_the_stored_state(monkeypatch, tmp_path):
    pwa = _App(monkeypatch, tmp_path, unconfirmed="0.05")
    try:
        minted = _mint(pwa)
        token, job_id = minted["token"], minted["job_id"]
        run = _run(pwa, token, job_id)
        request = _ask(pwa, token, run["run_id"])
        assert _answer(pwa, request["request_id"], "approve")[0] == 200
        time.sleep(0.2)
        status, read, _ = _call(pwa, "GET",
                                "/api/service-jobs/inbox/requests/%s" % request["request_id"],
                                auth=HUMAN)
        assert status == 200
        delivery = read["request"]["delivery"]
        assert delivery["state"] == "unconfirmed"
        assert delivery["stored_state"] == "saved"
        assert delivery["label"] == "delivery unconfirmed"
        assert delivery["derived"] is True
    finally:
        pwa.stop()


def test_an_exact_approval_links_to_its_review_screen_and_is_never_answered_here(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id)
    item = _ask(pwa, token, run["run_id"], kind="approval", provider_request_id=PLAN,
                text="Pause the example source", allowed_responses=["approve", "deny"])
    assert item["answerable"] is False
    assert item["review"]["provider_request_id"] == PLAN
    assert item["review"]["url"] == "/?service_job_plan=" + PLAN
    status, body, _ = _answer(pwa, item["request_id"], "approve")
    assert status == 409 and body["error"] == "approval_decided_on_review"
    assert body["provider_request_id"] == PLAN


def test_inputs_are_bounded_and_text_is_stored_as_text(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id)

    def post(path, body):
        return _call(pwa, "POST", path, body, auth="Bearer " + token)

    status, body, _ = post("/api/inbox/runs/%s/requests" % run["run_id"],
                           {"text": "x" * 4001, "allowed_responses": ["yes"]})
    assert status == 400 and body["field"] == "text" and body["limit"] == 4000
    for responses in ([], ["yes"] * 9, ["yes", "yes"]):
        status, body, _ = post("/api/inbox/runs/%s/requests" % run["run_id"],
                               {"text": "q", "allowed_responses": responses})
        assert status == 400 and body["field"] == "allowed_responses", responses
    status, body, _ = post("/api/inbox/runs/%s/requests" % run["run_id"],
                           {"text": "q", "allowed_responses": ["yes"],
                            "recommendation": "maybe"})
    assert status == 400 and body["field"] == "recommendation"
    status, body, _ = post("/api/inbox/runs/%s/requests" % run["run_id"],
                           {"text": "q", "allowed_responses": ["yes"],
                            "provider_request_id": "../../etc/passwd"})
    assert status == 400 and body["field"] == "provider_request_id"
    status, body, _ = post("/api/inbox/runs/%s/events" % run["run_id"],
                           {"event": "exploded"})
    assert status == 400 and body["field"] == "event"

    payload = "<script>alert('x')</script> & a newline\nsecond line"
    item = _ask(pwa, token, run["run_id"], text=payload, allowed_responses=["yes", "no"])
    read = _items(pwa)[0]
    assert read["text"] == payload          # stored word for word, rendered as text by the page
    assert read["text"].startswith("<script>")

    status, body, _ = _answer(pwa, item["request_id"], "maybe")
    assert status == 400 and body["error"] == "not_an_allowed_answer"
    assert body["allowed"] == ["yes", "no"]
    status, body, _ = _call(pwa, "POST",
                            "/api/service-jobs/inbox/requests/%s/answer" % item["request_id"],
                            {"revision": 1, "answer": "yes", "idempotency_key": "k",
                             "extra": "field"}, auth=HUMAN)
    assert status == 400 and body["error"] == "invalid_answer_fields"

    status, body, _ = _call(pwa, "POST", "/api/service-jobs/inbox/tokens",
                            {"title": "x", "card": "javascript:alert(1)"},
                            headers={"X-Console-Inbox-Admin": ADMIN})
    assert status == 400 and body["field"] == "card"


def test_the_database_is_versioned_idempotent_wal_and_can_be_backed_up_and_restored(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    _run(pwa, token, job_id)            # the run this test backs up and restores
    path = str(pwa.tmp / "data" / "inbox.sqlite3")
    with sqlite3.connect(path) as conn:
        # The schema version this module knows, so a later migration cannot leave this
        # assertion quietly behind while a database made here is read with another shape.
        assert conn.execute("PRAGMA user_version").fetchone()[0] == pwa.app.inbox.SCHEMA_VERSION
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    # The documented backup is SQLite's own online backup, which is safe while the
    # service is serving; the restore test reads the copy back and checks it.
    copy = str(pwa.tmp / "inbox-backup.sqlite3")
    with sqlite3.connect(path) as source, sqlite3.connect(copy) as target:
        source.backup(target)
    with sqlite3.connect(copy) as restored:
        assert restored.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert restored.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 1
        assert restored.execute("SELECT title FROM jobs").fetchone()[0] == "Night fixer"
        assert restored.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
        assert restored.execute("SELECT state FROM runs").fetchone()[0] == "working"


# ── the reader route: GET /api/inbox/summary ────────────────────────────────────
#
# The assistant asks "what needs me?" from the console it already has. It is a READER:
# one bearer token in readers.json buys exactly this route, which repeats what Needs you
# and Running already hold plus the counts, and writes nothing. Everything here is
# enumerated: the shape field by field, the links for a question and an approval, the
# counts, the cut list, and every other credential this service holds.

SUMMARY_BASE = "https://console.example"


def _summary(ns, token=READER):
    status, answer, _ = _call(ns, "GET", "/api/inbox/summary", auth="Bearer " + token)
    return status, answer


def _summary_record(ns):
    """One job with one run, a blocking question, an optional one and an approval."""
    minted = _mint(ns)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(ns, token, job_id, title="Night shift")
    _event(ns, token, run["run_id"], "progress", "Reading the diff")
    blocking = _ask(ns, token, run["run_id"])
    optional = _ask(ns, token, run["run_id"], blocking=False,
                    text="Worth a changelog line?", allowed_responses=["yes", "no"],
                    recommendation="no", recommendation_reason="A comment-only change",
                    blocked="", continues="The fixer carries on with the next card")
    approval = _ask(ns, token, run["run_id"], kind="approval", provider_request_id=PLAN,
                    text="Pause the example source", allowed_responses=["approve", "deny"])
    return {"token": token, "job_id": job_id, "run": run, "blocking": blocking,
            "optional": optional, "approval": approval}


def test_the_summary_answers_a_reader_with_the_documented_shape(pwa):
    record = _summary_record(pwa)
    status, answer = _summary(pwa)
    assert status == 200, answer
    assert set(answer) == {"needs", "running", "counts", "checked_at"}
    assert isinstance(answer["checked_at"], (int, float)) and answer["checked_at"] > 0
    assert "truncated" not in answer

    needs = answer["needs"]
    # Blocking first: the two optional ones share a creation second, so their own order
    # is the record's (oldest first), not something this test may invent.
    assert needs[0]["request_id"] == record["blocking"]["request_id"]
    assert sorted(item["request_id"] for item in needs[1:]) == sorted([
        record["optional"]["request_id"], record["approval"]["request_id"]])
    by_id = {item["request_id"]: item for item in needs}
    first = needs[0]
    assert set(first) == {"request_id", "kind", "text", "allowed_responses",
                          "recommendation", "recommendation_reason", "blocked", "blocking",
                          "waited_s", "job", "run", "link"}
    assert first["kind"] == "question" and first["blocking"] is True
    assert first["text"] == "May I delete the staging copy?"
    assert first["allowed_responses"] == ["approve", "deny"]
    assert first["recommendation"] == "approve"
    assert first["recommendation_reason"].startswith("It is a copy")
    assert first["blocked"] == "Nothing else in this job would run"
    assert first["waited_s"] >= 0
    assert set(first["job"]) == {"job_id", "title", "host", "card", "pr"}
    assert first["job"] == {
        "job_id": record["job_id"], "title": "Night fixer", "host": "host-d",
        "card": "https://board.console.example/example/project/issues/1893", "pr": ""}
    assert set(first["run"]) == {"run_id", "title", "agent_kind", "host", "launch_mode",
                                 "state", "parent_run_id"}
    assert first["run"]["run_id"] == record["run"]["run_id"]
    assert first["run"]["title"] == "Night shift"
    assert first["run"]["agent_kind"] == "pi" and first["run"]["host"] == "host-d"
    assert first["run"]["launch_mode"] == "local"
    assert first["run"]["state"] == "working"
    assert first["run"]["parent_run_id"] is None
    # A question links to the question; an approval links to its exact approval review screen.
    assert first["link"] == SUMMARY_BASE + "/?inbox=" + record["blocking"]["request_id"]
    assert by_id[record["optional"]["request_id"]]["blocking"] is False
    assert by_id[record["optional"]["request_id"]]["link"] == \
        SUMMARY_BASE + "/?inbox=" + record["optional"]["request_id"]
    assert by_id[record["approval"]["request_id"]]["kind"] == "approval"
    assert by_id[record["approval"]["request_id"]]["link"] == \
        SUMMARY_BASE + "/?service_job_plan=" + PLAN

    running = answer["running"]
    assert len(running) == 1
    job = running[0]
    assert set(job) == {"job_id", "title", "host", "card", "pr", "progress_text",
                        "progress_at", "runs"}
    assert job["job_id"] == record["job_id"] and job["title"] == "Night fixer"
    assert job["progress_text"] == "Reading the diff"
    assert isinstance(job["progress_at"], (int, float))
    assert len(job["runs"]) == 1
    run = job["runs"][0]
    assert set(run) == {"run_id", "title", "agent_kind", "host", "launch_mode", "state",
                        "parent_run_id", "accepts_answers", "last_contact", "stale",
                        "open_requests"}
    assert run["run_id"] == record["run"]["run_id"]
    assert run["accepts_answers"] is True
    assert run["stale"] is False and isinstance(run["last_contact"], (int, float))
    assert run["open_requests"] == 3

    assert answer["counts"] == {"needs_blocking": 2, "needs_optional": 1, "jobs": 1,
                                "runs_working": 1, "runs_waiting": 0, "runs_stale": 0}


def test_the_summary_counts_a_stale_run_and_one_that_is_waiting(monkeypatch, tmp_path):
    pwa = _App(monkeypatch, tmp_path, stale="0.05")
    try:
        minted = _mint(pwa)
        token, job_id = minted["token"], minted["job_id"]
        working = _run(pwa, token, job_id, title="Fixed run")
        waiting = _run(pwa, token, job_id, title="Waiting run")
        _event(pwa, token, waiting["run_id"], "waiting", "Waiting on the staging copy")
        time.sleep(0.2)
        status, answer = _summary(pwa)
        assert status == 200, answer
        assert answer["counts"]["runs_working"] == 1
        assert answer["counts"]["runs_waiting"] == 1
        assert answer["counts"]["runs_stale"] == 2
        runs = {run["run_id"]: run for run in answer["running"][0]["runs"]}
        assert runs[working["run_id"]]["stale"] is True      # silent, so no contact since
        assert runs[waiting["run_id"]]["state"] == "waiting"
        # A run with no open request reports zero, not "unknown".
        assert runs[working["run_id"]]["open_requests"] == 0
    finally:
        pwa.stop()


def test_the_summary_says_truncated_when_the_waiting_list_is_cut(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id)
    for index in range(201):
        _ask(pwa, token, run["run_id"], text="Question %03d" % index)
    status, answer = _summary(pwa)
    assert status == 200, answer
    assert answer["truncated"] is True
    assert len(answer["needs"]) == 200
    assert answer["counts"]["needs_blocking"] == 200
    # The per-run count is the whole record, not the cut list: the cut hides nothing here.
    assert answer["running"][0]["runs"][0]["open_requests"] == 201


def test_the_summary_says_truncated_when_the_job_list_is_cut(monkeypatch, pwa):
    """Jobs stop at the summary's own cap, and a list AT the cap is not the whole record."""
    monkeypatch.setattr(pwa.app, "SUMMARY_LIMIT", 1)
    first = _mint(pwa, title="Night fixer one")
    _run(pwa, first["token"], first["job_id"])
    second = _mint(pwa, title="Night fixer two")
    _run(pwa, second["token"], second["job_id"])
    status, answer = _summary(pwa)
    assert status == 200, answer
    assert answer["truncated"] is True
    assert len(answer["running"]) == 1
    assert answer["counts"]["jobs"] == 1
    # The runs of the jobs it returns are complete.
    assert len(answer["running"][0]["runs"]) == 1


def test_only_a_reader_token_reads_the_summary(pwa):
    """Every other credential this service holds is refused on the reader route."""
    record = _summary_record(pwa)
    cookie = _cookie(pwa)                       # the operator, signed in on this device
    assert _summary(pwa)[0] == 200

    for label, kwargs in (
            ("no credential", {}),
            ("the operator's login", {"auth": HUMAN}),
            ("the operator's remembered cookie", {"cookie": cookie}),
            ("an inbox run token", {"auth": "Bearer " + record["token"]}),
            ("the inbox admin token", {"auth": "Bearer " + ADMIN}),
            ("the admin header", {"headers": {"X-Console-Inbox-Admin": ADMIN}}),
            ("a producer's bearer", {"auth": "Bearer console-chat-fixture-producer"}),
            ("an almost-right reader token", {"auth": "Bearer " + READER + "-x"}),
            ("the reader token without Bearer", {"auth": READER}),
            ("the reader token as Basic", {"auth": "Basic " + READER}),
            ("an empty bearer", {"auth": "Bearer "}),
    ):
        status, answer, _ = _call(pwa, "GET", "/api/inbox/summary", **kwargs)
        assert status == 401, (label, status, answer)
        assert answer["error"] == "reader_token_required", label


def test_a_reader_file_that_is_missing_or_malformed_is_no_reader(monkeypatch, pwa):
    """A present-but-broken file is no reader, never a reader of no tokens that works."""
    assert _summary(pwa)[0] == 200
    monkeypatch.setattr(pwa.app, "READERS",
                        pwa.app.Readers(pwa.tmp / "no-such-readers.json"))
    status, answer = _summary(pwa)
    assert status == 401 and answer["error"] == "reader_token_required"

    digest = hashlib.sha256(READER.encode()).hexdigest()
    for junk in ("{not json", "[]", '{"assistant": "not an object"}',
                 '{"assistant": {"sha256": "zz"}}',
                 '{"the assistant": {"sha256": "%s"}}' % digest,
                 '{"a": {"sha256": "%s"}}' % digest):
        broken = pwa.tmp / "broken-readers.json"
        broken.write_text(junk, encoding="utf-8")
        monkeypatch.setattr(pwa.app, "READERS", pwa.app.Readers(broken))
        status, answer = _summary(pwa)
        assert status == 401, junk
        assert answer["error"] == "reader_token_required"
    # Rotation needs no restart: the file is read on every request.
    (pwa.tmp / "readers.json").write_text(json.dumps({
        "assistant": {"sha256": hashlib.sha256((READER + "-rotated").encode()).hexdigest()},
    }), encoding="utf-8")
    monkeypatch.setattr(pwa.app, "READERS", pwa.app.Readers(pwa.tmp / "readers.json"))
    assert _summary(pwa)[0] == 401
    status, answer = _summary(pwa, READER + "-rotated")
    assert status == 200, answer


def test_the_summary_never_writes_to_the_record(pwa):
    """The reader route is a read: the database is identical afterwards."""
    _summary_record(pwa)
    path = str(pwa.tmp / "data" / "inbox.sqlite3")

    def dump():
        with sqlite3.connect(path) as conn:
            return list(conn.iterdump())

    before = dump()
    status, answer = _summary(pwa)
    assert status == 200, answer
    assert dump() == before
    # And it writes nothing beside the record either.
    assert not (pwa.tmp / "data" / "chat.sqlite3").exists()


def test_the_summary_route_is_absent_with_the_inbox_off(monkeypatch, tmp_path):
    off = _App(monkeypatch, tmp_path, enabled=False)
    try:
        status, _, _ = _call(off, "GET", "/api/inbox/summary", auth="Bearer " + READER)
        assert status == 404
        assert _call(off, "GET", "/health")[0] == 200
    finally:
        off.stop()


def test_the_summary_links_use_the_configured_public_origin(monkeypatch, tmp_path):
    """The assistant opens the link from its own container, so the base is the address it uses."""
    monkeypatch.setenv("LO_CONSOLE_PUBLIC_URL", "http://192.0.2.3:4178")
    pwa = _App(monkeypatch, tmp_path)
    try:
        record = _summary_record(pwa)
        status, answer = _summary(pwa)
        assert status == 200, answer
        links = {item["request_id"]: item["link"] for item in answer["needs"]}
        assert links[record["blocking"]["request_id"]] == (
            "http://192.0.2.3:4178/?inbox=" + record["blocking"]["request_id"])
        assert links[record["approval"]["request_id"]] == (
            "http://192.0.2.3:4178/?service_job_plan=" + PLAN)
    finally:
        pwa.stop()


def test_a_public_base_that_is_not_one_origin_stops_the_boot(monkeypatch, tmp_path):
    """A base with a path, a query or credentials would build a link the assistant cannot open."""
    for bad in ("harness.example", "harness.example/console", "https://harness.example/console",
                "https://user:pass@harness.example", "https://harness.example/?x=1",
                "https://harness.example/#frag", "ftp://harness.example"):
        monkeypatch.setenv("LO_CONSOLE_PUBLIC_URL", bad)
        with pytest.raises(ValueError):
            _load_app(monkeypatch, tmp_path)
    # With no configured base there is no built-in address, and a trailing slash is the
    # same origin.
    monkeypatch.delenv("LO_CONSOLE_PUBLIC_URL")
    assert _load_app(monkeypatch, tmp_path).PUBLIC_URL == "", "there is no built-in address"
    monkeypatch.setenv("LO_CONSOLE_PUBLIC_URL", "https://console.example/")
    assert _load_app(monkeypatch, tmp_path).PUBLIC_URL == "https://console.example"


# ── the live view of a session ──────────────────────────────────────────────────
#
# The launcher on the destination host publishes one line per step while a session runs,
# so the app can show it beside Chat. This is the app's half: the producer route (a run
# token, the same checks and errors as the events route), the two operator routes, the
# bounds the contract fixes (400 characters a line, 50 lines and 64 KiB a request, 300
# lines kept a run, a 60 second grace after the end) and the migration an existing
# inbox.sqlite3 goes through without losing a row.

LIVE = "/api/service-jobs/inbox/live"


def _stamp(offset: float = 0) -> str:
    """One instant in the wire contract's form, in UTC."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + offset))


def _step(seq: int, text: str, *, kind: str = "command", at: str = "") -> dict:
    return {"seq": seq, "at": at or _stamp(), "kind": kind, "text": text}


def _activity(ns, token, run_id, *, lines=None, stats=None, expect=200):
    body = {}
    if lines is not None:
        body["lines"] = lines
    if stats is not None:
        body["stats"] = stats
    status, answer, _ = _call(ns, "POST", "/api/inbox/runs/%s/activity" % run_id, body,
                              auth="Bearer " + token)
    assert status == expect, answer
    return answer


def _live(ns, *, auth=HUMAN, cookie=None):
    status, answer, _ = _call(ns, "GET", LIVE, auth=None if cookie else auth, cookie=cookie)
    return status, answer


def _run_activity(ns, run_id, after=0, *, auth=HUMAN, cookie=None):
    path = "/api/service-jobs/inbox/runs/%s/activity?after=%d" % (run_id, after)
    return _call(ns, "GET", path, auth=None if cookie else auth, cookie=cookie)


def test_the_live_view_is_stored_read_back_and_replaced_not_duplicated(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id, title="the assistant: review the pull requests")
    stats = {"elapsed_s": 42, "cost_usd": 0.0123, "turns": 3, "agent": "codex",
             "model": "gpt-6-astra", "effort": "high", "budget_usd": 5.0, "minutes": 60,
             "deadline": "2026-11-20T21:30:00Z"}
    answer = _activity(pwa, token, run["run_id"], lines=[
        _step(1, "git log --oneline -5"),
        _step(2, "docs/guide/chat.md", kind="edit"),
        _step(3, "Reading the diff before I answer", kind="say"),
    ], stats=stats)
    assert answer == {"accepted": 3, "last_seq": 3, "held": [1, 2, 3], "oldest_seq": 1}

    # A retry of the same request is harmless: the seq is already held.
    replay = _activity(pwa, token, run["run_id"], lines=[
        _step(1, "git log --oneline -5"),
        _step(2, "docs/guide/chat.md", kind="edit"),
        _step(3, "Reading the diff before I answer", kind="say"),
    ], stats=stats)
    assert replay["accepted"] == 0 and replay["last_seq"] == 3
    assert replay["held"] == [1, 2, 3]          # a duplicate is held, and says so

    status, live = _live(pwa)
    assert status == 200, live
    assert [item["run_id"] for item in live["runs"]] == [run["run_id"]]
    item = live["runs"][0]
    assert item["job_id"] == job_id
    assert item["title"] == "the assistant: review the pull requests"
    assert item["agent_kind"] == "pi"
    assert item["state"] == "running"
    assert item["ended_at"] is None
    assert item["last_seq"] == 3
    assert item["started_at"].endswith("Z") and item["last_activity_at"].endswith("Z")
    assert item["stats"]["elapsed_s"] == 42 and item["stats"]["turns"] == 3
    assert item["stats"]["budget_usd"] == 5.0 and item["stats"]["minutes"] == 60
    assert item["stats"]["deadline"] == "2026-11-20T21:30:00Z"
    assert live["keep_after_s"] == 120.0

    status, read, _ = _run_activity(pwa, run["run_id"], after=1)
    assert status == 200, read
    assert read["run_id"] == run["run_id"] and read["state"] == "running"
    assert [line["seq"] for line in read["lines"]] == [2, 3]
    assert read["last_seq"] == 3
    assert read["lines"][0]["kind"] == "edit"
    assert read["lines"][0]["text"] == "docs/guide/chat.md"
    assert read["lines"][0]["at"].endswith("Z")
    assert read["stats"] == {"elapsed_s": 42.0, "cost_usd": 0.0123, "turns": 3,
                             "agent": "codex", "model": "gpt-6-astra", "effort": "high",
                             "budget_usd": 5.0, "minutes": 60.0,
                             "deadline": "2026-11-20T21:30:00Z"}
    status, again, _ = _run_activity(pwa, run["run_id"], after=read["last_seq"])
    assert status == 200 and again["lines"] == [] and again["last_seq"] == 3

    # Whatever a step's text looks like, it is stored word for word and rendered as text
    # by the page; the launcher masks it, not this route.
    payload = "<img src=x onerror=alert(1)> and a & sign"
    _activity(pwa, token, run["run_id"], lines=[_step(4, payload, kind="say")])
    status, read, _ = _run_activity(pwa, run["run_id"], after=3)
    assert status == 200
    assert read["lines"] == [{"seq": 4, "at": read["lines"][0]["at"], "kind": "say",
                              "text": payload}]

    # `stats` replaces the stored numbers; a request with lines only leaves them alone.
    _activity(pwa, token, run["run_id"], stats={"elapsed_s": 99})
    assert _run_activity(pwa, run["run_id"])[1]["stats"] == {"elapsed_s": 99.0}
    _activity(pwa, token, run["run_id"], lines=[_step(5, "exit 1", kind="result")])
    assert _run_activity(pwa, run["run_id"])[1]["stats"] == {"elapsed_s": 99.0}

    # A run that never published activity is not in the live list, and reads as before.
    quiet = _run(pwa, token, job_id, title="Quiet run")
    assert [entry["run_id"] for entry in _live(pwa)[1]["runs"]] == [run["run_id"]]
    assert quiet["run_id"] not in [entry["run_id"] for entry in _live(pwa)[1]["runs"]]
    assert _run_activity(pwa, quiet["run_id"])[1]["lines"] == []


def test_the_live_view_is_one_run_token_and_the_owner_login(pwa):
    """The producer route is the run's own; the two reads are the operator's."""
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id, title="Night shift")
    other = _mint(pwa, title="Another job")
    path = "/api/inbox/runs/%s/activity" % run["run_id"]

    status, body, _ = _call(pwa, "POST", path, {"lines": [_step(1, "x")]})
    assert status == 401 and body["error"] == "run_token_required"
    status, body, _ = _call(pwa, "POST", path, {"lines": [_step(1, "x")]},
                            auth="Bearer " + other["token"])
    assert status == 403 and body["error"] == "not_your_run"
    # The operator's own login is not a run token, and a reader token is not either.
    assert _call(pwa, "POST", path, {"lines": [_step(1, "x")]}, auth=HUMAN)[0] == 401
    assert _call(pwa, "POST", path, {"lines": [_step(1, "x")]},
                 auth="Bearer " + READER)[0] == 401
    status, body, _ = _call(pwa, "POST", "/api/inbox/runs/run_0000000000000000/activity",
                            {"lines": [_step(1, "x")]}, auth="Bearer " + token)
    assert status == 404 and body["error"] == "no_such_run"
    assert _activity(pwa, token, run["run_id"],
                     lines=[_step(1, "Reading the diff")])["accepted"] == 1

    # The two operator reads need the operator's session: no login, refused.
    assert _live(pwa, auth=None)[0] == 401
    assert _call(pwa, "GET", LIVE, auth="Bearer " + READER)[0] == 401
    assert _call(pwa, "GET", LIVE, auth="Bearer " + token)[0] == 401
    assert _run_activity(pwa, run["run_id"], auth=None)[0] == 401
    assert _call(pwa, "GET", "/api/service-jobs/inbox/runs/%s/activity" % run["run_id"],
                 auth="Bearer " + READER)[0] == 401
    # A cursor is a number from this endpoint, never a free-form string.
    assert _run_activity(pwa, run["run_id"], after=1)[0] == 200
    status, body, _ = _call(
        pwa, "GET", "/api/service-jobs/inbox/runs/%s/activity?after=all" % run["run_id"],
        auth=HUMAN)
    assert status == 400 and body["error"] == "invalid_cursor"
    status, body, _ = _call(
        pwa, "GET", "/api/service-jobs/inbox/runs/run_0000000000000000/activity", auth=HUMAN)
    assert status == 404 and body["error"] == "no_such_run"

    # One cookie session serves the two reads, as it serves the other inbox reads.
    cookie = _cookie(pwa)
    status, live = _live(pwa, cookie=cookie)
    assert status == 200 and [entry["run_id"] for entry in live["runs"]] == [run["run_id"]]
    assert _run_activity(pwa, run["run_id"], cookie=cookie)[0] == 200


def test_usage_is_read_from_the_snapshot_and_never_invented(pwa, monkeypatch, tmp_path):
    """Subscription usage at a glance, and the providers compared.
    The app reads one file that a timer on the console host writes; it has no route to the store."""
    path = "/api/service-jobs/inbox/usage"
    assert _call(pwa, "GET", path)[0] == 401                       # the operator only
    cookie = _cookie(pwa)
    status, body, _ = _call(pwa, "GET", path, cookie=cookie)
    assert status == 200 and body == {"available": False,
                                      "reason": "usage is not set up on this app"}
    target = tmp_path / "usage.json"
    monkeypatch.setattr(pwa.app, "USAGE_FILE", str(target))
    status, body, _ = _call(pwa, "GET", path, cookie=cookie)
    assert body == {"available": False, "reason": "no usage reading has been written yet"}
    snapshot = {"schema": 1, "generated_at": time.time() - 90, "errors": [],
                "plans": [{"vendor": "claude", "window": "seven_day", "label": "week",
                           "used_percent": 48.0, "resets_at": 1795661999, "plan": "MAX 5x"}],
                "ranges": [], "days": []}
    target.write_text(json.dumps(snapshot), encoding="utf-8")
    status, body, _ = _call(pwa, "GET", path, cookie=cookie)
    assert status == 200 and body["available"] is True and body["stale"] is False
    assert 85 <= body["age_s"] <= 120 and body["usage"]["plans"] == snapshot["plans"]
    # An old reading is shown as old, never as current.
    target.write_text(json.dumps(dict(snapshot, generated_at=time.time() - 3600)), encoding="utf-8")
    status, body, _ = _call(pwa, "GET", path, cookie=cookie)
    assert body["stale"] is True and body["age_s"] >= 3600
    # A file that is not a snapshot is not shown at all.
    for junk in ("not json", "[1, 2]", json.dumps({"plans": []})):
        target.write_text(junk, encoding="utf-8")
        assert _call(pwa, "GET", path, cookie=cookie)[1] == {
            "available": False, "reason": "the usage reading could not be read"}


def test_the_usage_snapshot_carries_every_provider_it_names(pwa, monkeypatch, tmp_path):
    """The usage file is the installation's provider configuration. A provider it names is
    handed to the page as it stands, including one whose API price the file does not publish:
    nothing here knows which subscriptions an installation has."""
    fixture = os.path.join(REPO, "tests", "console", "browser", "usage-antigravity.json")
    with open(fixture, encoding="utf-8") as handle:
        snapshot = json.load(handle)
    snapshot["generated_at"] = time.time() - 90          # a reading this test just made
    target = tmp_path / "usage.json"
    target.write_text(json.dumps(snapshot), encoding="utf-8")
    monkeypatch.setattr(pwa.app, "USAGE_FILE", str(target))
    status, body, _ = _call(pwa, "GET", "/api/service-jobs/inbox/usage", cookie=_cookie(pwa))
    assert status == 200 and body["available"] is True
    assert body["usage"] == snapshot
    assert [plan["vendor"] for plan in body["usage"]["plans"]] == [
        "claude", "claude", "claude", "codex", "codex", "antigravity"]
    antigravity = [row for row in body["usage"]["ranges"][0]["providers"]
                   if row["provider"] == "Antigravity"]
    assert antigravity and antigravity[0]["yardstick_usd"] is None
    assert antigravity[0]["calls"] == 8          # a token count is not a price


def test_the_live_view_is_bounded_as_the_contract_says(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id)
    path = "/api/inbox/runs/%s/activity" % run["run_id"]

    def post(body, expect=400):
        status, answer, _ = _call(pwa, "POST", path, body, auth="Bearer " + token)
        assert status == expect, answer
        return answer

    answer = post({"lines": [_step(1, "x" * 401)]})
    assert answer["field"] == "text" and answer["limit"] == 400
    # A step is one line: a newline is refused rather than silently flattened here.
    assert post({"lines": [_step(1, "two\nlines")]})["field"] == "text"
    assert post({"lines": [_step(1, "x", kind="thinking")]})["field"] == "kind"
    assert post({"lines": [_step(0, "x")]})["field"] == "seq"
    assert post({"lines": [dict(_step(1, "x"), at="half past four")]})["field"] == "at"
    assert post({"lines": [dict(_step(1, "x"), tool="bash")]})["field"] == "lines"
    assert post({"stats": {"elapsed_s": -1}})["field"] == "stats.elapsed_s"
    assert post({"stats": {"agent": {"name": "codex"}}})["field"] == "stats.agent"
    assert post({})["error"] == "invalid_fields"
    # 50 lines a request and 64 KiB a body; more is 413, as the contract says.
    fifty = [_step(seq, "step %d" % seq) for seq in range(1, 51)]
    assert _activity(pwa, token, run["run_id"], lines=fifty)["accepted"] == 50
    over = post({"lines": [_step(seq, "step %d" % seq) for seq in range(51, 102)]}, expect=413)
    assert over["error"] == "too_many_lines" and over["limit"] == 50
    status, answer, _ = _call(pwa, "POST", path, b'{"lines": [' + b"x" * 70000,
                              auth="Bearer " + token,
                              headers={"Content-Type": "application/json"})
    assert status == 413 and answer["error"] == "too_large"
    # Nothing over the bounds is stored.
    assert _run_activity(pwa, run["run_id"])[1]["last_seq"] == 50


def test_the_live_view_keeps_the_newest_three_hundred_lines(pwa):
    """The cap is the only bound on the table: each write keeps the newest 300."""
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id)
    for start in range(1, 321, 40):
        lines = [_step(seq, "step %d" % seq) for seq in range(start, start + 40)]
        assert _activity(pwa, token, run["run_id"], lines=lines)["accepted"] == 40
    status, read, _ = _run_activity(pwa, run["run_id"])
    assert status == 200
    assert [line["seq"] for line in read["lines"]] == list(range(21, 321))
    assert read["last_seq"] == 320
    # A late line the cap has already dropped is not held, and is not counted as accepted.
    assert _activity(pwa, token, run["run_id"], lines=[_step(1, "late")]) == {
        "accepted": 0, "last_seq": 320, "held": [], "oldest_seq": 21}


def test_activity_after_the_end_is_taken_for_a_minute_and_then_refused(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id, title="Night shift")
    base = time.time()
    pwa.app.INBOX._now = lambda: base
    _activity(pwa, token, run["run_id"], lines=[_step(1, "session started", kind="note")])
    _event(pwa, token, run["run_id"], "completed", "The batch finished")

    pwa.app.INBOX._now = lambda: base + 30
    last = _activity(pwa, token, run["run_id"],
                     lines=[_step(2, "the last line arrives after completed", kind="result")])
    assert last == {"accepted": 1, "last_seq": 2, "held": [2], "oldest_seq": 1}
    status, live = _live(pwa)
    assert status == 200 and len(live["runs"]) == 1
    assert live["runs"][0]["state"] == "completed"
    assert live["runs"][0]["ended_at"] is not None
    assert _run_activity(pwa, run["run_id"])[1]["state"] == "completed"

    pwa.app.INBOX._now = lambda: base + 61
    status, body, _ = _call(pwa, "POST", "/api/inbox/runs/%s/activity" % run["run_id"],
                            {"lines": [_step(3, "too late")]}, auth="Bearer " + token)
    assert status == 409 and body["error"] == "run_finished"
    assert body["state"] == "completed"
    # What arrived inside the minute is still there: the record of a finished run stays.
    assert [line["seq"] for line in _run_activity(pwa, run["run_id"])[1]["lines"]] == [1, 2]

    # The live list keeps an ended run for two minutes, then the pane has nothing to show.
    pwa.app.INBOX._now = lambda: base + 119
    assert len(_live(pwa)[1]["runs"]) == 1
    pwa.app.INBOX._now = lambda: base + 121
    assert _live(pwa)[1]["runs"] == []


def test_the_live_routes_are_absent_with_the_inbox_off(monkeypatch, tmp_path):
    off = _App(monkeypatch, tmp_path, enabled=False)
    try:
        assert _call(off, "GET", LIVE)[0] == 404
        assert _call(off, "GET",
                     "/api/service-jobs/inbox/runs/run_0000000000000000/activity")[0] == 404
        assert _call(off, "POST", "/api/inbox/runs/run_0000000000000000/activity", {})[0] == 404
        assert _call(off, "GET", "/health")[0] == 200
    finally:
        off.stop()


def test_a_database_made_by_the_previous_schema_gains_the_live_view_and_loses_nothing(
        monkeypatch, tmp_path):
    """A version 1 inbox.sqlite3 is migrated forward, and every row it holds still reads."""
    data = tmp_path / "data"
    data.mkdir()
    path = data / "inbox.sqlite3"
    module = _load("assistant_inbox_schema_one", "inbox.py")
    secret = "migrated-run-secret"
    now = time.time()
    with sqlite3.connect(str(path)) as conn:
        for statement in module.MIGRATIONS[0][1]:        # exactly the schema version 1 made
            conn.execute(statement)
        conn.execute("PRAGMA user_version = 1")
        conn.execute("INSERT INTO jobs (job_id, title, host, created) VALUES (?, ?, ?, ?)",
                     ("job_0000000000000001", "Night fixer", "host-d", now))
        conn.execute(
            "INSERT INTO run_tokens (token_id, job_id, secret_hash, created)"
            " VALUES (?, ?, ?, ?)",
            ("tok_0000000000000001", "job_0000000000000001",
             hashlib.sha256(secret.encode()).hexdigest(), now))
        conn.execute(
            "INSERT INTO runs (run_id, job_id, title, agent_kind, host, state,"
            " last_contact, state_at, created)"
            " VALUES (?, ?, ?, ?, ?, 'working', ?, ?, ?)",
            ("run_0000000000000001", "job_0000000000000001", "Night shift", "pi", "host-d",
             now, now, now))
        conn.execute(
            "INSERT INTO requests (request_id, run_id, kind, text, allowed_responses,"
            " blocking, revision, state, created)"
            " VALUES (?, ?, 'question', ?, ?, 1, 1, 'open', ?)",
            ("req_0000000000000001", "run_0000000000000001", "May I delete the copy?",
             json.dumps(["approve", "deny"]), now))
        conn.commit()

    pwa = _App(monkeypatch, tmp_path, db=path)
    try:
        token = "tok_0000000000000001." + secret
        # The migrated record still reads whole: the job, its run and the waiting question.
        assert [item["request_id"] for item in _items(pwa)] == ["req_0000000000000001"]
        entry = _running(pwa)["jobs"][0]
        assert entry["job"]["title"] == "Night fixer"
        assert [run["run_id"] for run in entry["runs"]] == ["run_0000000000000001"]
        # A run that never published activity is not in the live list.
        assert _live(pwa)[1]["runs"] == []
        # The new tables work on the migrated file, for a run registered before them.
        answer = _activity(pwa, token, "run_0000000000000001",
                           lines=[_step(1, "Reading the diff", kind="say")],
                           stats={"elapsed_s": 5, "agent": "pi"})
        assert answer["accepted"] == 1 and answer["last_seq"] == 1
        assert _live(pwa)[1]["runs"][0]["run_id"] == "run_0000000000000001"
        # ...and so do the two tables the migration adds: one milestone, one pinnable run.
        milestone = _event(pwa, token, "run_0000000000000001", "progress", "Reading the diff")
        assert milestone["milestone"]["seq"] == 1
        assert _pin(pwa, "run_0000000000000001")[0] == 200
        # The whole record still answers: the pre-existing question is answered once.
        assert _answer(pwa, "req_0000000000000001", "approve")[0] == 200
        with sqlite3.connect(str(path)) as conn:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
            assert conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM activity").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM milestones").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM run_pins").fetchone()[0] == 1
    finally:
        pwa.stop()


# ── the Running tab: live work is never hidden, and every run keeps its record ───
#
# Two rules hold here, and each case below drives the shape that would break them:
#
#   * `GET .../inbox/running` answers live jobs WHATEVER their age, so ONE quiet live
#     job stays in the answer even behind 100 newer finished ones; finished history is
#     a separate list that is paged, answers a cursor and says when it is truncated;
#   * the job keeps one latest-progress field for the clients that read only that, and
#     a run's progress is kept per run, so one child's milestone never erases its
#     sibling's and the page can show a per-run record.

RUNNING = "/api/service-jobs/inbox/running"


def _running_read(ns, *, cursor="", auth=HUMAN, cookie=None):
    url = RUNNING + ("?cursor=" + cursor if cursor else "")
    return _call(ns, "GET", url, auth=None if cookie else auth, cookie=cookie)


def _finished_job(ns, title) -> dict:
    """One job whose only run published a terminal event, so it is finished history."""
    minted = _mint(ns, title=title)
    run = _run(ns, minted["token"], minted["job_id"], title=title + " run")
    _event(ns, minted["token"], run["run_id"], "completed", "Batch finished")
    return {"job_id": minted["job_id"], "run_id": run["run_id"],
            "token": minted["token"]}


def _milestones(ns, run_id, after=0, *, auth=HUMAN, cookie=None):
    path = "/api/service-jobs/inbox/runs/%s/milestones" % run_id
    if after:
        path += "?after=%d" % after
    return _call(ns, "GET", path, auth=None if cookie else auth, cookie=cookie)


def _pin(ns, run_id, what="pin", *, auth=HUMAN):
    return _call(ns, "POST", "/api/service-jobs/inbox/runs/%s/%s" % (run_id, what),
                 None, auth=auth)


def test_a_quiet_active_job_is_not_hidden_behind_newer_finished_jobs(pwa):
    """One quiet active job, then 100 newer finished ones: the live job is never hidden."""
    live = _mint(pwa, title="The quiet live job")
    token, job_id = live["token"], live["job_id"]
    quiet = _run(pwa, token, job_id, title="Night shift")
    # Its last progress is the OLDEST in the record and nothing touches it again.
    _event(pwa, token, quiet["run_id"], "progress", "Reading the diff")
    for index in range(100):
        _finished_job(pwa, "Finished job %03d" % index)

    status, running, _ = _running_read(pwa)
    assert status == 200, running
    # The live job is there, with its run complete, however quiet it is.
    assert [entry["job"]["job_id"] for entry in running["jobs"]] == [job_id]
    assert [run["run_id"] for run in running["jobs"][0]["runs"]] == [quiet["run_id"]]
    assert running["jobs"][0]["runs"][0]["milestone"]["text"] == "Reading the diff"
    assert running["active"] == {"jobs": 1, "total": 1, "limit": 200, "runs": 1,
                                 "truncated": False}
    # The 100 finished jobs are a separate history: newest first, paged, and it says so.
    finished = running["finished"]
    assert finished["limit"] == 25 and finished["more"] is True
    assert len(finished["jobs"]) == 25
    assert finished["cursor"].count("|") == 1
    assert job_id not in [entry["job"]["job_id"] for entry in finished["jobs"]]
    # A quiet run is a live run, never dropped: its card says so out loud.
    assert running["jobs"][0]["runs"][0]["stale"] is False
    assert set(running) == {"jobs", "pinned", "pins", "active", "finished", "checked_at",
                            "stale_after_s", "unconfirmed_after_s"}


def test_finished_history_is_paged_with_a_cursor_and_never_pretends_to_be_whole(
        monkeypatch, pwa):
    """Every finished job is reachable, once, in newest-first order, page by page."""
    monkeypatch.setattr(pwa.app.inbox, "RUNNING_FINISHED_PAGE", 5)
    order = []
    for index in range(7):
        order.append(_finished_job(pwa, "Historic job %d" % index)["job_id"])
        time.sleep(0.01)          # a distinct ending per job, so "newest first" is a fact
    seen, cursor, pages = [], "", 0
    while True:
        status, running, _ = _running_read(pwa, cursor=cursor)
        assert status == 200, running
        finished = running["finished"]
        page = [entry["job"]["job_id"] for entry in finished["jobs"]]
        assert len(page) <= 5
        seen.extend(page)
        pages += 1
        if not finished["more"]:
            assert finished["cursor"]
            cursor = finished["cursor"]
            break
        assert finished["cursor"] and finished["cursor"] != cursor
        cursor = finished["cursor"]
        assert pages < 10
    assert seen == list(reversed(order))
    assert len(set(seen)) == 7
    # The last page's own end is an empty page, not the beginning again.
    status, again, _ = _running_read(pwa, cursor=cursor)
    assert status == 200 and again["finished"]["jobs"] == []
    assert again["finished"]["more"] is False and again["finished"]["cursor"] == ""
    # A cursor is this endpoint's value, never a free-form string or a guess.
    for junk in ("1", "abc", "-1|job_0123456789abcdef", "1732123456789|job_0123456789ABCDEF",
                 "1732123456789|run_0123456789abcdef", "1|job_0123456789abcdef|"):
        status, body, _ = _running_read(pwa, cursor=junk)
        assert status == 400, junk
        assert body["error"] == "invalid_cursor" and body["field"] == "cursor"
    # Every credential that is not the operator's is refused, as the other reads are.
    assert _running_read(pwa, auth=None)[0] == 401
    assert _running_read(pwa, auth="Bearer " + READER)[0] == 401


def test_a_cut_active_set_says_how_many_active_jobs_there_are(monkeypatch, pwa):
    """A partial active list is declared: the page can say "showing 1 of 2 active"."""
    monkeypatch.setattr(pwa.app.inbox, "RUNNING_ACTIVE_MAX", 1)
    for index in range(2):
        minted = _mint(pwa, title="Live job %d" % index)
        _run(pwa, minted["token"], minted["job_id"])
    status, running, _ = _running_read(pwa)
    assert status == 200, running
    assert len(running["jobs"]) == 1
    assert running["active"] == {"jobs": 1, "total": 2, "limit": 1, "runs": 1,
                                 "truncated": True}


def test_each_run_keeps_its_own_milestones_and_a_replay_stores_nothing(pwa):
    """Two sibling runs interleaved: neither overwrites the other's milestone."""
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    parent = _run(pwa, token, job_id, title="Night shift")
    child = _run(pwa, token, job_id, parent_run_id=parent["run_id"], title="Fixer child")

    first = _event(pwa, token, parent["run_id"], "progress", "Parent: reading the diff")
    assert first["milestone"]["seq"] == 1 and first["milestone"]["duplicate"] is False
    assert first["milestone"]["text"] == "Parent: reading the diff"
    _event(pwa, token, child["run_id"], "progress", "Child: rewriting the receipt")
    _event(pwa, token, parent["run_id"], "progress", "Parent: the diff is read")
    _event(pwa, token, child["run_id"], "waiting", "Child: waiting for the operator")

    running = _running_read(pwa)[1]
    runs = {run["run_id"]: run for run in running["jobs"][0]["runs"]}
    # The job's single "latest progress" field still moves, for the clients that read it.
    assert running["jobs"][0]["job"]["progress"]["text"] == "Child: waiting for the operator"
    assert runs[parent["run_id"]]["milestone"]["text"] == "Parent: the diff is read"
    assert runs[parent["run_id"]]["milestones_total"] == 2
    assert runs[child["run_id"]]["milestone"]["text"] == "Child: waiting for the operator"
    assert runs[child["run_id"]]["milestones_total"] == 2

    # Each run's own record, in its own order, with its own sequence numbers.
    status, read, _ = _milestones(pwa, parent["run_id"])
    assert status == 200, read
    assert read["run_id"] == parent["run_id"] and read["last_seq"] == 2
    assert [(item["seq"], item["event"], item["text"]) for item in read["milestones"]] == [
        (1, "progress", "Parent: reading the diff"),
        (2, "progress", "Parent: the diff is read")]
    assert read["milestones"][0]["at"] > 0
    status, after, _ = _milestones(pwa, parent["run_id"], after=1)
    assert status == 200 and [item["seq"] for item in after["milestones"]] == [2]

    # A retried request stores nothing a second time: same event and text in seconds.
    replay = _event(pwa, token, parent["run_id"], "progress", "Parent: the diff is read")
    assert replay["milestone"]["duplicate"] is True
    assert replay["milestone"]["seq"] == 2
    assert _milestones(pwa, parent["run_id"])[1]["last_seq"] == 2
    # ...and a genuinely repeated step later is a new milestone, not a lost one.
    pwa.app.INBOX._now = lambda: time.time() + 60
    try:
        later = _event(pwa, token, parent["run_id"], "progress", "Parent: the diff is read")
    finally:
        pwa.app.INBOX._now = time.time
    assert later["milestone"]["duplicate"] is False and later["milestone"]["seq"] == 3

    # A client that sends its own idempotency key is deduped on that key.
    body = {"event": "progress", "text": "Child: one more step", "idempotency_key": "step-9"}
    path = "/api/inbox/runs/%s/events" % child["run_id"]
    first_key = _call(pwa, "POST", path, body, auth="Bearer " + token)[1]
    again_key = _call(pwa, "POST", path, body, auth="Bearer " + token)[1]
    assert first_key["milestone"]["duplicate"] is False
    assert again_key["milestone"]["duplicate"] is True
    assert again_key["milestone"]["seq"] == first_key["milestone"]["seq"]
    assert _milestones(pwa, child["run_id"])[1]["last_seq"] == 3


def test_a_run_keeps_the_newest_two_hundred_milestones(monkeypatch, pwa):
    """The cap is the only bound on the table, and it is applied on every write."""
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id)
    monkeypatch.setattr(pwa.app.inbox, "MILESTONES_KEPT", 3)
    for index in range(1, 6):
        _event(pwa, token, run["run_id"], "progress", "Step %d" % index)
    status, read, _ = _milestones(pwa, run["run_id"])
    assert status == 200
    assert [item["seq"] for item in read["milestones"]] == [3, 4, 5]
    assert read["last_seq"] == 5 and read["kept"] == 3
    assert _running_read(pwa)[1]["jobs"][0]["runs"][0]["milestones_total"] == 3


def test_the_milestone_route_is_the_owners_and_refuses_a_cursor_it_did_not_make(pwa):
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    run = _run(pwa, token, job_id)
    _event(pwa, token, run["run_id"], "progress", "Reading the diff")
    path = "/api/service-jobs/inbox/runs/%s/milestones" % run["run_id"]
    for kwargs in ({}, {"auth": "Bearer " + READER}, {"auth": "Bearer " + token}):
        assert _call(pwa, "GET", path, **kwargs)[0] == 401, kwargs
    for junk in ("all", "-1", "1.5"):
        status, body, _ = _call(pwa, "GET", path + "?after=" + junk, auth=HUMAN)
        assert status == 400 and body["error"] == "invalid_cursor", junk
    status, body, _ = _milestones(pwa, "run_0000000000000000")
    assert status == 404 and body["error"] == "no_such_run"
    # A run that published no event answers with no milestones, never an invented one.
    quiet = _run(pwa, token, job_id, title="Quiet one")
    status, empty, _ = _milestones(pwa, quiet["run_id"])
    assert status == 200 and empty["milestones"] == [] and empty["last_seq"] == 0
    # One cookie session reads it, as it reads the other operator routes.
    cookie = _cookie(pwa)
    assert _milestones(pwa, run["run_id"], cookie=cookie)[0] == 200
    assert _running_read(pwa, cookie=cookie)[0] == 200


def test_the_owner_can_pin_two_runs_and_a_third_replaces_the_oldest(monkeypatch, pwa):
    """Pins are stored server-side, so the phone and the desktop show the same two."""
    minted = _mint(pwa)
    token, job_id = minted["token"], minted["job_id"]
    runs = [_run(pwa, token, job_id, title="Run %d" % number) for number in range(3)]
    first, second, third = (run["run_id"] for run in runs)

    status, body, _ = _pin(pwa, first)
    assert status == 200, body
    assert body == {"run_id": first, "pinned": [first], "changed": True, "replaced": "",
                    "limit": 2}
    assert _pin(pwa, second)[1]["pinned"] == [first, second]
    # Pinning a run that is already pinned changes nothing and keeps its place.
    again = _pin(pwa, first)[1]
    assert again["changed"] is False and again["pinned"] == [first, second]
    # A third pin replaces the one pinned longest ago, and says which.
    status, body, _ = _pin(pwa, third)
    assert status == 200, body
    assert body["replaced"] == first and body["pinned"] == [second, third]
    assert body["changed"] is True

    running = _running_read(pwa)[1]
    assert running["pins"] == [second, third]
    assert [run["run_id"] for run in running["pinned"]] == [second, third]
    assert all(run["pinned"] is True for run in running["pinned"])
    assert running["pinned"][0]["job"]["job_id"] == job_id
    # A pinned run stays at the top whether it is active or finished.
    _event(pwa, token, third, "completed", "Done")
    pinned = _running_read(pwa)[1]["pinned"]
    assert [run["run_id"] for run in pinned] == [second, third]
    assert {run["run_id"]: run["state"] for run in pinned}[third] == "completed"

    # Unpinning takes it off, and unpinning one that is not pinned changes nothing.
    status, body, _ = _pin(pwa, second, "unpin")
    assert status == 200 and body["changed"] is True and body["pinned"] == [third]
    assert _pin(pwa, second, "unpin")[1]["changed"] is False

    # The pins are the operator's: no login or a run token is refused, and so is a bad run.
    assert _pin(pwa, third, auth=None)[0] == 401
    assert _pin(pwa, third, auth="Bearer " + token)[0] == 401
    status, body, _ = _pin(pwa, "run_0000000000000000")
    assert status == 404 and body["error"] == "no_such_run"
    assert _call(pwa, "POST", "/api/service-jobs/inbox/runs/run_zzzz/pin", None,
                 auth=HUMAN)[0] == 404

    # A second app on the same database sees the same pin: it is the record's, not a tab's.
    second_app = _App(monkeypatch, pwa.tmp, db=pwa.tmp / "data" / "inbox.sqlite3")
    try:
        assert _running_read(second_app)[1]["pins"] == [third]
    finally:
        second_app.stop()


def test_every_run_card_carries_one_distinct_state_word(monkeypatch, tmp_path):
    """starting, working, waiting for you, no contact since, completed, failed, cancelled."""
    pwa = _App(monkeypatch, tmp_path, stale="0.3")
    try:
        minted = _mint(pwa)
        token, job_id = minted["token"], minted["job_id"]
        starting = _run(pwa, token, job_id, title="Just registered")
        working = _run(pwa, token, job_id, title="Reading")
        _event(pwa, token, working["run_id"], "progress", "Reading the diff")
        waiting = _run(pwa, token, job_id, title="Asking")
        question = _ask(pwa, token, waiting["run_id"])
        _event(pwa, token, waiting["run_id"], "waiting", "Waiting on the operator")
        done = _run(pwa, token, job_id, title="Done")
        _event(pwa, token, done["run_id"], "completed", "Finished")
        failed = _run(pwa, token, job_id, title="Failed")
        _event(pwa, token, failed["run_id"], "failed", "Ran out of time")
        cancelled = _run(pwa, token, job_id, title="Cancelled")
        _event(pwa, token, cancelled["run_id"], "cancelled", "Stopped")
        silent = _run(pwa, token, job_id, title="Gone quiet")
        _event(pwa, token, silent["run_id"], "progress", "Then nothing")
        _activity(pwa, token, working["run_id"],
                  lines=[_step(1, "git log --oneline -5")],
                  stats={"elapsed_s": 42, "model": "gpt-6-astra", "effort": "high",
                         "budget_usd": 5.0, "minutes": 60})

        runs = {run["run_id"]: run
                for entry in _running_read(pwa)[1]["jobs"] for run in entry["runs"]}
        assert {run_id: run["phase"] for run_id, run in runs.items()} == {
            starting["run_id"]: "starting", working["run_id"]: "working",
            waiting["run_id"]: "waiting", done["run_id"]: "completed",
            failed["run_id"]: "failed", cancelled["run_id"]: "cancelled",
            silent["run_id"]: "working"}
        # The waiting run names the exact question under Needs you.
        assert runs[waiting["run_id"]]["question"] == {
            "request_id": question["request_id"], "blocking": True}
        assert runs[working["run_id"]]["question"] is None
        # The numbers the launcher published, for the limit and the model/effort line.
        assert runs[working["run_id"]]["stats"]["budget_usd"] == 5.0
        assert runs[working["run_id"]]["stats"]["effort"] == "high"
        # The newest live step, which the card shows in preference to a milestone.
        assert runs[working["run_id"]]["newest_step"]["text"] == "git log --oneline -5"
        assert runs[starting["run_id"]]["newest_step"] is None
        assert runs[starting["run_id"]]["milestone"] is None

        # No contact for longer than the staleness rule: a live run, shown as silent.
        time.sleep(0.4)
        runs = {run["run_id"]: run
                for entry in _running_read(pwa)[1]["jobs"] for run in entry["runs"]}
        assert runs[silent["run_id"]]["phase"] == "silent"
        assert runs[silent["run_id"]]["outcome_unknown"] is True
        assert runs[silent["run_id"]]["stale"] is True
        # A run that reported its own ending keeps that ending however long ago it was.
        for run, word in ((done, "completed"), (failed, "failed"), (cancelled, "cancelled")):
            assert runs[run["run_id"]]["phase"] == word
    finally:
        pwa.stop()


def test_a_version_two_database_gains_milestones_and_pins_and_loses_nothing(
        monkeypatch, tmp_path):
    """A version 2 database gains milestones and pins on the same file and keeps every row."""
    data = tmp_path / "data"
    data.mkdir()
    path = data / "inbox.sqlite3"
    module = _load("assistant_inbox_schema_two", "inbox.py")
    secret = "migrated-two-secret"
    now = time.time()
    with sqlite3.connect(str(path)) as conn:
        for target, statements in module.MIGRATIONS[:2]:      # exactly what version 2 made
            assert target in (1, 2)
            for statement in statements:
                conn.execute(statement)
        conn.execute("PRAGMA user_version = 2")
        conn.execute("INSERT INTO jobs (job_id, title, host, created) VALUES (?, ?, ?, ?)",
                     ("job_0000000000000002", "Night fixer", "host-d", now))
        conn.execute(
            "INSERT INTO run_tokens (token_id, job_id, secret_hash, created)"
            " VALUES (?, ?, ?, ?)",
            ("tok_0000000000000002", "job_0000000000000002",
             hashlib.sha256(secret.encode()).hexdigest(), now))
        conn.execute(
            "INSERT INTO runs (run_id, job_id, title, agent_kind, host, state,"
            " last_contact, state_at, created)"
            " VALUES (?, ?, ?, ?, ?, 'working', ?, ?, ?)",
            ("run_0000000000000002", "job_0000000000000002", "Night shift", "pi", "host-d",
             now, now, now))
        conn.execute("INSERT INTO activity (run_id, seq, at, kind, text) VALUES (?, 1, ?, ?, ?)",
                     ("run_0000000000000002", now, "command", "git log --oneline -5"))
        conn.execute("INSERT INTO activity_stats (run_id, stats, at) VALUES (?, ?, ?)",
                     ("run_0000000000000002", json.dumps({"elapsed_s": 42}), now))
        conn.commit()

    pwa = _App(monkeypatch, tmp_path, db=path)
    try:
        token = "tok_0000000000000002." + secret
        # The live view the file already held still reads, and the run is still live.
        assert _run_activity(pwa, "run_0000000000000002")[1]["lines"][0]["text"] == \
            "git log --oneline -5"
        status, running, _ = _running_read(pwa)
        assert status == 200
        card = running["jobs"][0]["runs"][0]
        assert card["newest_step"]["text"] == "git log --oneline -5"
        assert card["stats"] == {"elapsed_s": 42.0}
        assert card["milestone"] is None and card["milestones_total"] == 0
        # The new tables work on the migrated file.
        answer = _event(pwa, token, "run_0000000000000002", "progress", "Reading the diff")
        assert answer["milestone"]["seq"] == 1
        assert _pin(pwa, "run_0000000000000002")[0] == 200
        with sqlite3.connect(str(path)) as conn:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
            assert conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM activity").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM milestones").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM run_pins").fetchone()[0] == 1
            assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        pwa.stop()


def test_the_terminal_routes_are_the_owners_and_say_when_nothing_is_set_up(pwa, monkeypatch):
    """Terminals on the destination host: every route is behind the app's sign-in and refuses
    an anonymous request."""
    for method, path in (("GET", "/api/service-jobs/terminals"),
                         ("GET", "/api/service-jobs/terminals/host-b/tty/"),
                         ("GET", "/api/service-jobs/terminals/host-b/tty/ws"),
                         ("POST", "/api/service-jobs/terminals/host-b/sessions"),
                         ("POST", "/api/service-jobs/terminals/host-b/sessions/fixes/end"),
                         ("POST", "/api/service-jobs/terminals/host-b/sessions/fixes/keys")):
        status, body, _ = _call(pwa, method, path, body={} if method == "POST" else None)
        assert status == 401, (path, status, body)


def test_an_approval_whose_id_the_page_cannot_open_as_a_review_links_to_its_request(pwa):
    """The page opens `?service_job_plan=` only for 32 lowercase hex characters."""
    minted = _mint(pwa)
    run = _run(pwa, minted["token"], minted["job_id"], title="Night shift")
    asked = {provider: _ask(pwa, minted["token"], run["run_id"], kind="approval",
                            provider_request_id=provider, text="Pause the example source",
                            allowed_responses=["approve", "deny"])
             for provider in ("plan-2026-01", PLAN, PLAN.upper())}
    status, answer = _summary(pwa)
    assert status == 200, answer
    links = {item["request_id"]: item["link"] for item in answer["needs"]}
    base = links[asked[PLAN]["request_id"]].split("/?")[0]
    assert links[asked["plan-2026-01"]["request_id"]] == base + "/?inbox=" + asked["plan-2026-01"]["request_id"]
    assert links[asked[PLAN.upper()]["request_id"]] == base + "/?inbox=" + asked[PLAN.upper()]["request_id"]
    assert links[asked[PLAN]["request_id"]] == base + "/?service_job_plan=" + PLAN


def test_the_server_closes_in_order_with_chat_off(monkeypatch, tmp_path):
    """`main` used to raise NameError on the way out when Chat was not enabled."""
    (tmp_path / "admin.token").write_text(ADMIN + "\n", encoding="utf-8")
    app = _load_app(monkeypatch, tmp_path)
    assert app.CHAT_ENABLED is False and app.CHAT_ENGINE is None
    closed = []

    class Served:
        def __init__(self, address, handler):
            pass

        def serve_forever(self):
            return None                      # the serve loop returns: an orderly stop

        def server_close(self):
            closed.append(True)

    monkeypatch.setattr(app, "ThreadingHTTPServer", Served)
    app.main()
    assert closed == [True]


@pytest.mark.skipif(os.name != "posix", reason="file modes are a POSIX matter")
def test_the_push_key_file_is_private_whatever_the_umask(monkeypatch, tmp_path):
    (tmp_path / "admin.token").write_text(ADMIN + "\n", encoding="utf-8")
    (tmp_path / "data").mkdir()
    before = os.umask(0)
    try:
        app = _load_app(monkeypatch, tmp_path)
    finally:
        os.umask(before)
    key_file = tmp_path / "data" / "vapid.json"
    assert key_file.stat().st_mode & 0o777 == 0o600
    assert json.loads(key_file.read_text())["private"]
    with pytest.raises(FileExistsError):                 # never written into once it exists
        app._write_private(key_file, "{}")



def test_layout_notes_are_the_operators_to_add_remove_and_clear(monkeypatch, tmp_path):
    """The three layout-note routes sit behind the operator's sign-in like every setting."""
    monkeypatch.setenv("LO_CONSOLE_PREFERENCES_FILE", str(tmp_path / "data" / "settings.json"))
    pwa = _App(monkeypatch, tmp_path)
    try:
        base = "/api/service-jobs/settings/layout-notes"
        note = {"verdict": "too_big", "view": "needs", "what": "Approve [button]",
                "where": "main > button", "size": "361 x 52 px", "screen": "393 x 852 px, touch"}
        status, _, _ = _call(pwa, "POST", base, note)
        assert status == 401                                   # nobody signed in
        status, view, _ = _call(pwa, "POST", base, note, auth=HUMAN)
        assert status == 200 and [n["what"] for n in view["layout_notes"]] == ["Approve [button]"]
        status, refused, _ = _call(pwa, "POST", base, dict(note, verdict="enormous"), auth=HUMAN)
        assert status == 400 and refused["error"] == "invalid_verdict"
        _call(pwa, "POST", base, dict(note, verdict="hide"), auth=HUMAN)
        status, read, _ = _call(pwa, "GET", "/api/service-jobs/settings", auth=HUMAN)
        assert status == 200 and [n["verdict"] for n in read["layout_notes"]] == ["too_big", "hide"]
        first = read["layout_notes"][0]["id"]
        status, view, _ = _call(pwa, "POST", base + "/" + first, {"remove": True}, auth=HUMAN)
        assert status == 200 and [n["verdict"] for n in view["layout_notes"]] == ["hide"]
        status, _, _ = _call(pwa, "POST", base + "/" + first, {"remove": True}, auth=HUMAN)
        assert status == 404
        status, view, _ = _call(pwa, "POST", base, {"clear": True}, auth=HUMAN)
        assert status == 200 and view["layout_notes"] == []
    finally:
        pwa.stop()

