"""Tests for ``launcher.py``, the launcher the assistant runs on the console host.

The launcher is the one program the assistant may run on the console host to start a capped
headless Claude Code or Codex session. These tests drive the shipped file and never touch a real
agent:

  * every external call goes through a seam: the two agent binaries are looked for in
    ``~operator/.local/bin/claude`` and ``~operator/.npm-global/bin/codex`` and then on ``PATH``, and
    every absolute path the program uses has an environment override, so a fixture tree holds a
    fake ``claude``, ``codex``, ``git``, ``sudo``, ``timeout`` and inbox client;
  * the caps are refused above and below the operator's numbers (5 US dollars, 60 minutes);
  * an unknown repository, an empty prompt, an oversized prompt and a title with a control
    character are refused before anything is created;
  * the single-session lock refuses a second start while one is held, names the running session,
    and allows the next start after it is released;
  * ``--dry-run`` prints the exact command for each agent and creates nothing;
  * the Claude command carries ``--max-budget-usd`` with the validated number and never
    ``--dangerously-skip-permissions``, ``--setting-sources`` or ``--bare``, and prints a stream
    of JSON events (``--output-format stream-json --verbose``) so the watcher can follow it;
  * the Codex command carries the reasoning effort the assistant asked for, the approval-mode setting,
    the network setting and the day-long tool timeout, and ``--effort`` reaches the command, the
    dry run, the JSON line, the session record and ``status``; a Claude Code that documents no
    reasoning-effort flag refuses anything but ``high``;
  * one line of either agent's log becomes plain activity lines of the shared kinds: masked, one
    line, at most 400 characters, so a token-shaped command never appears in what is posted;
  * the activity feed's sequence, its batches of at most 50 lines, the lines it keeps when the app
    refuses, one logged line per failure streak, and a listener that refuses every post changes
    nothing about the session, its lock or its terminal event;
  * the shipped preamble is prepended, with the limits and the worktree in it;
  * the admin token's VALUE never reaches a command line, a log or the state, only its path;
  * ``status`` masks anything token-shaped;
  * the watcher publishes ``failed`` when a session dies without reporting an outcome;
  * one operator request starts one session: a duplicate start answers with the session that
    request already started (``reused``, exit 0), two simultaneous starts for one id make exactly
    one session, a third request while one runs is refused and is not recorded,
    ``--retry-request`` is allowed only for a start that never ran its process, the request id is
    in the ``start`` answer, ``status`` and ``list``, and ``--dry-run`` records nothing.

The lifecycle cases (a real start, the supervisor, ``stop``) need ``timeout``, a process group and
``flock`` handed to a child by file descriptor; they skip on Windows with that reason, and the
Linux CI runner runs them.
"""
from __future__ import annotations

import argparse
import contextlib
import getpass
import http.server
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import threading
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO / "local_observe" / "console" / "launcher.py"
PREAMBLE = REPO / "local_observe" / "console" / "launcher_preamble.md"
CLIENT = REPO / "local_observe" / "console" / "worker_client.py"

NEEDS_POSIX = ("the session supervisor starts `timeout` in its own process group and hands the "
               "single-session lock to a child by file descriptor; Windows has neither, and the "
               "Linux CI runner runs this case")
needs_posix = pytest.mark.skipif(os.name != "posix", reason=NEEDS_POSIX)

#: Fixture credentials, built by joining pieces so no scanner reads them as a live token, and
#: token-shaped (32+ characters with no hyphen) because that is what the masking rule has to catch.
ADMIN_TOKEN = "0123456789ab" + "cdef01234567" + "89abcdef0123"       # gitleaks:allow
RUN_TOKEN = "fedcba987654" + "3210fedcba98" + "76543210fedc"       # gitleaks:allow
GIT_TOKEN = "a1b2c3d4e5f6" + "a1b2c3d4e5f6" + "a1b2c3d4e5f6"       # gitleaks:allow


def load_module():
    spec = importlib.util.spec_from_file_location("console_launcher", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


launcher = load_module()


# ── the fixture tree ────────────────────────────────────────────────────────────────────────

FAKE_CLIENT = r'''#!/usr/bin/env python3
"""The real client's argv shape and JSON answers, and nothing on a wire."""
import json, os, sys

args = sys.argv[1:]
log = os.environ["FAKE_INBOX_LOG"]
with open(log, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(args) + "\n")

# The app can be made unreachable by creating this file: the watcher then meets a refused
# connection at the moment its session ends, which is what the durable outbox exists for.
fail_marker = os.environ.get("FAKE_INBOX_FAIL_FILE")
if fail_marker and os.path.exists(fail_marker):
    print("error: the inbox could not be reached (connection refused)", file=sys.stderr)
    raise SystemExit(1)

def option(name, default=""):
    if name in args:
        at = args.index(name)
        if at + 1 < len(args):
            return args[at + 1]
    return default

state_path = option("--state-file")
token_path = option("--token-file")
state = {}
if state_path and os.path.exists(state_path):
    state = json.load(open(state_path, encoding="utf-8"))

def save():
    if state_path:
        json.dump(state, open(state_path, "w", encoding="utf-8"))

def emit(payload):
    print(json.dumps(payload, sort_keys=True))

def delivered(payload):
    """Record what the app really accepted, separately from what was merely attempted."""
    ok = os.environ.get("FAKE_INBOX_OK")
    if ok:
        with open(ok, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(args) + "\n")

if "register-job" in args:
    admin = option("--admin-token-file")
    value = open(admin, encoding="utf-8").read().strip() if admin and os.path.exists(admin) else ""
    if not value:
        print("error: no admin token", file=sys.stderr)
        raise SystemExit(3)
    out = option("--token-out")
    with open(out, "w", encoding="utf-8") as handle:
        handle.write(os.environ.get("FAKE_RUN_TOKEN", "run-fixture") + "\n")
    state.update({"job_id": "job_fixture0001", "run_id": None, "terminal": False, "requests": []})
    save()
    emit({"job_id": "job_fixture0001", "token_id": "tok_fixture0001", "token_file": out})
    delivered({})
elif "register-run" in args:
    state["run_id"] = "run_fixture0001"
    save()
    emit({"run": {"run_id": "run_fixture0001", "state": "working", "agent_kind": "any"}, "created": True})
    delivered({})
elif "progress" in args:
    event = option("--event", "progress")
    if event in ("completed", "failed", "cancelled"):
        if state.get("terminal"):
            print("error: this run already published a terminal event (run_finished)", file=sys.stderr)
            raise SystemExit(1)
        state["terminal"] = True
        save()
        delivered({"event": event})
    emit({"run": {"run_id": state.get("run_id"), "state": event}, "job": {}})
else:
    print("error: unknown command", file=sys.stderr)
    raise SystemExit(3)
'''

FAKE_GIT = r'''#!/usr/bin/env python3
import json, os, sys

args = sys.argv[1:]
with open(os.environ["FAKE_GIT_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(args) + "\n")

# A named git invocation can be made to fail: "worktree add", "fetch", and so on.
fail = os.environ.get("FAKE_GIT_FAIL", "")
if fail and all(word in args for word in fail.split()):
    print("error: the requested git step was refused", file=sys.stderr)
    raise SystemExit(1)

if "branch" in args and "--list" in args:
    # The branches the repository already holds, one per line, like `git branch --list`.
    for name in os.environ.get("FAKE_GIT_BRANCHES", "").splitlines():
        if name.strip():
            print(name.strip())
    raise SystemExit(0)

if "worktree" in args and "add" in args:
    at = args.index("add")
    os.makedirs(args[at + 3], exist_ok=True)
raise SystemExit(0)
'''

FAKE_TIMEOUT = r'''#!/usr/bin/env python3
import os, sys

rest = sys.argv[2:]
os.execv(rest[0], rest)
'''

FAKE_SUDO = '''#!/bin/sh
while [ "$1" = "-u" ]; do shift 2; done
[ "$1" = "-H" ] && shift
[ "$1" = "--" ] && shift
exec "$@"
'''

FAKE_AGENT = r'''#!/usr/bin/env python3
import json, os, sys, time

args = sys.argv[1:]
if "--help" in args:
    # Claude Code's own help shape, so the launcher can read the effort flag out of it.
    print("Usage: claude [options] [prompt]")
    print("  --output-format <format>              Output format (text, json, stream-json)")
    if os.environ.get("FAKE_AGENT_EFFORT_HELP", "1") == "1":
        print("  --effort <level>                      Effort level for the current session")
        print("                                        (low, medium, high, xhigh, max)")
    raise SystemExit(0)
prompt = sys.stdin.read()
with open(os.environ["FAKE_AGENT_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(args) + "\n")
with open(os.environ["FAKE_AGENT_PROMPT"], "w", encoding="utf-8") as handle:
    handle.write(prompt)
stream = os.environ.get("FAKE_AGENT_STREAM_FILE")
if stream:
    with open(stream, encoding="utf-8") as handle:
        for line in handle.read().splitlines():
            print(line, flush=True)
sleep = float(os.environ.get("FAKE_AGENT_SLEEP") or 0)
if sleep:
    time.sleep(sleep)
if os.environ.get("FAKE_AGENT_RESULT") and any("json" in arg for arg in args):
    print(json.dumps({"type": "result", "total_cost_usd": 0.42, "num_turns": 3,
                      "is_error": False, "subtype": "success", "duration_ms": 1200}))
raise SystemExit(int(os.environ.get("FAKE_AGENT_EXIT", "0")))
'''


class Fixture:
    """One isolated home, config, state tree, lock, prompt and a PATH full of fakes."""

    def __init__(self, tmp_path: pathlib.Path) -> None:
        self.root = tmp_path
        self.home = tmp_path / "home"
        self.repo = self.home / "git" / "project"
        (self.repo / ".git").mkdir(parents=True)
        (self.home / "git" / "work").mkdir(parents=True)
        self.config = tmp_path / "etc"
        self.config.mkdir()
        self.state = tmp_path / "state"
        self.state.mkdir()
        self.lock = tmp_path / "console-launcher.lock"
        self.prompt = tmp_path / "task.md"
        self.prompt.write_text("Add the drift row for host-b.\n", encoding="utf-8")
        self.repos = self.config / "repos.json"
        self.repos.write_text(json.dumps({"project": str(self.repo)}), encoding="utf-8")
        # The installation file: who sessions are on the forge. The account, its home and the
        # console address come from the environment below, which wins over this file.
        (self.config / "launcher.json").write_text(json.dumps({"identities": {
            "claude": {"login": "claude-agent", "email": "claude-agent@console.example",
                       "token_file": ".claude/claude-agent.pat"},
            "codex": {"login": "codex-agent", "email": "codex-agent@console.example",
                      "token_file": ".codex/codex-agent.pat"}}}), encoding="utf-8")
        self.admin = self.config / "inbox-admin.token"
        self.admin.write_text(ADMIN_TOKEN + "\n", encoding="utf-8")
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        self.client = tmp_path / "fake-inbox-client.py"
        self.client.write_text(FAKE_CLIENT, encoding="utf-8")
        self.inbox_mcp = tmp_path / "fake-inbox-mcp.py"
        self.inbox_mcp.write_text("# the adapter is not started by these tests\n", encoding="utf-8")
        self.inbox_log = tmp_path / "inbox-calls.jsonl"
        self.git_log = tmp_path / "git-calls.jsonl"
        self.agent_log = tmp_path / "agent-calls.jsonl"
        self.agent_prompt = tmp_path / "agent-prompt.txt"
        self._write_programs()

    def _write_programs(self) -> None:
        (self.bin / "git").write_text(FAKE_GIT, encoding="utf-8")
        (self.bin / "timeout").write_text(FAKE_TIMEOUT, encoding="utf-8")
        (self.bin / "sudo").write_text(FAKE_SUDO, encoding="utf-8")
        for name in ("git", "timeout", "sudo"):
            os.chmod(self.bin / name, 0o755)
        claude = self.home / ".local" / "bin" / "claude"
        claude.parent.mkdir(parents=True)
        claude.write_text(FAKE_AGENT, encoding="utf-8")
        codex = self.home / ".npm-global" / "bin" / "codex"
        codex.parent.mkdir(parents=True)
        codex.write_text(FAKE_AGENT, encoding="utf-8")
        for program in (claude, codex):
            os.chmod(program, 0o755)

    def env(self, **extra: str) -> dict:
        env = dict(os.environ)
        env.update({
            "PATH": str(self.bin) + os.pathsep + os.environ.get("PATH", ""),
            "LO_CONSOLE_LAUNCHER_CONFIG_DIR": str(self.config),
            "LO_CONSOLE_LAUNCHER_STATE_DIR": str(self.state),
            "LO_CONSOLE_LAUNCHER_LOCK": str(self.lock),
            "LO_CONSOLE_LAUNCHER_HOME": str(self.home),
            # A plain-http address that is not this machine: an activity post is refused before a
            # socket is opened, so no test resolves a name or reaches the network. The activity
            # cases pass their own loopback listener where they need one.
            "LO_CONSOLE_LAUNCHER_BASE": "http://harness.invalid",
            "LO_CONSOLE_LAUNCHER_PREAMBLE": str(PREAMBLE),
            "LO_CONSOLE_LAUNCHER_INBOX_CLIENT": str(self.client),
            "LO_CONSOLE_LAUNCHER_INBOX_MCP": str(self.inbox_mcp),
            "LO_CONSOLE_LAUNCHER_PYTHON": sys.executable,
            "LO_CONSOLE_LAUNCHER_OWNER": getpass.getuser(),
            "FAKE_INBOX_LOG": str(self.inbox_log),
            "FAKE_GIT_LOG": str(self.git_log),
            "FAKE_AGENT_LOG": str(self.agent_log),
            "FAKE_AGENT_PROMPT": str(self.agent_prompt),
            "FAKE_RUN_TOKEN": RUN_TOKEN,
        })
        env.update(extra)
        return env

    # ── running the launcher ────────────────────────────────────────────────────────────────
    def run(self, *args: str, **extra: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-X", "utf8", str(SCRIPT), *args],
                              capture_output=True, text=True, env=self.env(**extra),
                              timeout=120)

    def start(self, *args: str, agent: str = "claude", **extra: str) -> subprocess.CompletedProcess:
        return self.run("start", "--agent", agent, "--title", "Fixture title",
                        "--prompt-file", str(self.prompt), "--repo", "project", *args, **extra)

    def dry_run(self, agent: str = "claude", *args: str,
                **extra: str) -> subprocess.CompletedProcess:
        return self.start("--dry-run", *args, agent=agent, **extra)

    def sessions(self) -> list:
        """The session directories: a session's own `-session` directory is not one, and neither
        is the launcher's index of operator request ids."""
        return sorted(p for p in self.state.iterdir()
                      if p.is_dir() and not p.name.endswith("-session")
                      and p.name != launcher.REQUESTS_SUBDIR)

    def own_dir(self, session_id: str) -> pathlib.Path:
        """The directory the session's own user owns, beside the supervisor's."""
        return self.state / (session_id + "-session")

    def calls(self, path: pathlib.Path) -> list:
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip()]

    def terminal_events(self, want: str = "", timeout: float = 30.0) -> list:
        """The terminal events the watcher has published, once `want` (or any) has arrived.

        The watcher writes `finished_at` into the session record FIRST and publishes the outcome
        after it (local_observe/console/launcher.py, the end of `watch`), so a test that reads the
        inbox log the moment the record shows the finish sees an empty list on a slow run. That
        was 1 run in 40 in CI's image. Waiting for the event is the
        assertion: if it never comes, the list returned is what there was, and the caller's
        comparison says so.
        """
        def published() -> list:
            return [call[call.index("--event") + 1] for call in self.calls(self.inbox_log)
                    if "progress" in call and terminal(call)]
        wait_for(lambda: (want in published()) if want else bool(published()), timeout=timeout)
        return published()

    def session(self, session_id: str = "") -> dict:
        found = self.sessions()
        assert found, "no session directory was created"
        wanted = next((p for p in found if p.name == session_id), found[0])
        return json.loads((wanted / "session.json").read_text(encoding="utf-8"))


@pytest.fixture()
def fixture(tmp_path):
    return Fixture(tmp_path)


def json_line(done: subprocess.CompletedProcess) -> dict:
    """The last JSON line the launcher printed on stdout."""
    for line in reversed(done.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            return json.loads(line)
    raise AssertionError(f"no JSON line on stdout: {done.stdout!r} {done.stderr!r}")


def wait_for(predicate, *, timeout: float = 25.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.1)
    return False


# ── the operator's limits ──────────────────────────────────────────────────────────────────

class TestLimitsRefused:
    def test_a_budget_above_the_cap_is_refused(self, fixture):
        done = fixture.start("--budget-usd", "5.01")
        assert done.returncode == 2
        assert "above the limit of 5" in done.stderr
        assert fixture.sessions() == []

    def test_a_budget_below_the_minimum_is_refused(self, fixture):
        done = fixture.start("--budget-usd", "0.01")
        assert done.returncode == 2
        assert "below the minimum" in done.stderr
        assert fixture.sessions() == []

    def test_a_wall_clock_above_the_cap_is_refused(self, fixture):
        done = fixture.start("--minutes", "61")
        assert done.returncode == 2
        assert "above the limit of 60" in done.stderr
        assert fixture.sessions() == []

    def test_a_wall_clock_below_the_minimum_is_refused(self, fixture):
        done = fixture.start("--minutes", "4")
        assert done.returncode == 2
        assert "below the minimum" in done.stderr
        assert fixture.sessions() == []

    def test_a_budget_that_is_not_a_number_is_refused(self, fixture):
        done = fixture.start("--budget-usd", "lots")
        assert done.returncode == 2
        assert "must be a number" in done.stderr

    def test_an_unknown_repository_is_refused_and_the_allowed_one_is_named(self, fixture):
        done = fixture.run("start", "--agent", "claude", "--title", "Fixture title",
                           "--prompt-file", str(fixture.prompt), "--repo", "kv-secrets",
                           "--dry-run")
        assert done.returncode == 2
        assert "not an allowed repository" in done.stderr
        assert "project" in done.stderr
        assert fixture.sessions() == []

    def test_an_empty_prompt_is_refused(self, fixture):
        fixture.prompt.write_text("   \n\n", encoding="utf-8")
        done = fixture.dry_run()
        assert done.returncode == 2
        assert "prompt file is empty" in done.stderr

    def test_an_oversized_prompt_is_refused(self, fixture):
        fixture.prompt.write_text("x" * 32001, encoding="utf-8")
        done = fixture.dry_run()
        assert done.returncode == 2
        assert "32001 characters" in done.stderr
        assert "limit is 32000" in done.stderr

    def test_a_title_with_a_control_character_is_refused(self, fixture):
        done = fixture.run("start", "--agent", "claude", "--title", "two\nlines",
                           "--prompt-file", str(fixture.prompt), "--repo", "project",
                           "--dry-run")
        assert done.returncode == 2
        assert "control character" in done.stderr

    def test_no_allowed_repositories_file_is_refused(self, fixture):
        fixture.repos.unlink()
        done = fixture.dry_run()
        assert done.returncode == 2
        assert "repos.json does not exist" in done.stderr


# ── dry run ─────────────────────────────────────────────────────────────────────────────────

class TestDryRun:
    def test_dry_run_prints_the_command_for_each_agent_and_starts_nothing(self, fixture):
        for agent in ("claude", "codex"):
            done = fixture.dry_run(agent)
            assert done.returncode == 0, done.stderr
            assert "dry run: nothing was created" in done.stdout
            payload = json_line(done)
            assert payload["dry_run"] is True
            assert payload["agent"] == agent
            assert payload["minutes"] == 60
            assert payload["worktree"].endswith(payload["id"])
            assert payload["command"][0]  # the exact argv, not a summary
            assert "state" not in payload  # nothing was started, so nothing has a state
        assert fixture.sessions() == []                       # no state directory
        assert list((fixture.home / "git" / "work").iterdir()) == []   # no worktree
        assert fixture.calls(fixture.git_log) == []           # git was never run
        assert fixture.calls(fixture.inbox_log) == []         # the inbox was never called
        assert fixture.calls(fixture.agent_log) == []         # no agent ran

    def test_the_claude_command_carries_the_validated_cap_and_no_bypass(self, fixture):
        default = json_line(fixture.dry_run("claude"))["command"]
        assert "--max-budget-usd" in default
        assert default[default.index("--max-budget-usd") + 1] == "5.00"
        lowered = json_line(fixture.dry_run("claude", "--budget-usd", "2.5"))["command"]
        assert lowered[lowered.index("--max-budget-usd") + 1] == "2.50"
        for flag in ("--dangerously-skip-permissions", "--allow-dangerously-skip-permissions",
                     "--setting-sources", "--bare"):
            assert flag not in default, f"{flag} must never be passed"
        assert "-p" in default
        assert default[default.index("--output-format") + 1] == "stream-json"
        assert "--verbose" in default
        assert default[default.index("--permission-mode") + 1] == "acceptEdits"
        tools = default[default.index("--allowedTools") + 1:]
        for tool in ("Bash", "Edit", "Write", "Read", "Glob", "Grep",
                     "mcp__console-inbox__ask_owner", "mcp__console-inbox__report_progress"):
            assert tool in tools
        assert default[default.index("--mcp-config") + 1].endswith("mcp-config.json")
        assert "MCP_TOOL_TIMEOUT=86400000" in default      # a question may wait a day

    def test_the_codex_command_carries_effort_approval_and_network(self, fixture):
        command = json_line(fixture.dry_run("codex"))["command"]
        settings = [command[at + 1] for at, item in enumerate(command) if item == "-c"]
        assert 'model_reasoning_effort="high"' in settings
        assert 'approval_policy="never"' in settings
        assert "sandbox_workspace_write.network_access=true" in settings
        assert "mcp_servers.console_inbox.tool_timeout_sec=86400" in settings
        assert 'mcp_servers.console_inbox.default_tools_approval_mode="approve"' in settings
        adaptive = next(item for item in settings if item.startswith("mcp_servers.console_inbox.env="))
        assert 'LO_CONSOLE_WORKER_AGENT_KIND = "codex"' in adaptive      # a TOML inline table
        assert "--sandbox" in command
        assert command[command.index("--sandbox") + 1] == "workspace-write"
        # A commit in a linked worktree writes outside it: its own git directory and the shared
        # objects, refs and logs. They are writable so that a commit can be made from the
        # worktree; without them the sandbox allows the files to be written and never the commit.
        # The repository's config and hooks are NOT given.
        roots = json.loads(next(item for item in settings if item.startswith(
            "sandbox_workspace_write.writable_roots=")).split("=", 1)[1])
        worktree = command[command.index("-C") + 1]
        name = os.path.basename(worktree)
        assert len(roots) == 4
        assert roots[0].replace("\\", "/").endswith("/.git/worktrees/" + name)
        assert [os.path.basename(root) for root in roots[1:]] == ["objects", "refs", "logs"]
        assert not any(os.path.basename(root) in ("hooks", "config", ".git") for root in roots)
        # Codex passes only core variables to its commands, so the identity is given through
        # Codex's own environment table (git reports "Author identity unknown" otherwise).
        assert 'shell_environment_policy.set.GIT_AUTHOR_NAME="codex-agent"' in settings
        assert 'shell_environment_policy.set.GIT_COMMITTER_EMAIL="codex-agent@console.example"' \
            in settings
        assert 'shell_environment_policy.set.GIT_TERMINAL_PROMPT="0"' in settings
        assert command[-1] == "-"                          # the prompt arrives on stdin
        assert command[command.index("-C") + 1].endswith("Z")
        assert "session-codex" in command[command.index("-C") + 1]

    def test_a_model_is_passed_to_the_agent_it_was_given_for(self, fixture):
        claude = json_line(fixture.dry_run("claude", "--model", "opus"))["command"]
        assert claude[claude.index("--model") + 1] == "opus"
        codex = json_line(fixture.dry_run("codex", "--model", "gpt-5-codex"))["command"]
        assert codex[codex.index("-m") + 1] == "gpt-5-codex"

    def test_a_codex_session_says_the_budget_is_policy_only(self, fixture):
        payload = json_line(fixture.dry_run("codex"))
        assert payload["budget_usd"] == 5.0
        assert payload["budget_enforced"] is False      # Codex has no spending cap of its own
        assert "policy only" in fixture.dry_run("codex").stdout
        assert json_line(fixture.dry_run("claude"))["budget_enforced"] is True


class TestRootShape:
    """On the console host the launcher runs as root: the session has to run as the operator, not
    as root."""

    def test_as_root_the_session_runs_as_the_owner(self, fixture, monkeypatch):
        for key, value in fixture.env().items():
            if key.startswith("LO_CONSOLE_LAUNCHER_"):
                monkeypatch.setenv(key, value)
        monkeypatch.setattr(launcher, "running_as_root", lambda: True)
        monkeypatch.setattr(launcher, "program", lambda name, **kwargs: name)
        argv = launcher.as_owner(["whoami"], paths=launcher.Paths())
        assert argv == ["sudo", "-u", getpass.getuser(), "-H", "--", "whoami"]

    def test_as_a_normal_user_the_command_is_not_wrapped(self, fixture, monkeypatch):
        # Pinned, not read from the process: CI's job container runs these tests as root.
        monkeypatch.setattr(launcher, "running_as_root", lambda: False)
        assert launcher.as_owner(["whoami"], paths=launcher.Paths()) == ["whoami"]


class TestSessionId:
    """The id names a worktree and a state directory, so it may not be one that already exists."""

    def test_a_second_start_in_the_same_second_takes_a_suffix(self, fixture, monkeypatch):
        for key, value in fixture.env().items():
            if key.startswith("LO_CONSOLE_LAUNCHER_"):
                monkeypatch.setenv(key, value)
        when = launcher.datetime(2026, 11, 20, 12, 0, 0, tzinfo=launcher.timezone.utc)
        monkeypatch.setattr(launcher, "utc_now", lambda: when)
        (fixture.state / "session-claude-20261120T120000Z").mkdir()
        args = argparse.Namespace(agent="claude", title="Fixture title",
                                  prompt_file=str(fixture.prompt), repo="project",
                                  budget_usd="5", minutes="60", model="")
        plan = launcher.validate(launcher.Paths(), args)
        assert plan["id"] == "session-claude-20261120T120000Z-2"
        assert plan["branch"] == "claude-agent/session-claude-20261120T120000Z-2"
        assert plan["worktree"].endswith("session-claude-20261120T120000Z-2")


# ── the preamble ───────────────────────────────────────────────────────────────────────────
class TestPreamble:
    def _plan(self, fixture):
        paths = launcher.Paths()
        args = argparse.Namespace(agent="claude", title="Fixture title",
                                  prompt_file=str(fixture.prompt), repo="project",
                                  budget_usd="5", minutes="60", model="")
        return launcher.validate(paths, args)

    def test_the_preamble_is_prepended_and_carries_the_limits(self, fixture, monkeypatch):
        for key, value in fixture.env().items():
            if key.startswith("LO_CONSOLE_LAUNCHER_") or key.startswith("FAKE_"):
                monkeypatch.setenv(key, value)
        plan = self._plan(fixture)
        prompt = plan["prompt"]
        assert prompt.startswith("# You were started from the console, at the operator's request")
        assert "the operator asked in Chat" in prompt
        assert "60 minutes of wall clock" in prompt
        assert "5.00 US dollars" in prompt
        assert plan["worktree"] in prompt
        assert plan["branch"] in prompt
        assert "[[[" not in prompt
        assert prompt.rstrip().endswith("Add the drift row for host-b.")
        assert prompt.index("report_progress") < prompt.index("Add the drift row")

    def test_an_unknown_placeholder_is_refused(self, fixture, monkeypatch, tmp_path):
        for key, value in fixture.env().items():
            if key.startswith("LO_CONSOLE_LAUNCHER_"):
                monkeypatch.setenv(key, value)
        broken = tmp_path / "broken-preamble.md"
        broken.write_text("Limits: {{budget_usd}} dollars, {{not_a_placeholder}}.\n",
                          encoding="utf-8")
        monkeypatch.setenv("LO_CONSOLE_LAUNCHER_PREAMBLE", str(broken))
        with pytest.raises(launcher.Refused) as refused:
            self._plan(fixture)
        assert "not_a_placeholder" in str(refused.value)


# ── one session at a time ──────────────────────────────────────────────────────────────────

class TestSingleSession:
    def test_a_second_session_is_refused_while_the_lock_is_held(self, fixture):
        held = launcher.Lock(str(fixture.lock)).acquire()
        try:
            held.announce({"id": "session-claude-20261120T120000Z",
                           "started_at": "2026-11-20T12:00:00Z", "agent": "claude"})
            done = fixture.dry_run()
            assert done.returncode == 3
            assert "another session is already running" in done.stderr
            if os.name == "posix":
                # Linux flock leaves the file readable, so the refusal names the session. A
                # Windows byte-range lock makes the file unreadable to a second process, which
                # is why the production host is Linux and this assertion is the POSIX one.
                assert "session-claude-20261120T120000Z" in done.stderr
        finally:
            held.release()
        again = fixture.dry_run()
        assert again.returncode == 0, again.stderr
        assert json_line(again)["dry_run"] is True


# ── the inbox, and what may never be printed ───────────────────────────────────────────────

class TestInboxSecrets:
    def test_the_admin_token_value_never_reaches_a_command_or_a_file(self, fixture, monkeypatch):
        for key, value in fixture.env().items():
            if key.startswith("LO_CONSOLE_LAUNCHER_") or key.startswith("FAKE_"):
                monkeypatch.setenv(key, value)
        paths = launcher.Paths()
        plan = launcher.validate(paths, argparse.Namespace(
            agent="claude", title="Fixture title", prompt_file=str(fixture.prompt),
            repo="project", budget_usd="5", minutes="60", model=""))
        launcher.prepare_state(paths, plan)
        inbox = launcher.register_job(paths, plan)
        assert inbox["job_id"] == "job_fixture0001"
        assert inbox["run_id"] == "run_fixture0001"
        calls = fixture.calls(fixture.inbox_log)
        assert [next((name for name in ("register-job", "register-run", "progress")
                      if name in call), "?") for call in calls] == ["register-job", "register-run"]
        # The token FILE was minted by the fake client, and only its path is ever passed on.
        token_file = pathlib.Path(plan["token_file"])
        assert token_file.read_text(encoding="utf-8").strip() == RUN_TOKEN
        seen = json.dumps(calls)
        assert ADMIN_TOKEN not in seen
        assert RUN_TOKEN not in seen
        assert str(fixture.admin) in calls[0]       # the path is what a command carries
        for path in (plan["state_file"], plan["prompt_file"]):
            text = pathlib.Path(path).read_text(encoding="utf-8")
            assert ADMIN_TOKEN not in text
            assert RUN_TOKEN not in text

    def test_a_silent_death_is_published_as_failed(self, fixture, monkeypatch):
        for key, value in fixture.env().items():
            if key.startswith("LO_CONSOLE_LAUNCHER_") or key.startswith("FAKE_"):
                monkeypatch.setenv(key, value)
        paths = launcher.Paths()
        plan = launcher.validate(paths, argparse.Namespace(
            agent="claude", title="Fixture title", prompt_file=str(fixture.prompt),
            repo="project", budget_usd="5", minutes="60", model=""))
        launcher.prepare_state(paths, plan)
        launcher.register_job(paths, plan)
        assert launcher.terminal_event(0, False) == "completed"
        assert launcher.terminal_event(3, False) == "failed"
        assert launcher.terminal_event(124, False) == "failed"
        assert launcher.terminal_event(0, True) == "cancelled"
        published = launcher.publish(paths, plan, launcher.terminal_event(3, False),
                                     "The session ended with exit code 3.")
        assert published["published"] is True
        events = [call[call.index("--event") + 1] for call in fixture.calls(fixture.inbox_log)
                  if "progress" in call and terminal(call)]
        assert events == ["failed"]
        # A session that published its own terminal event keeps it: the app refuses a second one.
        again = launcher.publish(paths, plan, "completed", "The session ended normally.")
        assert again["published"] is False
        assert again.get("already") is True
        events = [call[call.index("--event") + 1] for call in fixture.calls(fixture.inbox_log)
                  if "progress" in call and terminal(call)]
        assert events == ["failed", "completed"]


# ── git credentials and status ─────────────────────────────────────────────────────────────

class TestGitCredential:
    """A session pushes as its own agent identity, with that agent's token; nothing invents or
    prints one."""

    def _token_file(self, fixture) -> pathlib.Path:
        path = fixture.home / ".claude" / "claude-agent.pat"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(GIT_TOKEN + "\n", encoding="utf-8")
        return path

    def test_with_no_credential_the_session_is_told_so_and_prompts_nothing(self, fixture):
        payload = json_line(fixture.dry_run())
        assert payload["git_credential"] == "absent"
        assert "git credential: absent" in fixture.dry_run().stdout
        command = payload["command"]
        assert not any(item.startswith("GIT_CONFIG_KEY_0=") for item in command)
        assert "GIT_TERMINAL_PROMPT=0" in command       # a push fails instead of hanging
        assert "GIT_AUTHOR_NAME=claude-agent" in command
        assert "GIT_AUTHOR_EMAIL=claude-agent@console.example" in command
        assert "GIT_COMMITTER_NAME=claude-agent" in command
        assert "GIT_COMMITTER_EMAIL=claude-agent@console.example" in command
        assert not any("operator" in item for item in command if item.startswith("GIT_"))

    def test_a_codex_session_is_codex_agent_with_its_own_token_file(self, fixture):
        path = fixture.home / ".codex" / "codex-agent.pat"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(GIT_TOKEN + "\n", encoding="utf-8")
        payload = json_line(fixture.dry_run("codex"))
        command = payload["command"]
        assert payload["git_credential"] == "present"
        assert payload["branch"].startswith("codex-agent/session-codex-")
        assert "GIT_AUTHOR_NAME=codex-agent" in command
        assert "GIT_COMMITTER_EMAIL=codex-agent@console.example" in command
        helper = next(item for item in command if item.startswith("GIT_CONFIG_VALUE_0="))
        assert helper.count("username=codex-agent") == 1
        # Claude Code's token is a different file: a Codex session never borrows it.
        assert json_line(fixture.dry_run("claude"))["git_credential"] == "absent"

    def test_a_present_credential_becomes_a_helper_over_a_file(self, fixture):
        self._token_file(fixture)
        done = fixture.dry_run()
        payload = json_line(done)
        assert payload["git_credential"] == "present"
        helper = next(item for item in payload["command"]
                      if item.startswith("GIT_CONFIG_VALUE_0="))
        assert helper.count("username=claude-agent") == 1
        copied = str(fixture.own_dir(payload["id"]) / "git-credentials")
        assert copied in helper                       # the copy inside the session's own dir
        assert GIT_TOKEN not in done.stdout
        assert GIT_TOKEN not in done.stderr
        assert GIT_TOKEN not in helper


class TestStatus:
    def _write(self, fixture, **fields) -> str:
        session_id = fields.pop("id", "session-claude-20261120T120000Z")
        directory = fixture.state / session_id
        directory.mkdir(parents=True, exist_ok=True)
        record = {
            "id": session_id, "agent": "claude", "title": "Fixture title",
            "repo": "project", "worktree": str(fixture.home / "git" / "work" / session_id),
            "branch": f"claude-agent/{session_id}", "started_at": "2026-11-20T12:00:00Z",
            "minutes": 60, "budget_usd": 5.0, "budget_enforced": True,
            "log": str(directory / "session.log"), "job_id": "job_fixture0001",
        }
        record.update(fields)
        (directory / "session.json").write_text(json.dumps(record), encoding="utf-8")
        return session_id

    def test_status_masks_token_shaped_strings(self, fixture):
        session_id = self._write(fixture, exit_code=0, finished_at="2026-11-20T12:10:00Z")
        commit = "0123456789ab" + "cdef01234567" + "89abcdef0123" + "4567"   # gitleaks:allow
        log = fixture.state / session_id / "session.log"
        log.write_text(
            "starting\n"
            "pushing with " + ADMIN_TOKEN + "\n"
            "header: Bearer " + RUN_TOKEN + "\n"
            "ghp_" + "abc123def456ghi789jkl012mno345pqr678\n"
            f"commit {commit}\n",
            encoding="utf-8")
        done = fixture.run("status", "--id", session_id)
        assert done.returncode == 0, done.stderr
        assert ADMIN_TOKEN not in done.stdout
        assert RUN_TOKEN not in done.stdout
        assert commit not in done.stdout          # a hash and a token look the same: mask both
        assert "ghp_" not in done.stdout
        assert "[masked]" in done.stdout
        assert "state: finished" in done.stdout or "): finished" in done.stdout
        assert "exit code: 0" in done.stdout
        payload = json.loads(fixture.run("status", "--id", session_id, "--json").stdout)
        assert payload["state"] == "finished"
        assert payload["exit_code"] == 0
        assert payload["minutes_used"] == 10.0
        assert all(ADMIN_TOKEN not in line for line in payload["log_tail"])

    def test_status_of_an_unknown_session_is_refused(self, fixture):
        done = fixture.run("status", "--id", "session-claude-19990101T000000Z")
        assert done.returncode == 5
        assert "no session" in done.stderr

    def test_a_started_session_with_nothing_alive_is_not_called_running(self, fixture):
        session_id = self._write(fixture)          # no exit code, no live pid
        payload = json.loads(fixture.run("status", "--id", session_id, "--json").stdout)
        assert payload["state"] == "unknown"

    def test_list_shows_the_last_ten_with_a_title(self, fixture):
        for day in range(12):
            self._write(fixture, id=f"session-claude-20261120T1200{day:02d}Z",
                        exit_code=0, finished_at="2026-11-20T12:10:00Z")
        payload = json.loads(fixture.run("list", "--json").stdout)
        assert len(payload["sessions"]) == 10
        assert payload["sessions"][0]["id"].endswith("11Z")


# ── the whole lifecycle (POSIX: timeout, a process group, an inherited lock) ──────────────

@needs_posix
class TestLifecycle:
    def _await_exit(self, fixture, session_id: str, timeout: float = 30.0) -> dict:
        assert wait_for(lambda: fixture.session(session_id).get("finished_at"), timeout=timeout), \
            f"the session never finished: {fixture.session(session_id)}"
        return fixture.session(session_id)

    def test_a_started_session_is_supervised_and_its_terminal_event_published(self, fixture):
        done = fixture.start(agent="claude", FAKE_AGENT_EXIT="7", FAKE_AGENT_RESULT="1")
        assert done.returncode == 0, done.stderr
        payload = json_line(done)
        assert payload["state"] == "running"
        assert payload["inbox_job_id"] == "job_fixture0001"
        assert payload["inbox_run_id"] == "run_fixture0001"
        assert payload["budget_usd"] == 5.0
        assert payload["minutes"] == 60
        session_id = payload["id"]
        assert pathlib.Path(payload["worktree"]).is_dir()      # the fake git made it
        assert any("worktree" in call for call in fixture.calls(fixture.git_log))
        record = self._await_exit(fixture, session_id)
        assert record["exit_code"] == 7
        events = fixture.terminal_events("failed")
        assert events == ["failed"]                     # silent death, published
        # The prompt reached the agent on stdin, preamble first, and it is the file's content.
        prompt = pathlib.Path(fixture.agent_prompt).read_text(encoding="utf-8")
        assert prompt.startswith("# You were started from the console")
        assert "Add the drift row for host-b." in prompt
        # The lock was released by the watcher: the next session may start. It lets go after
        # the outcome is published, so wait for that rather than race its last few lines.
        assert wait_for(lambda: fixture.lock.read_text(encoding="utf-8").strip() == "", timeout=30)
        again = fixture.dry_run()
        assert again.returncode == 0, again.stderr
        assert fixture.lock.read_text(encoding="utf-8").strip() == ""

    def test_a_session_that_reports_completed_keeps_that_outcome(self, fixture):
        done = fixture.start(FAKE_AGENT_EXIT="0")
        assert done.returncode == 0, done.stderr
        record = self._await_exit(fixture, json_line(done)["id"])
        assert record["exit_code"] == 0
        events = fixture.terminal_events("completed")
        assert events == ["completed"]

    def test_stop_ends_the_session_and_publishes_cancelled(self, fixture):
        done = fixture.start(FAKE_AGENT_SLEEP="600")
        assert done.returncode == 0, done.stderr
        session_id = json_line(done)["id"]
        assert wait_for(lambda: fixture.session(session_id).get("pgid"), timeout=20)
        stopped = fixture.run("stop", "--id", session_id)
        assert stopped.returncode == 0, stopped.stderr
        payload = json_line(stopped)
        assert payload["stopped"] is True
        record = self._await_exit(fixture, session_id)
        assert record["stop_requested"] is True
        assert record["exit_code"] != 0
        events = fixture.terminal_events("cancelled")
        assert events[-1] == "cancelled"
        assert "failed" not in events
        # The worktree is deliberately left in place.
        assert pathlib.Path(record["worktree"]).is_dir()
        assert "worktree remove" not in " ".join(
            " ".join(str(item) for item in call) for call in fixture.calls(fixture.git_log))

    def test_the_credential_copy_exists_only_while_the_session_runs(self, fixture):
        token = fixture.home / ".claude" / "claude-agent.pat"
        token.parent.mkdir(parents=True, exist_ok=True)
        token.write_text(GIT_TOKEN + "\n", encoding="utf-8")
        # A long-enough session that the copy is read while it exists, not raced against its exit.
        done = fixture.start(FAKE_AGENT_SLEEP="10")
        assert done.returncode == 0, done.stderr
        session_id = json_line(done)["id"]
        copied = fixture.own_dir(session_id) / "git-credentials"
        assert wait_for(copied.exists, timeout=10), "the credential was never copied"
        assert copied.read_text(encoding="utf-8").strip() == GIT_TOKEN
        assert (copied.stat().st_mode & 0o777) == 0o600
        record = self._await_exit(fixture, session_id)
        assert record["git_credential"] == "present"
        # The watcher deletes it on its way out, just after it records the exit.
        assert wait_for(lambda: not copied.exists(), timeout=20), \
            "the session's copy outlived the session"

    def test_the_admin_token_value_reaches_no_stream_or_record(self, fixture):
        done = fixture.start(FAKE_AGENT_RESULT="1")
        assert done.returncode == 0, done.stderr
        session_id = json_line(done)["id"]
        record = self._await_exit(fixture, session_id)
        # The watcher is still writing its last files (the outbox, by rename) until it has
        # published the outcome and let the lock go: read the directory after that, not during.
        fixture.terminal_events()
        assert wait_for(lambda: fixture.lock.read_text(encoding="utf-8").strip() == "", timeout=30)
        record = fixture.session(session_id)
        blobs = [done.stdout, done.stderr, json.dumps(record)]
        directory = fixture.state / session_id
        for path in directory.iterdir():
            if path.name in ("run.token", "git-credentials"):
                continue        # a token FILE is the one place a value lives, at 0600
            blobs.append(path.read_text(encoding="utf-8", errors="replace"))
        seen = "\n".join(blobs)
        assert ADMIN_TOKEN not in seen
        assert RUN_TOKEN not in seen
        # The cost and the turns come from the agent's own JSON result.
        payload = json.loads(fixture.run("status", "--id", session_id, "--json").stdout)
        assert payload["total_cost_usd"] == 0.42
        assert payload["num_turns"] == 3


@pytest.mark.skipif(os.name == "nt", reason=NEEDS_POSIX)
def test_the_launcher_finds_its_files_when_run_through_a_symlink(fixture, tmp_path):
    """/usr/local/bin/console-launcher is a symlink into the install directory, so the launcher
    must find the preamble beside the real file rather than beside the link."""
    link = tmp_path / "linkbin" / "console-launcher"
    link.parent.mkdir()
    link.symlink_to(SCRIPT)
    env = fixture.env()
    del env["LO_CONSOLE_LAUNCHER_PREAMBLE"]     # the default: beside the real file, not the link
    done = subprocess.run([sys.executable, "-X", "utf8", str(link), "start", "--agent", "claude", "--title", "Linked",
                           "--prompt-file", str(fixture.prompt), "--repo", "project", "--dry-run"],
                          env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert "preamble" not in done.stderr


@pytest.mark.skipif(os.name == "nt", reason=NEEDS_POSIX)
def test_a_second_start_is_refused_while_a_real_session_is_running(fixture):
    """The lock must survive `start`'s own exit: `start` hands one shared open file description to
    the watcher and must not unlock it when it returns."""
    first = fixture.start(FAKE_AGENT_SLEEP="5")
    assert first.returncode == 0, first.stderr
    second = fixture.start(agent="codex")
    assert second.returncode == 3, second.stdout + second.stderr
    assert "another session is already running" in second.stderr
    assert json_line(first)["id"] in second.stderr
    assert wait_for(lambda: fixture.start("--dry-run").returncode == 0, timeout=30)


def test_the_codex_inbox_environment_is_a_toml_inline_table(fixture):
    command = json_line(fixture.dry_run("codex"))["command"]
    value = next(item for item in command if item.startswith("mcp_servers.console_inbox.env="))
    assert value.startswith("mcp_servers.console_inbox.env={LO_CONSOLE_WORKER_AGENT_KIND = \"codex\", ")
    assert '":"' not in value        # the JSON form, which codex reads as a string


class TestSelfElevation:
    """The assistant's command names only the launcher; the launcher raises itself, so `sudo` never
    appears in the command the assistant runs."""

    def _paths(self, fixture, monkeypatch, config=None):
        for key, value in fixture.env().items():
            if key.startswith("LO_CONSOLE_LAUNCHER_"):
                monkeypatch.setenv(key, value)
        if config is not None:
            monkeypatch.setenv("LO_CONSOLE_LAUNCHER_CONFIG_DIR", config)
        monkeypatch.setattr(launcher, "program", lambda name, **kwargs: "/usr/bin/" + name)
        monkeypatch.setattr(launcher.os, "name", "posix")
        return launcher.Paths()

    def test_the_installed_launcher_reruns_itself_through_sudo(self, fixture, monkeypatch):
        paths = self._paths(fixture, monkeypatch, config=launcher.DEFAULT_CONFIG_DIR)
        monkeypatch.setattr(launcher, "running_as_root", lambda: False)
        argv = launcher.elevation_argv(paths, ["start", "--agent", "codex", "--minutes", "61"])
        assert argv[:3] == ["/usr/bin/sudo", "-n", "--"]
        assert argv[-5:] == ["start", "--agent", "codex", "--minutes", "61"]   # unchanged: limits are checked after
        assert os.path.basename(argv[6]) == "launcher.py"

    def test_root_does_not_rerun(self, fixture, monkeypatch):
        paths = self._paths(fixture, monkeypatch, config=launcher.DEFAULT_CONFIG_DIR)
        monkeypatch.setattr(launcher, "running_as_root", lambda: True)
        assert launcher.elevation_argv(paths, ["list"]) is None

    def test_an_overridden_configuration_never_reruns(self, fixture, monkeypatch):
        paths = self._paths(fixture, monkeypatch)
        monkeypatch.setattr(launcher, "running_as_root", lambda: False)
        assert launcher.elevation_argv(paths, ["list"]) is None


# ── the live activity feed (the shared activity contract) ──────────────────────────────────

class Recorder:
    """A stand-in for the app's activity route: records each payload, answers with a verdict."""

    def __init__(self, ok: bool = True, accepted: int | None = None) -> None:
        self.calls: list[dict] = []
        self.ok = ok
        self.accepted = accepted

    def __call__(self, base: str, run_id: str, token_file: str, payload: dict) -> dict:
        self.calls.append({"base": base, "run_id": run_id, "token_file": token_file,
                           "payload": payload})
        if not self.ok:
            return {"ok": False, "detail": "HTTP 503"}
        accepted = len(payload.get("lines") or []) if self.accepted is None else self.accepted
        return {"ok": True, "accepted": accepted, "detail": f"accepted {accepted}"}


class FakeClock:
    def __init__(self, now: float = 0.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def activity_feed(fixture, monkeypatch, *, agent: str = "claude", record: dict | None = None,
                  post=None, clock=None, log_text: str = "",
                  session_id: str = "session-claude-20261120T120000Z"):
    """One feed over a fixture session directory, with a token file and its log."""
    for key, value in fixture.env().items():
        if key.startswith("LO_CONSOLE_LAUNCHER_"):
            monkeypatch.setenv(key, value)
    paths = launcher.Paths()
    directory = pathlib.Path(paths.supervisor_dir(session_id))
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "run.token").write_text(RUN_TOKEN + "\n", encoding="utf-8")
    log = pathlib.Path(paths.session_dir(session_id)) / "session.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(log_text, encoding="utf-8")
    fields = {
        "id": session_id, "agent": agent, "title": "Fixture title", "run_id": "run_fixture0001",
        "started_at": "2026-11-20T12:00:00Z", "minutes": 60, "budget_usd": 5.0,
        "budget_enforced": agent == "claude", "effort": "high", "model": "",
        "deadline": "2026-11-20T13:00:00Z", "log": str(log),
    }
    fields.update(record or {})
    feed = launcher.ActivityFeed(paths, session_id, fields, post=post, clock=clock)
    return feed, log


class TestActivityExtraction:
    """One log line of either agent becomes plain lines the operator can read."""

    def test_a_claude_message_becomes_say_command_edit_read_and_tool_lines(self):
        event = {"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "text", "text": "Reading the deploy map.\nA second paragraph is not shown."},
            {"type": "tool_use", "name": "Bash", "input": {"command": "git log --oneline -5"}},
            {"type": "tool_use", "name": "Bash", "input": {"command": "sed -n 1,5p a.md\nmore"}},
            {"type": "tool_use", "name": "Edit", "input": {"file_path": "DEPENDENCIES.md"}},
            {"type": "tool_use", "name": "Write", "input": {"file_path": "docs/x.md"}},
            {"type": "tool_use", "name": "Read", "input": {"file_path": "AGENTS.md"}},
            {"type": "tool_use", "name": "Glob", "input": {"pattern": "docs/**/*.md"}},
            {"type": "tool_use", "name": "Grep", "input": {"pattern": "console-launcher"}},
            {"type": "tool_use", "name": "mcp__console-inbox__report_progress",
             "input": {"text": "working on the drift row"}},
            {"type": "tool_use", "name": "WebFetch", "input": {"url": "https://example.invalid"}},
        ]}}
        assert launcher.activity_from_event("claude", event) == [
            ("say", "Reading the deploy map."),
            ("command", "git log --oneline -5"),
            ("command", "sed -n 1,5p a.md"),
            ("edit", "DEPENDENCIES.md"),
            ("edit", "docs/x.md"),
            ("read", "AGENTS.md"),
            ("read", "docs/**/*.md"),
            ("read", "console-launcher"),
            ("tool", "mcp__console-inbox__report_progress working on the drift row"),
            ("tool", "WebFetch https://example.invalid"),
        ]

    def test_a_flat_claude_content_list_is_read_too(self):
        event = {"type": "assistant", "content": [
            {"type": "tool_use", "name": "Bash", "input": {"command": "ls"}}]}
        assert launcher.activity_from_event("claude", event) == [("command", "ls")]

    def test_a_failed_claude_tool_result_is_a_result_line(self):
        event = {"type": "user", "message": {"content": [
            {"type": "tool_result", "tool_use_id": "t1", "is_error": True,
             "content": "fatal: not a git repository\nexit 128"},
            {"type": "tool_result", "tool_use_id": "t2", "is_error": False, "content": "ok"},
        ]}}
        assert launcher.activity_from_event("claude", event) == [
            ("result", "failed: fatal: not a git repository")]

    def test_claude_system_and_result_events_say_nothing(self):
        assert launcher.activity_from_event(
            "claude", {"type": "system", "subtype": "init", "tools": ["Bash"]}) == []
        assert launcher.activity_from_event(
            "claude", {"type": "result", "total_cost_usd": 0.01, "num_turns": 2}) == []

    def test_codex_steps_become_command_result_say_tool_and_edit_lines(self):
        started = {"type": "item.started", "item": {
            "id": "item_1", "type": "command_execution",
            "command": "pytest tests/test_console_launcher.py -q"}}
        failed = {"type": "item.completed", "item": {
            "id": "item_1", "type": "command_execution",
            "command": "pytest tests/test_console_launcher.py -q", "exit_code": 1}}
        passed = {"type": "item.completed", "item": {
            "id": "item_1", "type": "command_execution", "command": "ls", "exit_code": 0}}
        message = {"type": "item.completed", "item": {"type": "agent_message", "text": "Done."}}
        tool = {"type": "item.started", "item": {
            "type": "mcp_tool_call", "server": "assistant_inbox", "tool": "report_progress",
            "arguments": {"text": "reading the deploy map"}}}
        changed = {"type": "item.completed", "item": {
            "type": "file_change", "status": "completed",
            "changes": [{"path": "docs/guide/scripts.md", "kind": {"type": "update"}},
                        {"path": "DEPENDENCIES.md", "kind": {"type": "update"}}]}}
        listed = {"type": "item.completed", "item": {
            "type": "file_change", "changes": {"a.md": {"update": {}}}}}
        error = {"type": "error", "message": "stream disconnected before completion"}
        assert launcher.activity_from_event("codex", started) == [
            ("command", "pytest tests/test_console_launcher.py -q")]
        assert launcher.activity_from_event("codex", failed) == [("result", "exit 1")]
        assert launcher.activity_from_event("codex", passed) == []
        assert launcher.activity_from_event("codex", message) == [("say", "Done.")]
        assert launcher.activity_from_event("codex", tool) == [
            ("tool", "assistant_inbox.report_progress reading the deploy map")]
        assert launcher.activity_from_event("codex", changed) == [
            ("edit", "docs/guide/scripts.md"), ("edit", "DEPENDENCIES.md")]
        assert launcher.activity_from_event("codex", listed) == [("edit", "a.md")]
        # An item that starts says nothing twice: only its completion does.
        assert launcher.activity_from_event(
            "codex", {"type": "item.started", "item": message["item"]}) == []
        assert launcher.activity_from_event("codex", error) == [
            ("result", "failed: stream disconnected before completion")]
        assert launcher.activity_from_event("codex", {"type": "turn.completed", "usage": {}}) == []

    def test_nothing_the_app_could_not_render_is_published(self):
        for line in ("", "   ", "plain text the agent printed", "[1, 2]",
                     '{"type": "unknown-event", "raw": {"a": 1}}', '{"unterminated": '):
            assert launcher.activity_from_line("claude", line) == []
            assert launcher.activity_from_line("codex", line) == []

    def test_a_line_is_single_line_and_at_most_400_characters(self):
        assert launcher.activity_text("line one\nline two") == "line one"
        assert launcher.activity_text(" \n\nsecond") == ""
        long_line = "word " * 400          # 2 000 characters, nothing token-shaped in it
        assert len(launcher.activity_text(long_line)) == launcher.MAX_ACTIVITY_TEXT
        assert launcher.activity_text(long_line).endswith("…")
        assert launcher.activity_text(long_line).startswith("word word")


class TestActivityFeed:
    def test_the_first_line_is_session_started_with_seq_one(self, fixture, monkeypatch):
        recorder = Recorder()
        feed, _ = activity_feed(fixture, monkeypatch, post=recorder)
        feed.add("note", "session started")
        assert feed.send()["posted"] is True
        payload = recorder.calls[0]["payload"]
        line = payload["lines"][0]
        assert line["seq"] == 1
        assert line["kind"] == "note"
        assert line["text"] == "session started"
        assert line["at"].endswith("Z")
        stats = payload["stats"]
        assert stats["agent"] == "claude"
        assert stats["effort"] == "high"
        assert stats["budget_usd"] == 5.0
        assert stats["minutes"] == 60
        assert stats["deadline"] == "2026-11-20T13:00:00Z"
        assert isinstance(stats["elapsed_s"], int)

    def test_one_request_carries_at_most_fifty_lines_and_seq_only_grows(self, fixture,
                                                                       monkeypatch):
        recorder = Recorder()
        feed, _ = activity_feed(fixture, monkeypatch, post=recorder)
        for number in range(51):
            feed.add("command", f"step {number}")
        assert feed.send(force=True)["accepted"] == 50
        assert feed.send(force=True)["accepted"] == 1
        first, second = recorder.calls
        assert [line["seq"] for line in first["payload"]["lines"]] == list(range(1, 51))
        assert [line["seq"] for line in second["payload"]["lines"]] == [51]
        assert feed.queued == []
        assert feed.seq == 51

    def test_a_batch_is_not_sent_again_before_the_interval(self, fixture, monkeypatch):
        recorder = Recorder()
        clock = FakeClock()
        feed, _ = activity_feed(fixture, monkeypatch, post=recorder, clock=clock)
        feed.add("command", "git status")
        assert feed.send()["posted"] is True
        feed.add("command", "git diff")
        clock.now += 1.0
        assert feed.send()["posted"] is False
        assert len(recorder.calls) == 1
        clock.now += launcher.ACTIVITY_INTERVAL_S
        assert feed.send()["posted"] is True
        assert len(recorder.calls) == 2

    def test_a_refused_post_keeps_the_lines_and_logs_one_line_per_streak(self, fixture,
                                                                        monkeypatch, capsys):
        recorder = Recorder(ok=False)
        feed, _ = activity_feed(fixture, monkeypatch, post=recorder)
        feed.add("command", "git status")
        for _ in range(3):
            assert feed.send(force=True)["posted"] is False
        error = capsys.readouterr().err
        assert error.count("did not accept activity") == 1     # one line, not one per attempt
        assert len(feed.queued) == 1
        assert feed.seq == 1
        recorder.ok = True
        assert feed.send(force=True)["posted"] is True
        assert feed.queued == []
        assert capsys.readouterr().err == ""                   # a recovery says nothing extra

    def test_the_queue_keeps_the_newest_thousand_lines(self, fixture, monkeypatch):
        feed, _ = activity_feed(fixture, monkeypatch, post=Recorder())
        for number in range(launcher.ACTIVITY_MAX_QUEUED + 5):
            feed.add("command", f"step {number}")
        assert len(feed.queued) == launcher.ACTIVITY_MAX_QUEUED
        assert feed.seq == launcher.ACTIVITY_MAX_QUEUED + 5
        assert feed.queued[0]["seq"] == 6
        assert feed.dropped == 5

    def test_a_poster_that_raises_does_not_reach_the_session(self, fixture, monkeypatch, capsys):
        def explode(*args):
            raise RuntimeError("the poster broke")

        feed, _ = activity_feed(fixture, monkeypatch, post=explode)
        feed.add("note", "session started")
        assert feed.tick(force=True)["posted"] is False
        assert "did not accept activity" in capsys.readouterr().err
        assert feed.queued

    def test_the_follower_waits_for_a_partial_last_line_and_never_repeats_one(
            self, fixture, monkeypatch):
        feed, log = activity_feed(fixture, monkeypatch, post=Recorder(), agent="codex")
        line = json.dumps({"type": "item.started",
                           "item": {"type": "command_execution", "command": "ls"}})
        log.write_text(line[:20], encoding="utf-8")
        assert feed.read_new() == 0
        with open(log, "a", encoding="utf-8") as handle:
            handle.write(line[20:] + "\n")
        assert feed.read_new() == 1
        assert feed.read_new() == 0
        assert [item["text"] for item in feed.queued] == ["ls"]

    def test_a_token_shaped_command_never_reaches_the_request(self, fixture, monkeypatch):
        recorder = Recorder()
        feed, log = activity_feed(fixture, monkeypatch, post=recorder)
        command = ("curl -H 'Authorization: Bearer " + ADMIN_TOKEN + "' "
                   "https://harness.invalid/api && echo ghp_"
                   + "abc123def456ghi789jkl012mno345pqr678")
        log.write_text(json.dumps({"type": "assistant", "message": {"content": [
            {"type": "tool_use", "name": "Bash", "input": {"command": command}}]}}) + "\n",
                       encoding="utf-8")
        feed.tick(force=True)
        posted = recorder.calls[0]["payload"]["lines"][0]["text"]
        assert ADMIN_TOKEN not in posted
        assert "ghp_" not in posted
        assert "[masked]" in posted
        assert posted.startswith("curl -H 'Authorization: [masked]")

    def test_the_stats_carry_the_claude_cost_from_a_stream_json_result(self, fixture,
                                                                     monkeypatch):
        result = json.dumps({"type": "result", "subtype": "success", "total_cost_usd": 0.0123,
                             "num_turns": 3, "is_error": False})
        feed, _ = activity_feed(fixture, monkeypatch, post=Recorder(),
                                log_text=json.dumps({"type": "system", "subtype": "init"}) + "\n"
                                + result + "\n")
        stats = feed.stats_payload()
        assert stats["cost_usd"] == 0.0123
        assert stats["turns"] == 3

    def test_a_codex_feed_carries_no_cost_and_no_turns(self, fixture, monkeypatch):
        result = json.dumps({"type": "result", "total_cost_usd": 0.5, "num_turns": 9})
        feed, _ = activity_feed(fixture, monkeypatch, post=Recorder(), agent="codex",
                                record={"run_id": "run_fixture0002"}, log_text=result + "\n")
        stats = feed.stats_payload()
        assert "cost_usd" not in stats
        assert "turns" not in stats
        assert stats["agent"] == "codex"

    def test_a_feed_with_no_run_posts_nothing(self, fixture, monkeypatch):
        recorder = Recorder()
        feed, _ = activity_feed(fixture, monkeypatch, post=recorder, record={"run_id": ""})
        feed.add("note", "session started")
        assert feed.send(force=True)["posted"] is False
        assert recorder.calls == []

    def test_the_outcome_note_is_plain_words(self):
        assert launcher.outcome_note(0, False) == "finished"
        assert launcher.outcome_note(7, False) == "failed (exit 7)"
        assert launcher.outcome_note(124, False, True) == "time limit reached"
        assert launcher.outcome_note(143, True) == "stopped"


class ActivityListener:
    """A loopback stand-in for the app's activity route; it records what arrives."""

    def __init__(self, status: int = 200) -> None:
        self.requests: list[dict] = []
        self.status = status
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def _handler(self):
        listener = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                listener.requests.append({"path": self.path,
                                          "headers": dict(self.headers), "payload": body})
                lines = body.get("lines") or []
                answer = json.dumps({"accepted": len(lines),
                                     "last_seq": lines[-1]["seq"] if lines else 0}).encode("utf-8")
                self.send_response(listener.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, *args):        # no chatter on the test's stderr
                pass

        return Handler

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class TestActivityOnTheWire:
    def test_the_batch_goes_to_the_run_with_the_token_as_a_bearer_header(self, fixture):
        listener = ActivityListener()
        try:
            token = fixture.root / "run.token"
            token.write_text(RUN_TOKEN + "\n", encoding="utf-8")
            payload = {"lines": [{"seq": 1, "at": "2026-11-20T12:00:01Z", "kind": "note",
                                  "text": "session started"}],
                       "stats": {"agent": "codex", "effort": "high"}}
            answer = launcher.post_activity(listener.base, "run_fixture0001", str(token), payload)
            assert answer["ok"] is True
            assert answer["accepted"] == 1
            request = listener.requests[0]
            assert request["path"] == "/api/inbox/runs/run_fixture0001/activity"
            assert request["headers"]["Authorization"] == "Bearer " + RUN_TOKEN
            assert request["payload"] == payload
            assert RUN_TOKEN not in json.dumps(request["payload"])
        finally:
            listener.close()

    def test_a_refusing_listener_is_reported_and_not_raised(self, fixture):
        listener = ActivityListener(status=503)
        try:
            token = fixture.root / "run.token"
            token.write_text(RUN_TOKEN + "\n", encoding="utf-8")
            answer = launcher.post_activity(listener.base, "run_fixture0001", str(token),
                                            {"lines": [], "stats": {}})
            assert answer["ok"] is False
            assert "HTTP 503" in answer["detail"]
            assert RUN_TOKEN not in answer["detail"]
        finally:
            listener.close()

    def test_a_token_is_never_sent_over_plain_http_to_another_host(self, fixture):
        token = fixture.root / "run.token"
        token.write_text(RUN_TOKEN + "\n", encoding="utf-8")
        answer = launcher.post_activity("http://example.invalid", "run_fixture0001", str(token),
                                        {"lines": [], "stats": {}})
        assert answer["ok"] is False
        assert "plain http" in answer["detail"]

    def test_a_missing_token_file_is_named_and_nothing_is_sent(self, fixture):
        answer = launcher.post_activity("https://harness.invalid", "run_fixture0001",
                                        str(fixture.root / "absent.token"), {"lines": []})
        assert answer["ok"] is False
        assert "could not be read" in answer["detail"]
        assert RUN_TOKEN not in answer["detail"]


class TestEffort:
    def _paths(self, fixture, monkeypatch):
        for key, value in fixture.env().items():
            if key.startswith("LO_CONSOLE_LAUNCHER_") or key.startswith("FAKE_"):
                monkeypatch.setenv(key, value)
        return launcher.Paths()

    def _plan(self, fixture, effort, agent="claude"):
        plan = launcher.validate(launcher.Paths(), argparse.Namespace(
            agent=agent, title="Fixture title", prompt_file=str(fixture.prompt),
            repo="project", budget_usd="5", minutes="60", model="", effort=effort))
        plan["dry_run"] = True
        return plan

    def test_the_default_effort_is_high_in_the_dry_run(self, fixture):
        for agent in ("claude", "codex"):
            done = fixture.dry_run(agent)
            assert done.returncode == 0, done.stderr
            assert json_line(done)["effort"] == "high"
            assert "effort: high" in done.stdout
        codex = json_line(fixture.dry_run("codex"))["command"]
        settings = [codex[at + 1] for at, item in enumerate(codex) if item == "-c"]
        assert 'model_reasoning_effort="high"' in settings

    def test_the_effort_the_help_documents_is_passed_to_claude(self, fixture, monkeypatch):
        paths = self._paths(fixture, monkeypatch)
        help_text = ("Usage: claude [options]\n"
                     "  --effort <level>                      Effort level for the current session\n"
                     "                                        (low, medium, high, xhigh, max)\n")
        monkeypatch.setattr(launcher, "run", lambda argv, **kwargs:
                            subprocess.CompletedProcess(argv, 0, help_text, ""))
        assert launcher.claude_effort_flag(paths) == "--effort"
        for effort in launcher.EFFORTS:
            argv, _ = launcher.claude_argv(paths, self._plan(fixture, effort))
            assert argv[argv.index("--effort") + 1] == effort
            assert argv[argv.index("--max-budget-usd") + 1] == "5.00"   # the cap is unaffected

    def test_the_effort_the_assistant_names_reaches_codex(self, fixture):
        for effort in launcher.EFFORTS:
            payload = json_line(fixture.dry_run("codex", "--effort", effort))
            assert payload["effort"] == effort
            settings = [payload["command"][at + 1]
                        for at, item in enumerate(payload["command"]) if item == "-c"]
            assert f'model_reasoning_effort="{effort}"' in settings
            # The limits do not depend on the effort.
            assert payload["budget_usd"] == 5.0
            assert payload["minutes"] == 60

    def test_an_effort_outside_the_four_is_refused(self, fixture):
        for value in ("max", "turbo", "HIGH", "extra-high"):
            done = fixture.dry_run("claude", "--effort", value)
            assert done.returncode == 2, value
            assert "low, medium, high, xhigh" in done.stderr
            assert fixture.sessions() == []

    def test_a_claude_with_no_documented_effort_flag_refuses_anything_but_high(self, fixture,
                                                                              monkeypatch):
        paths = self._paths(fixture, monkeypatch)
        monkeypatch.setattr(launcher, "run", lambda argv, **kwargs:
                            subprocess.CompletedProcess(argv, 0, "Usage: claude [options]\n", ""))
        assert launcher.claude_effort_flag(paths) == ""
        argv, _ = launcher.claude_argv(paths, self._plan(fixture, "high"))
        assert "--effort" not in argv                     # nothing is guessed
        with pytest.raises(launcher.Refused) as refused:
            launcher.claude_argv(paths, self._plan(fixture, "xhigh"))
        assert "no reasoning-effort flag" in str(refused.value)
        assert refused.value.code == 2
        assert fixture.sessions() == []
        # Codex documents its own setting, so the same effort is accepted there.
        assert json_line(fixture.dry_run("codex", "--effort", "xhigh"))["effort"] == "xhigh"

    def test_the_record_carries_the_effort(self, fixture, monkeypatch):
        for key, value in fixture.env().items():
            if key.startswith("LO_CONSOLE_LAUNCHER_") or key.startswith("FAKE_"):
                monkeypatch.setenv(key, value)
        paths = launcher.Paths()
        plan = launcher.validate(paths, argparse.Namespace(
            agent="claude", title="Fixture title", prompt_file=str(fixture.prompt),
            repo="project", budget_usd="5", minutes="60", model="", effort="medium"))
        assert plan["effort"] == "medium"
        launcher.prepare_state(paths, plan)
        record = json.loads(pathlib.Path(plan["state_file"]).read_text(encoding="utf-8"))
        assert record["effort"] == "medium"

    def test_status_reports_the_effort(self, fixture):
        session_id = "session-codex-20261120T120000Z"
        directory = fixture.state / session_id
        directory.mkdir(parents=True)
        (directory / "session.json").write_text(json.dumps({
            "id": session_id, "agent": "codex", "title": "Fixture title", "repo": "project",
            "worktree": str(fixture.home / "git" / "work" / session_id),
            "branch": f"codex-agent/{session_id}", "started_at": "2026-11-20T12:00:00Z",
            "minutes": 60, "budget_usd": 5.0, "budget_enforced": False, "effort": "xhigh",
            "log": str(directory / "session.log"), "exit_code": 0,
            "finished_at": "2026-11-20T12:05:00Z",
        }), encoding="utf-8")
        payload = json.loads(fixture.run("status", "--id", session_id, "--json").stdout)
        assert payload["effort"] == "xhigh"
        assert "effort: xhigh" in fixture.run("status", "--id", session_id).stdout


@needs_posix
class TestLifecycleActivity:
    """The watcher, a real session, and a loopback listener standing in for the app."""

    def _await_exit(self, fixture, session_id: str, timeout: float = 30.0) -> dict:
        assert wait_for(lambda: fixture.session(session_id).get("finished_at"), timeout=timeout), \
            f"the session never finished: {fixture.session(session_id)}"
        return fixture.session(session_id)

    def _stream(self, tmp_path, *extra: dict) -> pathlib.Path:
        events = [
            {"type": "assistant", "message": {"content": [
                {"type": "text", "text": "Reading the deploy map."},
                {"type": "tool_use", "name": "Bash",
                 "input": {"command": "git log --oneline -5"}}]}},
            *extra,
        ]
        path = tmp_path / "stream.jsonl"
        path.write_text("\n".join(json.dumps(event) for event in events) + "\n", encoding="utf-8")
        return path

    def test_the_watcher_publishes_the_steps_and_the_outcome(self, fixture, tmp_path):
        listener = ActivityListener()
        try:
            stream = self._stream(tmp_path)
            done = fixture.start(agent="claude", FAKE_AGENT_STREAM_FILE=str(stream),
                                 FAKE_AGENT_RESULT="1", FAKE_AGENT_EXIT="3",
                                 LO_CONSOLE_LAUNCHER_BASE=listener.base)
            assert done.returncode == 0, done.stderr
            payload = json_line(done)
            assert payload["effort"] == "high"
            session_id = payload["id"]
            record = self._await_exit(fixture, session_id)
            assert record["exit_code"] == 3
            assert record["effort"] == "high"
            # The record gets its `finished_at` before the watcher's last post lands, so wait
            # for the line that ends the view rather than read the listener a moment early.
            assert wait_for(lambda: any(line["text"] == "failed (exit 3)"
                                        for request in listener.requests
                                        for line in request["payload"]["lines"]), timeout=30.0)
            lines = [line for request in listener.requests
                     for line in request["payload"]["lines"]]
            texts = [line["text"] for line in lines]
            # The pane beside Chat opens at the launch: the two start stages come first, with
            # the session's details, and the watcher's lines carry on from their numbers.
            assert texts[0].startswith("Starting: reading the newest main")
            assert texts[1].startswith("Starting: worktree ")
            assert texts[2] == "session started"
            first = listener.requests[0]["payload"]
            assert first["stats"]["agent"] == "claude" and first["stats"]["minutes"] == 60
            assert fixture.session(session_id)["activity_seq"] == 2
            assert "Reading the deploy map." in texts
            assert "git log --oneline -5" in texts
            assert texts[-1] == "failed (exit 3)"
            assert [line["seq"] for line in lines] == list(range(1, len(lines) + 1))
            assert all(line["kind"] in launcher.ACTIVITY_KINDS for line in lines)
            assert all(len(line["text"]) <= launcher.MAX_ACTIVITY_TEXT for line in lines)
            assert all(request["path"] == "/api/inbox/runs/run_fixture0001/activity"
                       for request in listener.requests)
            assert all(request["headers"]["Authorization"] == "Bearer " + RUN_TOKEN
                       for request in listener.requests)
            assert all(len(request["payload"]["lines"]) <= launcher.ACTIVITY_MAX_PER_REQUEST
                       for request in listener.requests)
            stats = listener.requests[-1]["payload"]["stats"]
            assert stats["agent"] == "claude"
            assert stats["effort"] == "high"
            assert stats["cost_usd"] == 0.42          # from the stream's result line
            assert stats["turns"] == 3
            assert isinstance(stats["elapsed_s"], int)
            events = fixture.terminal_events("failed")
            assert events == ["failed"]              # one terminal event, and only one
            assert RUN_TOKEN not in json.dumps([r["payload"] for r in listener.requests])
        finally:
            listener.close()

    def test_an_app_that_refuses_every_post_changes_nothing(self, fixture, tmp_path):
        listener = ActivityListener(status=503)
        try:
            stream = self._stream(tmp_path)
            done = fixture.start(agent="claude", FAKE_AGENT_STREAM_FILE=str(stream),
                                 FAKE_AGENT_RESULT="1", LO_CONSOLE_LAUNCHER_BASE=listener.base)
            assert done.returncode == 0, done.stderr
            session_id = json_line(done)["id"]
            record = self._await_exit(fixture, session_id)
            assert record["exit_code"] == 0
            assert wait_for(lambda: fixture.session(session_id).get("terminal_event"),
                            timeout=30.0)
            assert fixture.session(session_id)["terminal_event"] == "completed"
            events = [call[call.index("--event") + 1] for call in fixture.calls(fixture.inbox_log)
                      if "progress" in call and terminal(call)]
            assert events == ["completed"]
            assert listener.requests                      # it really did try
            watcher = (fixture.state / session_id / "watcher.log").read_text(
                encoding="utf-8", errors="replace")
            assert watcher.count("did not accept activity") == 1   # one line per streak
            # The lock is released and the next session may start: supervision is untouched.
            assert fixture.lock.read_text(encoding="utf-8").strip() == ""
            again = fixture.dry_run()
            assert again.returncode == 0, again.stderr
        finally:
            listener.close()


# ── ownership, cleanup, process identity and the outcome outbox ─────────────────────────────

#: The ownership fixture has to act as a second unix user to show that the session cannot reach
#: root's records; only a root test run can do that, and CI runs these tests as root.
NEEDS_ROOT = ("the fixture acts as a second unix user to show that the session cannot reach "
              "root's records; only a root test run can do that, and CI runs these tests as root")
needs_root = pytest.mark.skipif(os.name != "posix" or os.geteuid() != 0, reason=NEEDS_ROOT)

#: The second-uid fixture needs an unprivileged account to drop to.
NO_WORKER_ACCOUNT = "this host has no 'nobody' account to drop to for the second-uid fixture"

#: The fixture's stand-ins for git, sudo and timeout are POSIX scripts with a shebang.
FAKE_PROGRAMS = ("the fixture's stand-in git, sudo and timeout are POSIX scripts with a shebang; "
                 "Windows cannot execute them, and the Linux CI runner runs these cases")
needs_fake_programs = pytest.mark.skipif(os.name != "posix", reason=FAKE_PROGRAMS)


def in_process(fixture, monkeypatch, **extra):
    """The fixture's environment in this process, and the paths it resolves."""
    for key, value in fixture.env(**extra).items():
        if key.startswith(("LO_CONSOLE_LAUNCHER_", "FAKE_")) or key == "PATH":
            monkeypatch.setenv(key, value)
    return launcher.Paths()


def start_args(fixture, **overrides):
    """The namespace `start` builds, as a test can hand it to cmd_start directly."""
    fields = {"agent": "claude", "title": "Fixture title",
              "prompt_file": str(fixture.prompt), "repo": "project",
              "budget_usd": "5", "minutes": "5", "model": "", "effort": "high",
              "request_id": "", "retry_request": False, "dry_run": False}
    fields.update(overrides)
    return argparse.Namespace(**fields)


def prepared_session(fixture, monkeypatch, **extra):
    """One session prepared exactly as `start` prepares it, with nothing spawned."""
    paths = in_process(fixture, monkeypatch, **extra)
    plan = launcher.validate(paths, start_args(fixture))
    launcher.prepare_state(paths, plan)
    inbox = launcher.register_job(paths, plan)
    launcher.prepare_session_inputs(paths, plan)
    launcher.merge_session(paths, plan["id"], job_id=inbox["job_id"], run_id=inbox["run_id"])
    command = launcher.build_command(paths, plan)
    launcher.write_json(plan["command_file"], {"argv": command["argv"], "env": command["env"],
                                                "cwd": command["cwd"], "log": command["log"],
                                                "prompt_file": command["prompt_file"],
                                                "minutes": command["minutes"]})
    return paths, plan, command


def stat_mode(path) -> int:
    return pathlib.Path(path).stat().st_mode & 0o777


def may(account, action) -> bool:
    """Whether `account` (a pwd entry) can do `action`, measured in a child that dropped to it."""
    read_fd, write_fd = os.pipe()
    child = os.fork()
    if child == 0:
        try:
            os.close(read_fd)
            os.setgroups([])
            os.setgid(account.pw_gid)
            os.setuid(account.pw_uid)
            try:
                action()
                os.write(write_fd, b"yes")
            except OSError:
                os.write(write_fd, b"no")
        finally:
            os._exit(0)
    os.close(write_fd)
    with os.fdopen(read_fd, "rb") as handle:
        answer = handle.read()
    os.waitpid(child, 0)
    return answer == b"yes"


class FakeProcess:
    """The agent process one test stands in for: its exit code is known at once."""

    def __init__(self, argv) -> None:
        self.argv = list(argv)
        self.pid = 4242
        self.returncode = 0

    def wait(self, timeout=None):
        return self.returncode

    def poll(self):
        return self.returncode

    def kill(self):
        self.returncode = -9


@needs_root
def test_the_session_cannot_reach_the_supervisors_records(fixture):
    """Two directories: the supervisor's records belong to root, and only the session's own
    directory is the session's to write."""
    import pwd

    try:
        worker = pwd.getpwnam("nobody")
    except KeyError:
        pytest.skip(NO_WORKER_ACCOUNT)
    # pytest's temporary tree is root-only 0700; the second user must be able to walk to the one
    # directory that is meant for it.
    # Every directory pytest made above it, however deep: a run split over worker processes puts
    # one more level in the path (popen-gwN), and three fixed levels then stopped one short, so
    # this test passed or failed by which worker it landed in.
    # It stops at pytest's own top directory (pytest-of-<user>) and never touches anything above.
    chain = [fixture.root, *fixture.root.parents]
    top = next((n for n, parent in enumerate(chain) if parent.name.startswith("pytest-of-")), 2)
    for parent in chain[:top + 1]:
        os.chmod(parent, 0o755)
    # Traverse the synthetic parent without letting the session list or
    # create siblings, even when the test process inherited umask 077.
    fixture.state.chmod(0o711)
    assert not may(worker, lambda: os.listdir(fixture.state))
    assert not may(worker, lambda: (fixture.state / "sibling").mkdir())
    done = fixture.start(FAKE_AGENT_SLEEP="5", LO_CONSOLE_LAUNCHER_OWNER="nobody")
    assert done.returncode == 0, done.stderr
    session_id = json_line(done)["id"]
    supervisor = fixture.state / session_id
    own = fixture.own_dir(session_id)
    # root's directory, and everything in it, is root's
    assert stat_mode(supervisor) == 0o700
    assert supervisor.stat().st_uid == 0
    # the session's directory, and everything in it, is the session's
    assert stat_mode(own) == 0o700
    assert own.stat().st_uid == worker.pw_uid
    assert (supervisor / "command.json").is_file()
    assert not (supervisor / "prompt.txt").exists()
    assert (own / "prompt.txt").is_file() and (own / "session.log").is_file()
    assert (own / "run.token").is_file()                 # the adapter's own copy
    # the worker can neither read nor write the command, the record or the token root uses
    for name in ("command.json", "session.json", "run.token"):
        path = supervisor / name
        assert path.is_file(), name
        assert not may(worker, lambda path=path: open(path, "rb").close()), name
        assert not may(worker, lambda path=path: open(path, "a").close()), name
    # and it can write in the directory that is its own
    assert may(worker, lambda: open(own / "probe.txt", "w").close())


def test_the_watcher_takes_its_command_from_the_supervisor_directory(fixture, monkeypatch):
    """The watcher reads its command file from the supervisor's directory, so a command the
    session writes in its own directory is never executed."""
    paths, plan, command = prepared_session(fixture, monkeypatch)
    decoy = pathlib.Path(plan["session_dir"]) / "command.json"
    decoy.write_text(json.dumps({"argv": ["/bin/evil", "--where-is-my-privilege"],
                                 "cwd": "/", "log": str(decoy),
                                 "prompt_file": str(decoy), "minutes": 1}), encoding="utf-8")
    seen = {}

    def fake_popen(argv, **kwargs):
        seen["argv"] = list(argv)
        return FakeProcess(argv)

    monkeypatch.setattr(launcher, "spawn_agent", fake_popen)
    assert launcher.cmd_watch(paths, argparse.Namespace(id=plan["id"])) == 0
    assert seen["argv"] == command["argv"]
    assert "/bin/evil" not in seen["argv"]


def terminal(call) -> bool:
    """Whether one inbox `progress` call carries a terminal event (not a start-stage line)."""
    return call[call.index("--event") + 1] != "progress"


@needs_fake_programs
def test_a_refused_worktree_add_deletes_nothing_it_did_not_make(fixture, monkeypatch):
    """A start that created no branch must not delete one, and nothing it did not make is
    removed."""
    paths = in_process(fixture, monkeypatch, FAKE_GIT_FAIL="worktree add",
                       FAKE_GIT_BRANCHES="claude-agent/keep-me\n")
    plan = launcher.validate(paths, start_args(fixture))
    unrelated = fixture.home / "git" / "work" / "another-session"
    unrelated.mkdir(parents=True)
    created = {}
    with pytest.raises(launcher.Failed):
        launcher.create_worktree(paths, plan, created)
    assert created == {"worktree_created": False, "branch_created": False}
    assert launcher.remove_worktree(paths, plan, created) == []
    calls = fixture.calls(fixture.git_log)
    destructive = [call for call in calls if "-D" in call or "remove" in call]
    assert destructive == [], f"git was asked to delete something: {destructive}"
    assert unrelated.is_dir()


@needs_fake_programs
def test_a_failed_fetch_leaves_every_other_branch_and_worktree_alone(fixture):
    """A refused fetch cleans nothing: every other session's branch and worktree is left alone."""
    unrelated = fixture.home / "git" / "work" / "session-claude-older"
    unrelated.mkdir(parents=True)
    (unrelated / "README.md").write_text("an older session's work\n", encoding="utf-8")
    done = fixture.start(FAKE_GIT_FAIL="fetch", FAKE_GIT_BRANCHES="claude-agent/keep-me")
    assert done.returncode == 4
    assert "git fetch" in done.stderr
    calls = fixture.calls(fixture.git_log)
    assert calls
    destructive = [call for call in calls if "-D" in call or "remove" in call]
    assert destructive == [], f"git was asked to delete something: {destructive}"
    assert (unrelated / "README.md").read_text(encoding="utf-8") == "an older session's work\n"


@needs_fake_programs
def test_a_refused_worktree_add_closes_the_run_it_registered(fixture):
    """The run is registered before the worktree is made, so the console shows the session from
    its launch; a start that then fails closes that run as failed, once."""
    done = fixture.start(FAKE_GIT_FAIL="worktree add")
    assert done.returncode == 4
    calls = fixture.calls(fixture.git_log)
    destructive = [call for call in calls if "-D" in call or "remove" in call]
    assert destructive == [], f"git was asked to delete something: {destructive}"
    inbox = fixture.calls(fixture.inbox_log)
    order = [call[call.index("--json") + 1] for call in inbox if "--json" in call]
    assert order[:2] == ["register-job", "register-run"]
    events = [call[call.index("--event") + 1] for call in inbox if "progress" in call]
    assert events == ["progress", "failed"]
    told = [call[call.index("--text") + 1] for call in inbox if "progress" in call]
    assert told[0].startswith("Starting: reading the newest main")
    assert told[1].startswith("The session could not start: git worktree add failed")
    session_id = fixture.sessions()[0].name
    assert fixture.session(session_id)["state"] == "failed to start"


@needs_fake_programs
def test_a_fetch_that_does_not_finish_is_refused_with_a_sentence(fixture, monkeypatch):
    """A fetch that does not finish is bounded by ``FETCH_TIMEOUT_S`` and the low-speed settings
    on the git command. The refusal gives the timeout and says that nothing was started, so a
    stalled network reads as a stall rather than as a remote refusal."""
    paths = in_process(fixture, monkeypatch)
    plan = launcher.validate(paths, start_args(fixture))
    seen = {}

    def stalled(argv, *, cwd=None, timeout=600):
        seen["argv"], seen["timeout"] = argv, timeout
        raise launcher.Failed("git -c did not finish in %d s" % timeout)

    monkeypatch.setattr(launcher, "run", stalled)
    with pytest.raises(launcher.Failed) as refused:
        launcher.create_worktree(paths, plan, {})
    assert seen["timeout"] == launcher.FETCH_TIMEOUT_S == 90
    assert "http.lowSpeedTime=30" in seen["argv"]
    assert "could not read from Gitea" in str(refused.value)
    assert "Nothing was started" in str(refused.value)


@needs_fake_programs
def test_a_branch_name_that_already_exists_is_skipped(fixture, monkeypatch):
    """The id allocator skips a branch the repository already has."""
    paths = in_process(fixture, monkeypatch,
                       FAKE_GIT_BRANCHES="claude-agent/session-claude-20261120T120000Z\n")
    monkeypatch.setattr(launcher, "utc_now", lambda: launcher.datetime(
        2026, 11, 20, 12, 0, 0, tzinfo=launcher.timezone.utc))
    plan = launcher.validate(paths, start_args(fixture))
    assert plan["id"] == "session-claude-20261120T120000Z-2"
    assert plan["branch"] == "claude-agent/session-claude-20261120T120000Z-2"


def test_two_writers_keep_each_others_fields(fixture, monkeypatch):
    """The launcher's and the watcher's fields survive one interleaved update: each writer merges
    into the record instead of replacing it."""
    paths = in_process(fixture, monkeypatch)
    plan = launcher.validate(paths, start_args(fixture))
    launcher.prepare_state(paths, plan)
    barrier = threading.Barrier(2)
    original_read = launcher.read_json

    def read_with_barrier(path, default=None):
        record = original_read(path, default)
        if str(path).endswith("session.json"):
            try:
                barrier.wait(timeout=1.0)      # both writers read before either replaces the file
            except threading.BrokenBarrierError:
                pass                            # the lock does its job: one writer went first
        return record

    monkeypatch.setattr(launcher, "read_json", read_with_barrier)

    def writer(fields):
        launcher.merge_session(paths, plan["id"], **fields)

    threads = [threading.Thread(target=writer, args=({"watcher_pid": 111},)),
               threading.Thread(target=writer, args=({"pid": 222, "pgid": 222,
                                                      "pid_start": "999"},))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
        assert not thread.is_alive()
    record = fixture.session(plan["id"])
    for field, value in (("watcher_pid", 111), ("pid", 222), ("pgid", 222),
                         ("pid_start", "999")):
        assert record.get(field) == value, f"{field} was lost by the other writer"
    # the stop intent and the terminal record are kept with the process identity, not instead of it
    launcher.merge_session(paths, plan["id"], stop_requested=True, exit_code=0,
                           finished_at="2026-11-20T12:05:00Z")
    final = fixture.session(plan["id"])
    for field in ("watcher_pid", "pid", "pgid", "pid_start", "stop_requested", "exit_code"):
        assert field in final


@needs_posix
def test_stop_refuses_a_process_it_cannot_prove_is_the_recorded_one(fixture):
    """A recorded PID whose start time does not match is never signalled: the process is gone, or
    the PID has been reused."""
    child = subprocess.Popen(["sleep", "60"], start_new_session=True)
    try:
        session_id = "session-claude-20261120T120000Z"
        directory = fixture.state / session_id
        directory.mkdir()
        (directory / "session.json").write_text(json.dumps({
            "id": session_id, "agent": "claude", "title": "Fixture title", "repo": "project",
            "worktree": str(fixture.home / "git" / "work" / session_id),
            "branch": f"claude-agent/{session_id}", "started_at": "2026-11-20T12:00:00Z",
            "minutes": 60, "budget_usd": 5.0, "budget_enforced": True,
            "log": str(directory / "session.log"), "pid": child.pid, "pgid": child.pid,
            "pid_start": "1",
        }), encoding="utf-8")
        done = fixture.run("stop", "--id", session_id)
        assert done.returncode == 4
        assert "the recorded process is gone or its PID was reused" in done.stderr
        assert "nothing was signalled" in done.stderr
        assert json_line(done)["stopped"] is False
        assert child.poll() is None                  # it is still running, untouched
    finally:
        child.kill()
        child.wait(timeout=30)


@needs_posix
def test_stop_still_ends_a_session_recorded_before_the_split(fixture):
    """A session recorded in the older single-directory layout still stops.

    Those records carry no PID start time, so `stop` signals the PID and the process group they
    name, without the identity check that the two-directory layout allows.
    """
    child = subprocess.Popen(["sleep", "60"], start_new_session=True)
    # Reap it from another thread: an unreaped child stays a zombie, and `stop`'s wait for the
    # process group to be gone would run its whole timeout against it.
    gone = threading.Event()

    def reap():
        try:
            child.wait(timeout=60)
        except subprocess.TimeoutExpired:
            pass
        gone.set()

    threading.Thread(target=reap, daemon=True).start()
    try:
        session_id = "session-claude-20261120T120000Z"
        directory = fixture.state / session_id
        directory.mkdir()
        (directory / "run.token").write_text(RUN_TOKEN + "\n", encoding="utf-8")
        (directory / "session.json").write_text(json.dumps({
            "id": session_id, "agent": "claude", "title": "Fixture title", "repo": "project",
            "worktree": str(fixture.home / "git" / "work" / session_id),
            "branch": f"claude-agent/{session_id}", "started_at": "2026-11-20T12:00:00Z",
            "minutes": 60, "budget_usd": 5.0, "budget_enforced": True,
            "log": str(directory / "session.log"), "prompt_file": str(directory / "prompt.txt"),
            "token_file": str(directory / "run.token"),
            "inbox_state": str(directory / "inbox.json"), "run_id": "run_fixture0001",
            "pid": child.pid, "pgid": child.pid,
        }), encoding="utf-8")
        done = fixture.run("stop", "--id", session_id)
        assert done.returncode == 0, done.stderr
        assert json_line(done)["stopped"] is True
        assert gone.wait(timeout=30), "the session was not ended"
        events = fixture.terminal_events("cancelled")
        assert events == ["cancelled"]
    finally:
        if not gone.is_set():
            child.kill()
        gone.wait(timeout=30)


@needs_posix
def test_a_running_session_records_its_pid_with_its_start_time(fixture):
    """The identity `stop` checks is written down when the process starts: the PID's start time
    from /proc, so a reused PID is refused."""
    done = fixture.start(FAKE_AGENT_SLEEP="10")
    assert done.returncode == 0, done.stderr
    session_id = json_line(done)["id"]
    assert wait_for(lambda: fixture.session(session_id).get("pid_start"), timeout=20)
    record = fixture.session(session_id)
    assert record["pid"] == record["pgid"]
    stat_line = pathlib.Path(f"/proc/{record['pid']}/stat").read_text(encoding="utf-8")
    assert record["pid_start"] == stat_line[stat_line.rfind(")") + 2:].split()[19]
    assert launcher.process_start_time("not-a-pid") is None


class TestOutbox:
    """A terminal outcome is owed until the console has it, and only one ever arrives."""

    def _await_watcher_gone(self, fixture, timeout: float = 40.0) -> None:
        assert wait_for(lambda: fixture.lock.read_text(encoding="utf-8").strip() == "",
                        timeout=timeout), "the watcher never released the session"

    @needs_posix
    def test_an_outcome_the_app_did_not_take_is_published_later_once(self, fixture):
        offline = fixture.root / "inbox-offline"
        delivered_log = fixture.root / "delivered.jsonl"
        done = fixture.start(FAKE_AGENT_SLEEP="2", FAKE_INBOX_FAIL_FILE=str(offline),
                             FAKE_INBOX_OK=str(delivered_log))
        assert done.returncode == 0, done.stderr
        session_id = json_line(done)["id"]
        offline.write_text("", encoding="utf-8")     # the app goes away before the session ends
        self._await_watcher_gone(fixture)
        outbox = json.loads((fixture.state / session_id / "outbox.json").read_text())
        assert outbox["event"] == "completed"
        assert outbox["delivered"] is False
        assert outbox["attempts"] >= 1
        assert [call for call in fixture.calls(delivered_log) if "progress" in call] == []
        offline.unlink()                              # the app is back, after the watcher has gone
        seen = fixture.run("status", "--id", session_id, FAKE_INBOX_OK=str(delivered_log))
        assert seen.returncode == 0, seen.stderr
        delivered = [call for call in fixture.calls(delivered_log) if "progress" in call]
        assert len(delivered) == 1
        assert delivered[0][delivered[0].index("--event") + 1] == "completed"
        outbox = json.loads((fixture.state / session_id / "outbox.json").read_text())
        assert outbox["delivered"] is True
        assert outbox["attempts"] >= 2
        # one run, one terminal outcome: a second look sends nothing more
        assert fixture.run("status", "--id", session_id,
                           FAKE_INBOX_OK=str(delivered_log)).returncode == 0
        assert len([call for call in fixture.calls(delivered_log) if "progress" in call]) == 1

    @needs_fake_programs
    def test_a_run_whose_watcher_never_started_is_published_as_failed_to_start(
            self, fixture, monkeypatch):
        paths = in_process(fixture, monkeypatch)

        def no_watcher(*args, **kwargs):
            raise launcher.Failed("the watcher could not be started: no space left on device")

        monkeypatch.setattr(launcher, "spawn_watcher", no_watcher)
        with pytest.raises(launcher.Failed):
            launcher.cmd_start(paths, start_args(fixture))
        session_id = fixture.sessions()[0].name
        record = fixture.session(session_id)
        assert record["state"] == "failed to start"
        assert record["finished_at"]
        outbox = json.loads((fixture.state / session_id / "outbox.json").read_text())
        assert outbox["event"] == "failed"
        assert outbox["delivered"] is True
        assert "could not start" in outbox["text"]
        events = [call[call.index("--event") + 1] for call in fixture.calls(fixture.inbox_log)
                  if "progress" in call and terminal(call)]
        assert events == ["failed"]

    def test_reconcile_says_nothing_when_nothing_is_owed(self, fixture, monkeypatch, capsys):
        paths, plan, _ = prepared_session(fixture, monkeypatch)
        assert launcher.reconcile(paths, quiet=False) == []
        assert capsys.readouterr().out == ""
        written = fixture.run("reconcile")
        assert written.returncode == 0
        assert "no terminal outcome is waiting" in written.stdout

    def test_a_conflicting_outcome_keeps_both_and_status_shows_both(self, fixture, monkeypatch):
        paths, plan, _ = prepared_session(fixture, monkeypatch)
        # the session published its own outcome first, so the app refuses the launcher's
        first = launcher.publish(paths, plan, "completed", "The session ended normally.")
        assert first["published"] is True
        reported = {"source": "the session's own result line", "is_error": False,
                    "subtype": "success"}
        launcher.merge_session(paths, plan["id"], exit_code=3,
                               finished_at="2026-11-20T12:04:00Z",
                               process_outcome="failed", agent_outcome=reported)
        answer = launcher.record_and_publish(paths, plan["id"], launcher.terminal_fields(
            paths, plan["id"], dict(fixture.session(plan["id"]), **plan), "failed",
            "The session ended with exit code 3 and reported no outcome.",
            exit_code=3, process_outcome="failed", agent_outcome=reported))
        assert answer["delivered"] is True
        outbox = json.loads((fixture.state / plan["id"] / "outbox.json").read_text())
        assert "run_finished" in outbox["delivery"]
        record = fixture.session(plan["id"])
        assert record["process_outcome"] == "failed"
        assert record["agent_outcome"]["is_error"] is False
        assert record["agent_outcome"]["refused_by_the_app"] is True
        shown = fixture.run("status", "--id", plan["id"])
        assert shown.returncode == 0, shown.stderr
        assert "outcome in the launcher: failed (exit 3)" in shown.stdout
        assert "outcome the session reported:" in shown.stdout
        assert "the app already held this run's own terminal outcome" in shown.stdout

    def test_the_two_outcomes_are_compared_not_flattened(self):
        assert launcher.outcomes_differ("completed", {"is_error": True}) is True
        assert launcher.outcomes_differ("failed", {"is_error": False}) is True
        assert launcher.outcomes_differ("completed", {"is_error": False}) is False
        assert launcher.outcomes_differ("failed", {"is_error": True}) is False
        assert launcher.outcomes_differ("cancelled", {}) is False
        assert launcher.outcomes_differ(None, {"is_error": True}) is False
        assert launcher.outcomes_differ("completed", {"refused_by_the_app": True}) is True

    def test_the_session_report_is_read_from_its_own_result_line(self, fixture, monkeypatch):
        paths = in_process(fixture, monkeypatch)
        plan = launcher.validate(paths, start_args(fixture))
        launcher.prepare_state(paths, plan)
        pathlib.Path(plan["log"]).write_text(json.dumps({
            "type": "result", "subtype": "error_max_budget_usd", "is_error": True,
            "total_cost_usd": 5.0, "num_turns": 9}) + "\n", encoding="utf-8")
        outcome = launcher.agent_reported_outcome(paths, "claude", plan["log"])
        assert outcome["is_error"] is True
        assert outcome["subtype"] == "error_max_budget_usd"
        # Codex has no outcome of its own in its log, so nothing is invented for it
        assert launcher.agent_reported_outcome(paths, "codex", plan["log"]) == {}



def test_a_codex_command_is_shown_without_its_shell_wrapper():
    assert launcher.unwrap_shell("/bin/bash -lc 'git log --oneline -1 | cut -c1-40'") == "git log --oneline -1 | cut -c1-40"
    assert launcher.unwrap_shell('/bin/sh -c "ls -la"') == "ls -la"
    # A quote of the same kind inside, or anything that is not the plain wrapper, is left alone.
    odd = "/bin/bash -lc 'echo '" + chr(92) + "''x'"
    assert launcher.unwrap_shell(odd) == odd
    assert launcher.unwrap_shell("git status") == "git status"
    assert launcher.unwrap_shell(None) is None
    line = json.dumps({"type": "item.started",
                       "item": {"type": "command_execution", "command": "/bin/bash -lc 'head -n 3 AGENTS.md'"}})
    assert launcher.activity_from_line("codex", line) == [("command", "head -n 3 AGENTS.md")]


# ── one launch per operator request ────────────────────────────────────────────────────────

#: The id of the operator's Chat message that asked for a session: the app makes `msg_` plus 16 hex.
REQUEST_ONE = "msg_0123456789abcdef"
REQUEST_TWO = "msg_fedcba9876543210"
SESSION_A = "session-claude-20261120T120000Z"
SESSION_B = "session-claude-20261120T121500Z"


def write_session(fixture, session_id=SESSION_A, **fields):
    """One session record, written the way the launcher writes it."""
    directory = fixture.state / session_id
    directory.mkdir(parents=True, exist_ok=True)
    record = {
        "id": session_id, "agent": "claude", "title": "Fixture title", "repo": "project",
        "repo_path": str(fixture.repo),
        "worktree": str(fixture.home / "git" / "work" / session_id),
        "branch": f"claude-agent/{session_id}", "started_at": "2026-11-20T12:00:00Z",
        "deadline": "2026-11-20T13:00:00Z", "minutes": 60, "budget_usd": 5.0,
        "budget_enforced": True, "effort": "high", "git_credential": "absent",
        "state_dir": str(directory), "log": str(directory / "session.log"),
        "job_id": "job_fixture0001", "run_id": "run_fixture0001",
    }
    record.update(fields)
    (directory / "session.json").write_text(json.dumps(record), encoding="utf-8")
    return record


def write_entry(fixture, request_id, session_id, agent="claude"):
    """One operator-request entry, as the launcher writes it under the state root."""
    directory = fixture.state / launcher.REQUESTS_SUBDIR
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / (request_id + ".json")
    path.write_text(json.dumps({"request_id": request_id, "session_id": session_id,
                                "agent": agent, "recorded_at": "2026-11-20T12:00:00Z"}),
                    encoding="utf-8")
    return path


def entry_for(fixture, request_id) -> dict:
    return json.loads((fixture.state / launcher.REQUESTS_SUBDIR
                       / (request_id + ".json")).read_text(encoding="utf-8"))


def await_finished(fixture, session_id, timeout: float = 45.0) -> dict:
    assert wait_for(lambda: fixture.session(session_id).get("finished_at"), timeout=timeout), \
        f"the session never finished: {fixture.session(session_id)}"
    return fixture.session(session_id)


class TestRequestId:
    """The id of the operator's Chat message, which one launch is allowed to use."""

    def test_a_request_id_outside_the_allowed_shape_is_refused(self, fixture):
        for value in ("short", "m" * 81, "msg 0123456789abcdef", "msg/../0123456789ab",
                      "msg_0123456789ab!", "msg_0123456789ab\n"):
            done = fixture.start("--request-id", value)
            assert done.returncode == 2, value
            assert "must be 8 to 80 characters" in done.stderr
        assert fixture.sessions() == []
        assert not (fixture.state / launcher.REQUESTS_SUBDIR).exists()

    def test_the_id_the_app_makes_is_accepted(self, fixture):
        assert launcher.checked_request_id(REQUEST_ONE) == REQUEST_ONE
        assert launcher.checked_request_id("") == ""          # an empty id is accepted
        assert launcher.checked_request_id("20261120T2031-fix-the-drift-row") \
            == "20261120T2031-fix-the-drift-row"               # the fallback the assistant derives

    def test_a_dry_run_records_nothing_and_prints_no_view(self, fixture):
        done = fixture.dry_run("claude", "--request-id", REQUEST_ONE)
        assert done.returncode == 0, done.stderr
        payload = json_line(done)
        assert payload["request_id"] == REQUEST_ONE
        assert payload["view"] is None                    # no run exists yet to open
        assert "request: " + REQUEST_ONE in done.stdout
        assert "view: none yet" in done.stdout
        assert not (fixture.state / launcher.REQUESTS_SUBDIR).exists()
        assert fixture.sessions() == []

    def test_the_view_link_names_the_run_the_app_holds(self, fixture, monkeypatch):
        paths = in_process(fixture, monkeypatch)
        assert launcher.view_link(paths, "run_fixture0001") == \
            "http://harness.invalid/?watch=run_fixture0001"
        assert launcher.view_link(paths, "") is None
        assert launcher.view_link(paths, None) is None

    def test_the_index_directory_is_not_read_as_a_session(self, fixture, monkeypatch):
        paths = in_process(fixture, monkeypatch)
        write_session(fixture)
        write_entry(fixture, REQUEST_ONE, SESSION_A)
        assert launcher.session_ids(paths) == [SESSION_A]

    def test_the_index_is_written_for_root_only(self, fixture, monkeypatch):
        paths = in_process(fixture, monkeypatch)
        launcher.write_request(paths, REQUEST_ONE, {"session_id": SESSION_A, "agent": "claude",
                                                    "recorded_at": "2026-11-20T12:00:00Z"})
        directory = fixture.state / launcher.REQUESTS_SUBDIR
        assert entry_for(fixture, REQUEST_ONE)["session_id"] == SESSION_A
        assert launcher.read_request(paths, REQUEST_ONE)["request_id"] == REQUEST_ONE
        assert launcher.read_request(paths, "msg_ffffffffffffffff") == {}
        if os.name == "posix":
            assert stat_mode(directory) == 0o700
            assert stat_mode(directory / (REQUEST_ONE + ".json")) == 0o600


class TestDuplicateStart:
    """A retry of one request is the same launch, not a second billable session."""

    def test_a_finished_request_is_reused_and_starts_nothing(self, fixture, monkeypatch, capsys):
        paths = in_process(fixture, monkeypatch)
        write_session(fixture, request_id=REQUEST_ONE, exit_code=3,
                      finished_at="2026-11-20T12:05:00Z", process_outcome="failed")
        write_entry(fixture, REQUEST_ONE, SESSION_A)
        assert launcher.cmd_start(paths, start_args(fixture, request_id=REQUEST_ONE)) == 0
        answer = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert answer["reused"] is True
        assert answer["id"] == SESSION_A
        assert answer["state"] == "finished"
        assert answer["exit_code"] == 3
        assert answer["request_id"] == REQUEST_ONE
        assert answer["inbox_run_id"] == "run_fixture0001"
        assert answer["view"] == "http://harness.invalid/?watch=run_fixture0001"
        assert answer["status"] == f"console-launcher status --id {SESSION_A}"
        assert len(fixture.sessions()) == 1
        assert fixture.calls(fixture.agent_log) == []          # no agent was run again
        assert fixture.calls(fixture.inbox_log) == []          # nothing was registered again

    def test_a_duplicate_start_answers_before_the_prompt_is_read(self, fixture, monkeypatch,
                                                                capsys):
        paths = in_process(fixture, monkeypatch)
        write_session(fixture, request_id=REQUEST_ONE, exit_code=0,
                      finished_at="2026-11-20T12:10:00Z")
        write_entry(fixture, REQUEST_ONE, SESSION_A)
        fixture.prompt.unlink()             # the retry carries a prompt path that has gone
        assert launcher.cmd_start(paths, start_args(fixture, request_id=REQUEST_ONE)) == 0
        answer = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert answer["reused"] is True
        assert answer["id"] == SESSION_A

    def test_a_request_whose_session_record_is_missing_is_not_called_running(
            self, fixture, monkeypatch, capsys):
        paths = in_process(fixture, monkeypatch)
        write_entry(fixture, REQUEST_ONE, SESSION_A)           # the record was never written
        assert launcher.cmd_start(paths, start_args(fixture, request_id=REQUEST_ONE)) == 0
        answer = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert answer["state"] == "failed to start"
        assert "no record" in answer["detail"]
        assert "exit_code" not in answer

    @needs_posix
    def test_a_duplicate_start_while_the_session_runs_is_reused(self, fixture):
        first = fixture.start("--request-id", REQUEST_ONE, FAKE_AGENT_SLEEP="6")
        assert first.returncode == 0, first.stderr
        started = json_line(first)
        assert started["request_id"] == REQUEST_ONE
        assert "reused" not in started
        assert started["view"] == "http://harness.invalid/?watch=run_fixture0001"
        assert entry_for(fixture, REQUEST_ONE)["session_id"] == started["id"]
        assert wait_for(lambda: len(fixture.calls(fixture.agent_log)) == 1, timeout=20)

        again = fixture.start("--request-id", REQUEST_ONE)
        assert again.returncode == 0, again.stderr
        reused = json_line(again)
        assert reused["reused"] is True
        assert reused["id"] == started["id"]
        assert reused["state"] == "running"
        assert reused["inbox_run_id"] == "run_fixture0001"
        # one process, one inbox registration, one session directory
        assert len(fixture.calls(fixture.agent_log)) == 1
        assert len([call for call in fixture.calls(fixture.inbox_log)
                    if "register-job" in call]) == 1
        assert len([call for call in fixture.calls(fixture.inbox_log)
                    if "register-run" in call]) == 1
        assert len(fixture.sessions()) == 1
        await_finished(fixture, started["id"])

    @needs_posix
    def test_a_duplicate_start_after_it_finished_is_reused(self, fixture):
        first = fixture.start("--request-id", REQUEST_ONE)
        assert first.returncode == 0, first.stderr
        started = json_line(first)
        record = await_finished(fixture, started["id"])
        assert record["exit_code"] == 0
        again = fixture.start("--request-id", REQUEST_ONE)
        assert again.returncode == 0, again.stderr
        reused = json_line(again)
        assert reused["reused"] is True
        assert reused["id"] == started["id"]
        assert reused["state"] == "finished"
        assert reused["exit_code"] == 0
        assert len(fixture.calls(fixture.agent_log)) == 1      # nothing was started again
        assert len(fixture.sessions()) == 1
        assert fixture.lock.read_text(encoding="utf-8").strip() == ""

    @needs_posix
    def test_two_simultaneous_starts_for_one_request_make_one_session(self, fixture):
        env = fixture.env(FAKE_AGENT_SLEEP="4")
        argv = [sys.executable, "-X", "utf8", str(SCRIPT), "start", "--agent", "claude",
                "--title", "Fixture title", "--prompt-file", str(fixture.prompt),
                "--repo", "project", "--request-id", REQUEST_ONE]
        first = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True)
        second = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True)
        answers = []
        for child in (first, second):
            out, err = child.communicate(timeout=120)
            assert child.returncode == 0, out + err
            answers.append(next(json.loads(line) for line in reversed(out.splitlines())
                                if line.strip().startswith("{")))
        assert answers[0]["id"] == answers[1]["id"]
        assert len(fixture.sessions()) == 1
        assert entry_for(fixture, REQUEST_ONE)["session_id"] == answers[0]["id"]
        assert sorted(answer.get("reused", False) for answer in answers) == [False, True]
        # One agent process and one registration for the two invocations, measured once the
        # session has ended: the winner returns before its watcher has started the agent.
        await_finished(fixture, answers[0]["id"])
        assert len(fixture.calls(fixture.agent_log)) == 1
        assert len([call for call in fixture.calls(fixture.inbox_log)
                    if "register-job" in call]) == 1

    @needs_posix
    def test_a_third_request_while_one_runs_is_refused_and_not_recorded(self, fixture):
        first = fixture.start("--request-id", REQUEST_ONE, FAKE_AGENT_SLEEP="4")
        assert first.returncode == 0, first.stderr
        started = json_line(first)
        third = fixture.start("--request-id", REQUEST_TWO)
        assert third.returncode == 3, third.stdout + third.stderr
        assert "another session is already running" in third.stderr
        assert not (fixture.state / launcher.REQUESTS_SUBDIR
                    / (REQUEST_TWO + ".json")).exists()
        assert len(fixture.sessions()) == 1
        await_finished(fixture, started["id"])


class TestRetryRequest:
    """`--retry-request`: only for a start that never got as far as its own process."""

    def test_retry_needs_a_request_id(self, fixture):
        done = fixture.start("--retry-request")
        assert done.returncode == 2
        assert "--retry-request needs --request-id" in done.stderr
        assert fixture.sessions() == []

    def test_a_retry_is_refused_once_the_recorded_process_ran(self, fixture):
        write_session(fixture, request_id=REQUEST_ONE, pid=4242, pgid=4242, exit_code=7,
                      finished_at="2026-11-20T12:05:00Z")
        write_entry(fixture, REQUEST_ONE, SESSION_A)
        done = fixture.start("--request-id", REQUEST_ONE, "--retry-request")
        assert done.returncode == 2
        assert "second billable session" in done.stderr
        assert len(fixture.sessions()) == 1
        assert fixture.calls(fixture.agent_log) == []

    def test_a_retry_is_refused_while_a_recorded_start_may_still_be_running(
            self, fixture, monkeypatch):
        paths = in_process(fixture, monkeypatch)
        write_session(fixture, request_id=REQUEST_ONE)        # no process, no outcome yet
        write_entry(fixture, REQUEST_ONE, SESSION_A)
        allowed, reason = launcher.request_may_retry(paths, REQUEST_ONE,
                                                    entry_for(fixture, REQUEST_ONE))
        assert allowed is False
        assert "has not ended" in reason
        with pytest.raises(launcher.Refused) as refused:
            launcher.cmd_start(paths, start_args(fixture, request_id=REQUEST_ONE,
                                                 retry_request=True))
        assert "has not ended" in str(refused.value)

    def test_a_retry_is_allowed_when_nothing_ever_started(self, fixture, monkeypatch):
        paths = in_process(fixture, monkeypatch)
        write_session(fixture, request_id=REQUEST_ONE, state="failed to start",
                      finished_at="2026-11-20T12:00:30Z", process_outcome="failed to start",
                      start_error="git worktree add failed: the requested git step was refused")
        write_entry(fixture, REQUEST_ONE, SESSION_A)
        allowed, reason = launcher.request_may_retry(paths, REQUEST_ONE,
                                                    entry_for(fixture, REQUEST_ONE))
        assert allowed is True, reason
        # and a record that does not exist at all is nothing that could have run
        assert launcher.request_may_retry(paths, "msg_ffffffffffffffff", {}) == (True, "")

    def test_a_watcher_that_could_not_start_the_agent_may_be_retried(self, fixture, monkeypatch):
        """The watcher's PID is recorded before it spawns the agent; it is not proof an agent ran."""
        paths = in_process(fixture, monkeypatch)
        write_session(fixture, request_id=REQUEST_ONE, watcher_pid=424242, state="failed to start",
                      finished_at="2026-11-20T12:00:30Z", process_outcome="failed to start",
                      start_error="The session could not start: [Errno 2] No such file or directory")
        write_entry(fixture, REQUEST_ONE, SESSION_A)
        assert launcher.request_may_retry(paths, REQUEST_ONE, entry_for(fixture, REQUEST_ONE)) == (True, "")

    @pytest.mark.parametrize("fields", [
        {"watcher_pid": 424242},                                             # outcome not known yet
        {"watcher_pid": 424242, "state": "failed to start"},                # says failed, never finished
        {"watcher_pid": 424242, "pid": 424243, "state": "failed to start",
         "process_outcome": "failed to start", "finished_at": "2026-11-20T12:00:30Z"},   # an agent PID exists
        {"watcher_pid": 424242, "pid": 424243, "exit_code": 0, "finished_at": "2026-11-20T12:05:00Z"},
    ])
    def test_a_watcher_with_any_other_record_still_blocks_a_second_session(self, fixture, monkeypatch, fields):
        paths = in_process(fixture, monkeypatch)
        write_session(fixture, request_id=REQUEST_ONE, **fields)
        write_entry(fixture, REQUEST_ONE, SESSION_A)
        allowed, reason = launcher.request_may_retry(paths, REQUEST_ONE, entry_for(fixture, REQUEST_ONE))
        assert allowed is False and "second billable session" in reason

    def test_a_failed_to_start_session_is_not_called_finished(self, fixture):
        write_session(fixture, request_id=REQUEST_ONE, state="failed to start",
                      finished_at="2026-11-20T12:00:30Z", process_outcome="failed to start",
                      start_error="the watcher could not be started")
        write_entry(fixture, REQUEST_ONE, SESSION_A)
        payload = json.loads(fixture.run("status", "--request-id", REQUEST_ONE,
                                         "--json").stdout)
        assert payload["state"] == "failed to start"
        shown = fixture.run("status", "--request-id", REQUEST_ONE)
        assert shown.returncode == 0, shown.stderr
        assert "): failed to start" in shown.stdout
        assert "the start failed: the watcher could not be started" in shown.stdout
        stopped = fixture.run("stop", "--id", SESSION_A)
        assert stopped.returncode == 0, stopped.stderr
        assert "never started" in stopped.stdout

    @needs_fake_programs
    def test_a_retry_after_a_start_that_never_ran_makes_a_new_session(
            self, fixture, monkeypatch, capsys):
        paths = in_process(fixture, monkeypatch)
        attempts = {"n": 0}

        def watcher(paths_, plan, lock):
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise launcher.Failed("the watcher could not be started: no space left on device")
            return 4242

        monkeypatch.setattr(launcher, "spawn_watcher", watcher)
        with pytest.raises(launcher.Failed):
            launcher.cmd_start(paths, start_args(fixture, request_id=REQUEST_ONE))
        failed_id = fixture.sessions()[0].name
        assert entry_for(fixture, REQUEST_ONE)["session_id"] == failed_id
        failed = fixture.session(failed_id)
        assert failed["state"] == "failed to start"
        assert "no space left on device" in failed["start_error"]
        assert "pid" not in failed

        capsys.readouterr()
        assert launcher.cmd_start(paths, start_args(fixture, request_id=REQUEST_ONE)) == 0
        reused = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert reused["reused"] is True
        assert reused["state"] == "failed to start"
        assert reused["id"] == failed_id
        assert "no space left on device" in reused["detail"]
        assert len(fixture.sessions()) == 1

        assert launcher.cmd_start(paths, start_args(fixture, request_id=REQUEST_ONE,
                                                    retry_request=True)) == 0
        retried = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert "reused" not in retried
        assert retried["id"] != failed_id
        assert retried["state"] == "running"
        assert retried["request_id"] == REQUEST_ONE
        assert entry_for(fixture, REQUEST_ONE)["session_id"] == retried["id"]
        assert len(fixture.sessions()) == 2
        # the failed session's own record is untouched by the retry
        assert fixture.session(failed_id)["state"] == "failed to start"

    @needs_fake_programs
    def test_a_start_with_no_request_id_records_no_request(self, fixture, monkeypatch, capsys):
        paths = in_process(fixture, monkeypatch)
        monkeypatch.setattr(launcher, "spawn_watcher", lambda paths_, plan, lock: 4242)
        assert launcher.cmd_start(paths, start_args(fixture)) == 0
        answer = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert answer["request_id"] == ""
        assert "reused" not in answer
        assert answer["view"] == "http://harness.invalid/?watch=run_fixture0001"
        assert not (fixture.state / launcher.REQUESTS_SUBDIR).exists()


class TestRequestInTheCommands:
    """`status` and `list` name the request, and a record from the older single-directory layout
    still answers."""

    def test_status_finds_a_session_by_request(self, fixture):
        write_session(fixture, request_id=REQUEST_ONE, exit_code=0,
                      finished_at="2026-11-20T12:10:00Z")
        write_entry(fixture, REQUEST_ONE, SESSION_A)
        done = fixture.run("status", "--request-id", REQUEST_ONE)
        assert done.returncode == 0, done.stderr
        assert f"request: {REQUEST_ONE}" in done.stdout
        assert "view: http://harness.invalid/?watch=run_fixture0001" in done.stdout
        payload = json.loads(fixture.run("status", "--request-id", REQUEST_ONE,
                                         "--json").stdout)
        assert payload["request_id"] == REQUEST_ONE
        assert payload["state"] == "finished"
        assert payload["view"] == "http://harness.invalid/?watch=run_fixture0001"

    def test_status_of_an_unknown_request_is_refused(self, fixture):
        done = fixture.run("status", "--request-id", "msg_ffffffffffffffff")
        assert done.returncode == 5
        assert "no session was started for request" in done.stderr

    def test_status_takes_one_selector_only(self, fixture):
        write_session(fixture, request_id=REQUEST_ONE, exit_code=0,
                      finished_at="2026-11-20T12:10:00Z")
        write_entry(fixture, REQUEST_ONE, SESSION_A)
        done = fixture.run("status", "--id", SESSION_A, "--request-id", REQUEST_ONE)
        assert done.returncode == 2
        assert "not both" in done.stderr

    def test_list_names_the_request_and_never_the_index(self, fixture):
        write_session(fixture, request_id=REQUEST_ONE, exit_code=0,
                      finished_at="2026-11-20T12:10:00Z")
        write_entry(fixture, REQUEST_ONE, SESSION_A)
        payload = json.loads(fixture.run("list", "--json").stdout)
        assert [row["id"] for row in payload["sessions"]] == [SESSION_A]
        assert payload["sessions"][0]["request_id"] == REQUEST_ONE
        assert f"request={REQUEST_ONE}" in fixture.run("list").stdout

    def test_the_index_survives_the_old_single_directory_layout(self, fixture):
        """A session recorded in the older single-directory layout still answers, including when it
        is found by its request id."""
        directory = fixture.state / SESSION_A
        directory.mkdir()
        (directory / "run.token").write_text(RUN_TOKEN + "\n", encoding="utf-8")
        (directory / "session.json").write_text(json.dumps({
            "id": SESSION_A, "agent": "claude", "title": "An older session", "repo": "project",
            "worktree": str(fixture.home / "git" / "work" / SESSION_A),
            "branch": f"claude-agent/{SESSION_A}", "started_at": "2026-11-20T11:00:00Z",
            "finished_at": "2026-11-20T11:20:00Z", "exit_code": 0, "minutes": 60,
            "budget_usd": 5.0, "budget_enforced": True, "effort": "high",
            "log": str(directory / "session.log"), "prompt_file": str(directory / "prompt.txt"),
            "token_file": str(directory / "run.token"),
            "inbox_state": str(directory / "inbox.json"), "run_id": "run_fixture0001",
            "job_id": "job_fixture0001",
        }), encoding="utf-8")
        write_entry(fixture, REQUEST_ONE, SESSION_A)
        payload = json.loads(fixture.run("status", "--request-id", REQUEST_ONE,
                                         "--json").stdout)
        assert payload["id"] == SESSION_A
        assert payload["state"] == "finished"
        assert payload["request_id"] == ""          # the older record carries no request id
        listed = json.loads(fixture.run("list", "--json").stdout)
        assert [row["id"] for row in listed["sessions"]] == [SESSION_A]
        done = fixture.start("--request-id", REQUEST_ONE)
        assert done.returncode == 0, done.stderr
        reused = json_line(done)
        assert reused["reused"] is True
        assert reused["id"] == SESSION_A
        assert reused["session_dir"] is None        # the old record has no separate directory



# ── the installation file ───────────────────────────────────────────────────────────────────

def test_a_start_is_refused_until_the_installation_names_an_identity_for_the_agent(fixture):
    """Who a session is on the forge comes from launcher.json. There is no built-in identity."""
    (fixture.config / "launcher.json").write_text(json.dumps({"identities": {
        "claude": {"login": "claude-agent", "email": "claude-agent@console.example",
                   "token_file": ".claude/claude-agent.pat"}}}), encoding="utf-8")
    done = fixture.run("start", "--agent", "codex", "--title", "No identity",
                       "--prompt-file", str(fixture.prompt), "--repo", "project", "--dry-run")
    assert done.returncode == 2
    assert "names no forge identity for codex sessions" in done.stderr
    assert "Nothing was started" in done.stderr


def test_a_token_file_outside_the_session_accounts_home_is_refused(fixture):
    (fixture.config / "launcher.json").write_text(json.dumps({"identities": {
        "claude": {"login": "claude-agent", "email": "claude-agent@console.example",
                   "token_file": "../other/token"}}}), encoding="utf-8")
    done = fixture.run("start", "--agent", "claude", "--title", "Bad path",
                       "--prompt-file", str(fixture.prompt), "--repo", "project", "--dry-run")
    assert done.returncode == 2
    assert "must be a path inside the session account's home" in done.stderr


def test_the_installation_file_supplies_the_account_the_console_and_the_host_label(tmp_path, monkeypatch):
    """With no environment override, launcher.json is where the account, home, console address
    and host label come from; a host that sets none of them is refused at start."""
    config = tmp_path / "etc"
    config.mkdir()
    monkeypatch.setenv("LO_CONSOLE_LAUNCHER_CONFIG_DIR", str(config))
    for name in ("LO_CONSOLE_LAUNCHER_BASE", "LO_CONSOLE_LAUNCHER_OWNER", "LO_CONSOLE_LAUNCHER_HOME"):
        monkeypatch.delenv(name, raising=False)
    empty = launcher.Paths()
    assert (empty.base, empty.owner, empty.home) == ("", "", "")
    with pytest.raises(launcher.Refused) as refused:
        empty.require_installation()
    assert "run_as, console_url, home" in str(refused.value)
    (config / "launcher.json").write_text(json.dumps({
        "run_as": "operator", "home": "/home/operator",
        "console_url": "https://console.example/", "host_label": "build-host"}), encoding="utf-8")
    paths = launcher.Paths()
    assert (paths.base, paths.owner, paths.home, paths.host_label) == (
        "https://console.example", "operator", "/home/operator", "build-host")
    paths.require_installation()
