"""Pi as a third agent of ``local_observe/console/launcher.py``, and the early stops.

Pi is offered as a session agent, with guards against a session that wastes time. These tests drive the SHIPPED file and start no agent:

  * Pi is an agent the launcher accepts, with its own forge identity and a 30-minute default wall
    clock that the assistant may raise to the same 60 minutes as every session;
  * the Pi command is print mode with one JSON event per line, the ask-owner extension, the
    effort the assistant asked for, the inbox variables in the environment and no spending flag;
  * a line of Pi's log becomes the same plain activity lines the other agents produce;
  * each early stop fires on its own pattern and on nothing else: silence, one step that never
    ends, the same step repeated, too many steps, a long time without a changed file;
  * none of them counts the time a session waits for the operator's answer to a question;
  * Claude Code and Codex have no guard at all, so their limits are exactly what they were;
  * a stop by a guard ends the process, is recorded with its reason and reads as such.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pathlib
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO / "local_observe" / "console" / "launcher.py"


def load_module():
    spec = importlib.util.spec_from_file_location("console_launcher_pi", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


launcher = load_module()

#: The same reason, word for word, as test_launcher.py gives for its lifecycle cases.
NEEDS_POSIX = ("the session supervisor starts `timeout` in its own process group and hands the "
               "single-session lock to a child by file descriptor; Windows has neither, and the "
               "Linux CI runner runs this case")
needs_posix = pytest.mark.skipif(os.name != "posix", reason=NEEDS_POSIX)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def tick(self, seconds: float) -> None:
        self.now += seconds


def start(call: str, tool: str, **args) -> str:
    return json.dumps({"type": "tool_execution_start", "toolCallId": call, "toolName": tool,
                       "args": args})


def end(call: str, tool: str, error: bool = False, text: str = "") -> str:
    return json.dumps({"type": "tool_execution_end", "toolCallId": call, "toolName": tool,
                       "isError": error,
                       "result": {"content": [{"type": "text", "text": text}]}})


def guard(clock, changed=lambda: False, **limits):
    base = dict(launcher.GUARDS["pi"])
    base.update(limits)
    return launcher.SessionGuard(base, clock=clock, changed=changed)


# ── Pi is an agent ──────────────────────────────────────────────────────────────────────────

def test_pi_is_an_agent_with_its_own_identity():
    assert launcher.AGENTS == ("claude", "codex", "pi")
    assert not hasattr(launcher, "GIT_IDENTITIES")      # who it is comes from launcher.json


def test_the_owners_limits_did_not_move():
    assert launcher.MAX_MINUTES == 60 and launcher.MAX_BUDGET_USD == 5.0
    assert launcher.PI_DEFAULT_MINUTES == 30 <= launcher.MAX_MINUTES


CONTRACT = {"schema_version": 1, "base_url": "https://gateway.example/v1", "model": "local-main",
            "chat_models": ["local-main", "local-second"]}


def pi_table(tmp_path, providers):
    """Pi's own provider table in the fixture home, as `pi` would read it."""
    home = tmp_path / "home" / ".pi" / "agent"
    home.mkdir(parents=True, exist_ok=True)
    (home / "models.json").write_text(json.dumps({"providers": providers}))


def plan_for(monkeypatch, tmp_path, agent, minutes=None, model=""):
    monkeypatch.setenv("LO_CONSOLE_LAUNCHER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LO_CONSOLE_LAUNCHER_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("LO_CONSOLE_LAUNCHER_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("LO_CONSOLE_LAUNCHER_RELEASE_DIR", str(tmp_path / "release"))
    (tmp_path / "release").mkdir(exist_ok=True)
    (tmp_path / "release" / "model-gateway.json").write_text(json.dumps(CONTRACT))
    (tmp_path / "config").mkdir(exist_ok=True)
    (tmp_path / "config" / "launcher.json").write_text(json.dumps({
        "run_as": "operator", "console_url": "https://console.example", "identities": {
            "pi": {"login": "pi-agent", "email": "pi-agent@console.example",
                   "token_file": ".pi/pi-agent.pat"},
            "claude": {"login": "claude-agent", "email": "claude-agent@console.example",
                       "token_file": ".claude/claude-agent.pat"},
            "codex": {"login": "codex-agent", "email": "codex-agent@console.example",
                      "token_file": ".codex/codex-agent.pat"}}}))
    paths = launcher.Paths()
    monkeypatch.setattr(launcher, "read_prompt", lambda path: "Do the task.")
    monkeypatch.setattr(launcher, "resolve_repo", lambda paths, name: str(tmp_path / "repo"))
    monkeypatch.setattr(launcher, "read_preamble", lambda paths, plan: "PREAMBLE")
    args = argparse.Namespace(agent=agent, title="A title", prompt_file="unused", repo="project",
                              budget_usd="5", minutes=minutes, model=model, effort="medium",
                              request_id="", retry_request=False, dry_run=True)
    plan = launcher.validate(paths, args)
    plan["dry_run"] = True
    return paths, plan


def test_pi_runs_thirty_minutes_unless_the_assistant_asks_for_more(monkeypatch, tmp_path):
    _, plan = plan_for(monkeypatch, tmp_path, "pi")
    assert plan["minutes"] == 30 and plan["budget_enforced"] is False
    assert plan["branch"].startswith("pi-agent/session-pi-")
    _, asked = plan_for(monkeypatch, tmp_path, "pi", minutes="60")
    assert asked["minutes"] == 60
    with pytest.raises(launcher.Refused):
        plan_for(monkeypatch, tmp_path, "pi", minutes="61")


def test_the_other_agents_keep_their_sixty_minute_default(monkeypatch, tmp_path):
    for agent in ("claude", "codex"):
        _, plan = plan_for(monkeypatch, tmp_path, agent)
        assert plan["minutes"] == 60
    parsed = launcher.build_parser().parse_args(
        ["start", "--agent", "pi", "--title", "t", "--prompt-file", "p", "--repo", "project"])
    assert parsed.minutes is None


def test_the_pi_command(monkeypatch, tmp_path):
    paths, plan = plan_for(monkeypatch, tmp_path, "pi")
    argv, env = launcher.pi_argv(paths, plan)
    assert argv[1:5] == ["-p", "--mode", "json", "--no-session"]
    assert argv[argv.index("--extension") + 1] == paths.pi_extension
    assert paths.pi_extension.endswith("ask-owner.ts")
    assert argv[argv.index("--thinking") + 1] == "medium"
    # the provider and the model are always named; Pi's defaults decide nothing.
    assert argv[argv.index("--provider") + 1] == "local"
    assert argv[argv.index("--model") + 1] == "local-main" == plan["model"]
    joined = " ".join(argv)
    assert "budget" not in joined and "dangerously" not in joined
    # The inbox variables the extension reads, as paths and names only.
    for key in ("LO_CONSOLE_WORKER_BASE", "LO_CONSOLE_WORKER_TOKEN_FILE", "LO_CONSOLE_WORKER_STATE_FILE",
                "LO_CONSOLE_WORKER_CLIENT", "LO_CONSOLE_INBOX_PYTHON"):
        assert env.get(key), key
    assert env["LO_CONSOLE_WORKER_AGENT_KIND"] == "pi"
    assert env["GIT_AUTHOR_NAME"] == "pi-agent" and env["GIT_TERMINAL_PROMPT"] == "0"
    paths, plan = plan_for(monkeypatch, tmp_path, "pi", model="local-second")
    argv, _ = launcher.pi_argv(paths, plan)
    assert argv[argv.index("--model") + 1] == "local-second"


# ── a Pi session is local because the launcher says so ──────────

def test_a_model_the_gateway_does_not_list_is_refused_before_anything_exists(monkeypatch, tmp_path):
    for invented in ("gpt-6-astra", "anthropic/claude-fable-5-2", "host-model"):
        with pytest.raises(launcher.Refused) as refused:
            plan_for(monkeypatch, tmp_path, "pi", model=invented)
        assert "not one of the installation's local models" in str(refused.value)
        assert "Nothing was started" in str(refused.value)
    assert not (tmp_path / "state").exists() and not (tmp_path / "home" / "git").exists()


def test_the_other_agents_models_are_not_judged_by_the_gateway_contract(monkeypatch, tmp_path):
    _, plan = plan_for(monkeypatch, tmp_path, "codex", model="gpt-6-astra")
    assert plan["model"] == "gpt-6-astra"


def test_without_a_gateway_contract_there_is_no_pi_session(monkeypatch, tmp_path):
    plan_for(monkeypatch, tmp_path, "pi")
    (tmp_path / "release" / "model-gateway.json").write_text("{}")
    with pytest.raises(launcher.Refused) as refused:
        launcher.validate(launcher.Paths(), argparse.Namespace(
            agent="pi", title="t", prompt_file="p", repo="project", budget_usd="5", minutes=None,
            model="", effort="high", request_id="", retry_request=False, dry_run=True))
    assert "gateway contract" in str(refused.value)


def test_an_unrelated_default_provider_does_not_redirect_a_pi_session(monkeypatch, tmp_path):
    """The reviewer's acceptance check: Pi's table has another provider as well, and it is the
    one Pi would pick by default. The command still names the gateway and one of its models."""
    pi_table(tmp_path, {"elsewhere": {"baseUrl": "https://api.elsewhere.example/v1"},
                        "local": {"baseUrl": "https://gateway.example/v1/"}})
    for asked, want in (("", "local-main"), ("local-second", "local-second")):
        paths, plan = plan_for(monkeypatch, tmp_path, "pi", model=asked)
        plan["dry_run"] = False
        (tmp_path / "release" / "ask-owner.ts").write_text("// extension")
        monkeypatch.setattr(launcher, "agent_program", lambda *a, **k: "/usr/bin/pi")
        argv, _ = launcher.pi_argv(paths, plan)
        assert argv[argv.index("--provider") + 1] == "local"
        assert argv[argv.index("--model") + 1] == want


@pytest.mark.parametrize("providers, words", [
    ({"elsewhere": {"baseUrl": "https://api.elsewhere.example/v1"}}, "nothing for it"),
    ({"local": {"baseUrl": "https://api.elsewhere.example/v1"}}, "api.elsewhere.example"),
])
def test_a_host_whose_pi_does_not_reach_the_gateway_is_refused(monkeypatch, tmp_path, providers, words):
    pi_table(tmp_path, providers)
    paths, plan = plan_for(monkeypatch, tmp_path, "pi")
    with pytest.raises(launcher.Refused) as refused:
        launcher.pi_argv(paths, plan)
    assert words in str(refused.value) and "Nothing was started" in str(refused.value)


def test_a_real_start_is_refused_without_the_extension(monkeypatch, tmp_path):
    paths, plan = plan_for(monkeypatch, tmp_path, "pi")
    plan["dry_run"] = False
    pi_table(tmp_path, {"local": {"baseUrl": "https://gateway.example/v1"}})
    with pytest.raises(launcher.Refused) as refused:
        launcher.pi_argv(paths, plan)
    assert "ask-owner.ts" in str(refused.value) and "Nothing was started" in str(refused.value)


def test_build_command_wraps_pi_like_the_others(monkeypatch, tmp_path):
    paths, plan = plan_for(monkeypatch, tmp_path, "pi")
    command = launcher.build_command(paths, plan)
    assert "30m" in command["argv"] and "--mode" in command["argv"]
    assert command["cwd"] == plan["worktree"]


# ── Pi's log as activity ────────────────────────────────────────────────────────────────────

def test_pi_events_become_activity_lines():
    line = launcher.activity_from_line
    assert line("pi", start("a", "bash", command="scripts/ci-local.sh")) == \
        [("command", "scripts/ci-local.sh")]
    assert line("pi", start("b", "edit", path="docs/x.md", oldText="a", newText="b")) == \
        [("edit", "docs/x.md")]
    assert line("pi", start("c", "write", path="out.txt", content="done")) == [("edit", "out.txt")]
    assert line("pi", start("d", "read", path="AGENTS.md")) == [("read", "AGENTS.md")]
    assert line("pi", start("e", "ask_owner", question="Which one?")) == \
        [("tool", "ask_owner question=Which one?")]
    assert line("pi", end("a", "bash", error=True, text="exit 2\nmore")) == \
        [("result", "failed: exit 2")]
    assert line("pi", end("a", "bash", text="fine")) == []
    said = json.dumps({"type": "message_end", "message": {
        "role": "assistant", "content": [{"type": "text", "text": "Done: one file changed."}]}})
    assert line("pi", said) == [("say", "Done: one file changed.")]


def test_what_pi_streams_and_echoes_is_not_shown():
    line = launcher.activity_from_line
    system = json.dumps({"type": "message_end", "message": {"role": "system", "content": ""}})
    update = json.dumps({"type": "message_update",
                         "assistantMessageEvent": {"type": "text_delta", "delta": "x"}})
    for quiet in (system, update, json.dumps({"type": "turn_start"}), "not json at all"):
        assert line("pi", quiet) == []


def test_a_token_shaped_command_is_masked_for_pi_too():
    secret = "a1b2c3d4e5f6" + "a1b2c3d4e5f6" + "a1b2c3d4e5f6"       # gitleaks:allow
    pairs = launcher.activity_from_line("pi", start("a", "bash", command="curl -H " + secret))
    assert pairs and secret not in pairs[0][1] and launcher.MASKED in pairs[0][1]


# ── the early stops ─────────────────────────────────────────────────────────────────────────

def test_only_pi_is_guarded():
    assert set(launcher.GUARDS) == {"pi"}
    assert launcher.SessionGuard.for_agent("claude") is None
    assert launcher.SessionGuard.for_agent("codex") is None
    assert launcher.SessionGuard.for_agent("pi") is not None
    assert launcher.GUARDS["pi"] == {"silence_s": 300, "tool_s": 900, "repeat": 5, "steps": 150,
                                     "no_change_s": 900}


def test_a_session_at_work_is_left_alone():
    clock = Clock()
    watch = guard(clock, changed=lambda: True)
    for n in range(40):
        watch.see_line(start(f"c{n}", "bash", command=f"step {n}"))
        clock.tick(20)
        watch.see_line(end(f"c{n}", "bash"))
        clock.tick(10)
        assert watch.check() == ""


def test_silence_with_no_step_in_progress_stops_it():
    clock = Clock()
    watch = guard(clock, changed=lambda: True)
    watch.see_line(json.dumps({"type": "turn_start"}))
    clock.tick(299)
    assert watch.check() == ""
    clock.tick(2)
    assert watch.check() == "it did nothing for 5 minutes"
    assert watch.tripped == "it did nothing for 5 minutes"


def test_a_long_command_is_not_silence_but_has_its_own_limit():
    clock = Clock()
    watch = guard(clock, changed=lambda: True)
    watch.see_line(start("a", "bash", command="scripts/ci-local.sh"))
    clock.tick(600)                      # ten quiet minutes inside one command: CI takes seven
    assert watch.check() == ""
    clock.tick(301)
    assert watch.check() == "one step ran for more than 15 minutes"


def test_the_same_step_five_times_in_a_row_stops_it():
    clock = Clock()
    watch = guard(clock, changed=lambda: True)
    for n in range(4):
        watch.see_line(start(f"c{n}", "bash", command="pytest -q"))
        watch.see_line(end(f"c{n}", "bash"))
        assert watch.check() == ""
    watch.see_line(start("c4", "bash", command="pytest -q"))
    assert watch.check() == "it repeated the same step 5 times in a row"


def test_a_different_step_in_between_resets_the_count():
    clock = Clock()
    watch = guard(clock, changed=lambda: True)
    for n in range(12):
        command = "pytest -q" if n % 4 else "git status"
        watch.see_line(start(f"c{n}", "bash", command=command))
        watch.see_line(end(f"c{n}", "bash"))
        assert watch.check() == ""


def test_too_many_steps_stops_it():
    clock = Clock()
    watch = guard(clock, changed=lambda: True, steps=10)
    for n in range(10):
        watch.see_line(start(f"c{n}", "bash", command=f"step {n}"))
        watch.see_line(end(f"c{n}", "bash"))
    assert watch.check() == ""
    watch.see_line(start("c10", "bash", command="one more"))
    assert watch.check() == "it took more than 10 steps"


def test_fifteen_minutes_without_a_changed_file_stops_it():
    clock = Clock()
    asked = []
    watch = guard(clock, changed=lambda: asked.append(1) or False)
    for n in range(31):                  # busy, varied, and changing nothing
        watch.see_line(start(f"c{n}", "read", path=f"file{n}.md"))
        watch.see_line(end(f"c{n}", "read"))
        clock.tick(30)
        if n < 29:
            assert watch.check() == "" and not asked
    assert watch.check() == "it worked for 15 minutes without changing a file"


def test_one_changed_file_settles_that_question_for_good():
    clock = Clock()
    asked = []
    watch = guard(clock, changed=lambda: asked.append(1) or True)
    for n in range(80):
        watch.see_line(start(f"c{n}", "read", path=f"file{n}.md"))
        watch.see_line(end(f"c{n}", "read"))
        clock.tick(30)
        assert watch.check() == ""
    assert len(asked) == 1               # git was asked once, not on every tick after it


def test_waiting_for_the_operator_is_never_counted():
    clock = Clock()
    watch = guard(clock)                 # nothing has changed in the worktree
    watch.see_line(start("q", "ask_owner", question="Delete the only copy?"))
    clock.tick(10 * 3600)                # ten hours
    assert watch.asking() and watch.check() == ""
    watch.see_line(end("q", "ask_owner", text="No"))
    assert watch.steps == 0              # a question is not a step of work
    assert watch.check() == ""           # and neither clock starts with ten hours on it
    clock.tick(299)
    assert watch.check() == ""
    clock.tick(700)
    assert watch.check() == "it did nothing for 5 minutes"


def test_a_guard_that_tripped_keeps_its_first_reason():
    clock = Clock()
    watch = guard(clock, changed=lambda: True)
    clock.tick(301)
    first = watch.check()
    watch.see_line(start("a", "bash", command="late"))
    assert watch.check() == first == watch.tripped


# ── a stop by a guard, end to end in the supervisor ────────────────────────────────────────

class Feed:
    def __init__(self, guard) -> None:
        self.guard = guard
        self.ticks = 0

    def tick(self):
        self.ticks += 1
        return {}


class Tripped:
    tripped = ""

    def check(self):
        self.tripped = "it did nothing for 5 minutes"
        return self.tripped


class Quiet:
    tripped = ""

    def check(self):
        return ""


class Broken:
    tripped = ""

    def check(self):
        raise RuntimeError("the guard itself failed")


@needs_posix
def test_the_supervisor_ends_a_session_a_guard_gave_up_on():
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                               start_new_session=True)
    feed = Feed(Tripped())
    code, timed_out = launcher.supervise(process, 30, feed, interval=0.2)
    assert (code, timed_out) == (launcher.GUARD_EXIT, False)
    assert process.poll() is not None and feed.ticks == 1


@needs_posix
def test_a_quiet_or_broken_guard_changes_nothing():
    for stand_in in (Quiet(), Broken()):
        process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.6)"],
                                   start_new_session=True)
        code, timed_out = launcher.supervise(process, 30, Feed(stand_in), interval=0.2)
        assert (code, timed_out) == (0, False)


def test_the_last_line_says_why():
    note = launcher.outcome_note(launcher.GUARD_EXIT, False, False, "it did nothing for 5 minutes")
    assert note == "stopped early by the launcher: it did nothing for 5 minutes"
    assert launcher.outcome_note(0, False) == "finished"
    assert launcher.outcome_note(1, True, False, "ignored") == "stopped"


def test_an_unreadable_worktree_never_stops_a_session(tmp_path):
    paths = launcher.Paths()
    assert launcher.worktree_changed(paths, "") is True
    assert launcher.worktree_changed(paths, str(tmp_path / "missing")) is True


def test_the_spending_number_is_explained_in_each_agents_own_words():
    assert "Pi runs on the local models" in launcher.unenforced_budget_note("pi")
    assert "Codex has no spending cap" in launcher.unenforced_budget_note("codex")
