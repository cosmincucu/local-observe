"""the pieces that are not a page.

* ``local_observe/console/settings.py``: what the operator chose, the order of the terminal list,
  and its requirements as the text sent with a Chat message.
* ``local_observe/console/harness_plugins/console-trace``: The assistant's plugin that keeps what a tool
  returned and what the model thought, masked before it is cut and before it is written.
* ``local_observe/console/relay.py``: the relay reading that spool, and
  passing a turn's instructions on.

Every module is the SHIPPED file, loaded from the tree.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SETTINGS = REPO / "local_observe/console/settings.py"
PLUGIN = REPO / "local_observe/console/harness_plugins/console-trace/__init__.py"
RELAY = REPO / "local_observe/console/relay.py"
# Fixture values, not credentials: assembled so that no key-shaped literal sits in the file.
APP_TOKEN = "-".join(["fixture", "app", "side"] + ["0123456789"] * 3)   # gitleaks:allow
AGENT_KEY = "-".join(["fixture", "harness", "side"] + ["9876543210"] * 3)   # gitleaks:allow
PLANTED = "".join(["plant", "ed", "Value", "1952", "x" * 12])


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ── settings.py ────────────────────────────────────────────────────────────────

@pytest.fixture()
def held(tmp_path):
    module = _load("lo_console_settings_under_test", SETTINGS)
    memory = tmp_path / "memory"
    memory.mkdir()
    (memory / "USER.md").write_text("Prefers plain English.\n")
    clock = [1000.0]
    store = module.Settings(tmp_path / "data" / "settings.json",
                            server=lambda: [{"name": "X", "label": "x", "value": True}],
                            memory_dir=memory, memory_limits={"USER.md": 1375},
                            now=lambda: clock[0])
    return types.SimpleNamespace(module=module, store=store, clock=clock, tmp=tmp_path)


def test_a_new_install_follows_the_device_and_sends_no_instructions(held):
    view = held.store.view()
    assert view["prefs"] == {"mode": "system", "accent": "blue", "show_tools": False,
                             "show_reasoning": False}
    assert view["requirements"] == [] and held.store.instructions() == ""
    assert not (held.tmp / "data" / "settings.json").exists()      # a read writes nothing


def test_a_preference_is_saved_and_an_unknown_one_is_refused_whole(held):
    assert held.store.set_prefs({"mode": "light", "accent": "teal"})["prefs"]["mode"] == "light"
    with pytest.raises(held.module.SettingsError) as refused:
        held.store.set_prefs({"mode": "dark", "accent": "red"})
    assert refused.value.error == "invalid_accent"
    # Refused whole: the valid half of that request was not applied.
    assert held.store.light()["prefs"] == {"mode": "light", "accent": "teal",
                                            "show_tools": False, "show_reasoning": False}
    for body in ({}, {"colour": "blue"}, ["mode"], {"show_tools": "yes"}):
        with pytest.raises(held.module.SettingsError):
            held.store.set_prefs(body)


def test_the_accent_choices_are_none_of_the_state_colours(held):
    assert set(held.module.ACCENTS) == {"blue", "teal", "violet", "graphite"}


def test_a_file_someone_damaged_reads_as_defaults_not_as_an_error(held):
    path = held.tmp / "data" / "settings.json"
    path.parent.mkdir()
    path.write_text("{not json")
    assert held.store.light()["prefs"]["mode"] == "system"
    path.write_text(json.dumps({"prefs": {"mode": "neon"}, "terminal_order": ["../etc", 7],
                                "requirements": [{"id": "x", "text": "y"}]}))
    view = held.store.view()
    assert view["prefs"]["mode"] == "system" and view["terminal_order"] == []
    assert view["requirements"] == []


def _sessions(*names):
    return [{"name": name, "created": created, "activity": activity}
            for name, created, activity in names]


def test_rows_keep_the_place_the_owner_gave_them_whatever_was_typed_in_last(held):
    order_sessions = held.module.order_sessions
    # As the broker returns them: newest activity first.
    listed = [{"name": "host-b", "sessions": _sessions(("c", 30, 900), ("a", 10, 500),
                                                        ("b", 20, 100))}]
    held.store.set_terminal_order({"order": ["host-b/b", "host-b/a"]})
    out = order_sessions(listed, held.store.terminal_order())
    assert [s["name"] for s in out[0]["sessions"]] == ["b", "a", "c"]
    assert [s["placed"] for s in out[0]["sessions"]] == [True, True, False]
    # Activity moves; the rows do not.
    listed = [{"name": "host-b", "sessions": _sessions(("a", 10, 999), ("b", 20, 100),
                                                        ("c", 30, 50))}]
    out = order_sessions(listed, held.store.terminal_order())
    assert [s["name"] for s in out[0]["sessions"]] == ["b", "a", "c"]


def test_a_terminal_nobody_placed_goes_last_oldest_first_and_an_ended_one_keeps_its_row(held):
    order_sessions = held.module.order_sessions
    held.store.set_terminal_order({"order": ["host-b/b", "host-b/gone", "host-b/a"]})
    listed = [{"name": "host-b", "sessions": _sessions(("new2", 50, 900), ("new1", 40, 100),
                                                        ("a", 10, 5), ("b", 20, 5))}]
    out = order_sessions(listed, held.store.terminal_order())
    assert [s["name"] for s in out[0]["sessions"]] == ["b", "a", "new1", "new2"]
    # "gone" was ended; started again under its name, it is back between b and a.
    listed = [{"name": "host-b", "sessions": _sessions(("gone", 60, 999), ("a", 10, 5),
                                                        ("b", 20, 5))}]
    out = order_sessions(listed, held.store.terminal_order())
    assert [s["name"] for s in out[0]["sessions"]] == ["b", "gone", "a"]
    # The same name on another destination is another terminal.
    other = order_sessions([{"name": "host-d", "sessions": _sessions(("a", 1, 1), ("b", 2, 2))}],
                           held.store.terminal_order())
    assert [s["name"] for s in other[0]["sessions"]] == ["a", "b"]


@pytest.mark.parametrize("body", [{}, {"order": "host-b/a"}, {"order": ["host-b/a", "host-b/a"]},
                                  {"order": ["no-destination"]}, {"order": ["Host-B/A"]},
                                  {"order": ["host-b/a"], "more": 1},
                                  {"order": ["host-b/x%d" % n for n in range(65)]}])
def test_a_malformed_order_is_refused_and_the_held_one_stays(held, body):
    held.store.set_terminal_order({"order": ["host-b/a"]})
    with pytest.raises(held.module.SettingsError):
        held.store.set_terminal_order(body)
    assert held.store.terminal_order() == ["host-b/a"]


def test_requirements_become_one_framed_numbered_text_and_only_the_enabled_ones(held):
    view = held.store.add_requirement({"text": "  Answer in British\n English.  "})
    first = view["requirements"][0]
    assert first["text"] == "Answer in British English." and first["on"] is True
    view = held.store.add_requirement({"text": "Lead with the result."})
    second = view["requirements"][1]
    sent = held.store.instructions()
    assert sent.startswith(held.module.FRAME)
    assert sent.endswith("1. Answer in British English.\n2. Lead with the result.")
    # The frame is the safeguard: a preference, never a permission, and the rule wins.
    assert "never widen what you may do" in sent and "that rule wins" in sent
    held.store.change_requirement(first["id"], {"on": False})
    assert held.store.instructions().endswith("\n1. Lead with the result.")
    held.store.change_requirement(second["id"], {"remove": True})
    assert held.store.instructions() == ""
    assert [r["id"] for r in held.store.view()["requirements"]] == [first["id"]]


def test_every_change_to_a_requirement_is_in_the_history_newest_first(held):
    item = held.store.add_requirement({"text": "Answer in English."})["requirements"][0]
    held.clock[0] = 2000.0
    held.store.change_requirement(item["id"], {"text": "Answer in British English."})
    held.clock[0] = 3000.0
    held.store.change_requirement(item["id"], {"on": False})
    history = held.store.view()["history"]
    assert [(h["at"], h["what"]) for h in history] == [(3000.0, "switched off"),
                                                        (2000.0, "changed"), (1000.0, "added")]
    assert (history[1]["before"], history[1]["after"]) == ("Answer in English.",
                                                            "Answer in British English.")


def test_requirements_are_bounded_in_number_and_in_length(held):
    module = held.module
    with pytest.raises(module.SettingsError) as refused:
        held.store.add_requirement({"text": "x" * (module.REQUIREMENT_CHARS + 1)})
    assert refused.value.error == "too_long"
    for body in ({"text": "   "}, {"text": 7}, {}, {"text": "a", "on": True}):
        with pytest.raises(module.SettingsError):
            held.store.add_requirement(body)
    for n in range(module.REQUIREMENT_MAX):
        held.store.add_requirement({"text": "Requirement %d" % n})
    with pytest.raises(module.SettingsError) as refused:
        held.store.add_requirement({"text": "One too many"})
    assert (refused.value.status, refused.value.error) == (409, "too_many")
    # The whole text the assistant gets stays inside what the relay accepts as instructions.
    for item in held.store.view()["requirements"]:
        held.store.change_requirement(item["id"], {"text": "y" * module.REQUIREMENT_CHARS})
    relay = _relay_module()
    assert len(held.store.instructions()) <= relay.MAX_INSTRUCTIONS
    with pytest.raises(module.SettingsError) as refused:
        held.store.change_requirement("rq_000000000000", {"on": False})
    assert refused.value.status == 404


def test_the_assistants_own_memory_is_read_never_written_and_says_what_it_cannot_read(held):
    kept = held.store.view()["assistant"]
    assert kept["mounted"] is True
    user, memory = kept["files"]
    assert (user["name"], user["readable"], user["used"], user["limit"]) == ("USER.md", True, 23,
                                                                              1375)
    assert user["text"] == "Prefers plain English.\n"
    assert (memory["name"], memory["readable"]) == ("MEMORY.md", False)
    module = held.module
    absent = module.Settings(held.tmp / "s.json", memory_dir=held.tmp / "nowhere")
    assert absent.assistant() == {"mounted": False, "files": []}


def test_the_server_view_is_what_it_was_given_and_nothing_else(held):
    assert held.store.view()["server"] == [{"name": "X", "label": "x", "value": True}]


# ── layout notes ──────────────────────────────────────────────────

NOTE = {"verdict": "too_big", "view": "needs", "what": "Approve [button]",
        "where": "main > div.card > button.inbox-answer", "size": "361 x 52 px",
        "screen": "393 x 852 px, touch", "text": "a quarter less height"}


def test_a_layout_note_is_kept_with_what_the_browser_measured_and_changes_nothing_else(held):
    before = held.store.view()
    view = held.store.add_layout_note(dict(NOTE))
    (note,) = view["layout_notes"]
    assert note["id"].startswith("ln_") and note["created"] == 1000.0
    assert {k: note[k] for k in NOTE} == NOTE and note["other_what"] == ""
    assert view["limits"]["layout_notes"] == held.module.LAYOUT_NOTE_MAX
    for untouched in ("prefs", "requirements", "terminal_order", "history"):
        assert view[untouched] == before[untouched]
    assert held.store.instructions() == ""          # a layout note is never sent to the assistant


def test_a_move_needs_the_thing_it_goes_next_to_and_a_bare_note_needs_words(held):
    refused = held.module.SettingsError
    with pytest.raises(refused):
        held.store.add_layout_note(dict(NOTE, verdict="move_before"))
    with pytest.raises(refused):
        held.store.add_layout_note(dict(NOTE, verdict="note", text="  "))
    with pytest.raises(refused):
        held.store.add_layout_note(dict(NOTE, verdict="enormous"))
    with pytest.raises(refused):
        held.store.add_layout_note(dict(NOTE, colour="red"))
    with pytest.raises(refused):
        held.store.add_layout_note({k: v for k, v in NOTE.items() if k != "what"})
    assert held.store.view()["layout_notes"] == []
    moved = held.store.add_layout_note(dict(NOTE, verdict="move_after", other_what="Settings [button]",
                                            other_where="nav > button"))["layout_notes"][0]
    assert (moved["verdict"], moved["other_what"]) == ("move_after", "Settings [button]")


def test_layout_notes_are_cut_to_size_bounded_in_number_and_removable(held):
    long = held.store.add_layout_note(dict(NOTE, what="x" * 900, text="line one\nline\ttwo " + "y" * 900))
    note = long["layout_notes"][0]
    assert len(note["what"]) == 160 and len(note["text"]) == 280 and "\n" not in note["text"]
    for _ in range(held.module.LAYOUT_NOTE_MAX - 1):
        held.store.add_layout_note(dict(NOTE))
    with pytest.raises(held.module.SettingsError) as full:
        held.store.add_layout_note(dict(NOTE))
    assert full.value.status == 409
    with pytest.raises(held.module.SettingsError):
        held.store.change_layout_notes("ln_000000000000", {"remove": True})
    with pytest.raises(held.module.SettingsError):
        held.store.change_layout_notes(note["id"], {"clear": True})
    after = held.store.change_layout_notes(note["id"], {"remove": True})
    assert len(after["layout_notes"]) == held.module.LAYOUT_NOTE_MAX - 1
    assert held.store.change_layout_notes(None, {"clear": True})["layout_notes"] == []


def test_a_damaged_layout_note_costs_only_itself(held):
    held.store.add_layout_note(dict(NOTE))
    path = held.tmp / "data" / "settings.json"
    data = json.loads(path.read_text())
    data["layout_notes"] += [{"id": "nope", "verdict": "too_big"}, "text", {"id": "ln_0123456789ab", "verdict": "huge"},
                             {"id": "ln_0123456789ab", "verdict": "hide", "what": 7}]
    path.write_text(json.dumps(data))
    kept = held.store.view()["layout_notes"]
    assert [n["verdict"] for n in kept] == ["too_big", "hide"] and kept[1]["what"] == ""
    path.write_text(json.dumps(dict(data, layout_notes=True)))
    assert held.store.view()["layout_notes"] == [] and held.store.view()["prefs"]["mode"] == "system"


# ── the console-trace plugin ────────────────────────────────────────────────────────

@pytest.fixture()
def plugin(tmp_path, monkeypatch):
    """The shipped plugin with a stand-in for the assistant's redactor that masks one planted value."""
    agent = types.ModuleType("agent")
    redact = types.ModuleType("agent.redact")

    def redact_sensitive_text(text, *, force=False, **_):
        assert force is True, "the plugin must force masking: this is a safety boundary"
        return text.replace(PLANTED, "[REDACTED]")

    redact.redact_sensitive_text = redact_sensitive_text
    agent.redact = redact
    monkeypatch.setitem(sys.modules, "agent", agent)
    monkeypatch.setitem(sys.modules, "agent.redact", redact)
    monkeypatch.setenv("CONSOLE_TRACE_DIR", str(tmp_path / "spool"))
    module = _load("lo_console_trace_under_test", PLUGIN)
    return types.SimpleNamespace(module=module, spool=tmp_path / "spool")


def _chat(plugin, session="sess-1", turn="turn-1", iteration=1):
    plugin.module._on_stream_start(session_id=session, surface="api_server", turn_id=turn,
                                   iteration=iteration, model="m", provider="p")


def test_the_plugin_registers_the_four_hooks_its_manifest_names(plugin):
    seen = []
    plugin.module.register(types.SimpleNamespace(
        register_hook=lambda name, callback: seen.append((name, callable(callback)))))
    manifest = (PLUGIN.parent / "plugin.yaml").read_text()
    assert sorted(name for name, _ in seen) == ["on_stream_delta", "on_stream_end",
                                                "on_stream_start", "post_tool_call"]
    for name, is_callable in seen:
        assert is_callable and ("  - " + name) in manifest


@pytest.mark.parametrize("private", [True, False])
def test_relay_trace_modes_under_restrictive_umask(plugin, monkeypatch, private):
    module = plugin.module
    parent = plugin.spool.parent
    parent.chmod(0o700 if private else 0o755)
    monkeypatch.setattr(module, "LIVE_EVERY_S", 0.0)
    monkeypatch.setattr(module, "SESSION_MAX", 0)
    previous = os.umask(0o077)
    try:
        for iteration in (1, 2):
            _chat(plugin, iteration=iteration)
            module._on_post_tool_call(tool_name="read", result="sample", session_id="sess-1",
                                      tool_call_id="call")
            module._on_stream_delta(delta="sample", kind="reasoning", session_id="sess-1",
                                    surface="api_server", turn_id="turn-1", iteration=iteration)
            live = plugin.spool / "think" / "sess-1.live.json"
            assert live.stat().st_mode & 0o777 == (0o644 if private else 0o600)
            module._on_stream_end(session_id="sess-1", surface="api_server")
        assert parent.stat().st_mode & 0o777 == (0o700 if private else 0o755)
        for directory in (plugin.spool, plugin.spool / "think", plugin.spool / "tool"):
            assert directory.stat().st_mode & 0o777 == (0o755 if private else 0o700)
        for name in ("tool/call.json", "think/sess-1.jsonl"):
            assert (plugin.spool / name).stat().st_mode & 0o777 == (0o644 if private else 0o600)
    finally:
        os.umask(previous)


def test_trace_file_does_not_widen_existing_directories_or_follow_links(plugin):
    plugin.spool.mkdir(mode=0o700)
    target = plugin.spool / "tool"
    target.mkdir(mode=0o700)
    message = target / "existing.json"
    message.write_text("original")
    message.chmod(0o600)
    link = target / "other.json.new"
    link.symlink_to(message)
    with pytest.raises(OSError):
        plugin.module._write(target / "other.json", {})
    assert message.read_text() == "original"
    assert message.stat().st_mode & 0o777 == 0o600
    assert target.stat().st_mode & 0o777 == 0o700


def test_a_tool_result_is_kept_by_its_call_id_masked_before_it_is_cut(plugin):
    _chat(plugin)
    module = plugin.module
    # The planted value straddles the cut: masked first, no half of it can survive.
    text = "a" * (module.HEAD - 6) + PLANTED + "b" * 9000 + "the end"
    module._on_post_tool_call(tool_name="terminal", result=text, session_id="sess-1",
                              tool_call_id="chatcmpl-tool-aaaa", args={"command": "x"})
    kept = json.loads((plugin.spool / "tool" / "chatcmpl-tool-aaaa.json").read_text())
    assert kept["tool"] == "terminal" and len(kept["text"]) == module.HEAD
    assert kept["tail"].endswith("the end") and len(kept["tail"]) == module.TAIL
    assert kept["omitted"] == kept["len"] - module.HEAD - module.TAIL > 0
    assert "plant" not in json.dumps(kept) and "[REDACTED]"[:6] in kept["text"]
    # Readable by the relay, which has no capability to read past a file's mode.
    assert oct((plugin.spool / "tool" / "chatcmpl-tool-aaaa.json").stat().st_mode & 0o777) == "0o644"


def test_a_short_result_is_kept_whole_and_a_structured_one_as_json(plugin):
    _chat(plugin)
    plugin.module._on_post_tool_call(tool_name="read_file", result={"content": "hello"},
                                     session_id="sess-1", tool_call_id="call/../1")
    # The id is a file name, never a path.
    assert [p.name for p in (plugin.spool / "tool").iterdir()] == ["call_.._1.json"]
    kept = json.loads((plugin.spool / "tool" / "call_.._1.json").read_text())
    assert kept["text"] == '{"content": "hello"}' and kept["omitted"] == 0 and "tail" not in kept


def test_only_a_session_chat_started_is_recorded(plugin):
    module = plugin.module
    # A scheduled job or a Telegram turn: a tool result of a session no Chat run started.
    module._on_post_tool_call(tool_name="terminal", result="cron output", session_id="cron-9",
                              tool_call_id="call-cron")
    module._on_stream_start(session_id="tg-1", surface="telegram", turn_id="t", iteration=1)
    module._on_stream_delta(delta="thinking", kind="reasoning", session_id="tg-1",
                            surface="telegram")
    module._on_stream_end(session_id="tg-1", surface="telegram", final_text="", finished=True)
    module._on_post_tool_call(tool_name="terminal", result="x", session_id="tg-1",
                              tool_call_id="call-tg")
    assert not plugin.spool.exists() or not any(plugin.spool.rglob("*.json*"))


def test_thinking_is_gathered_per_model_response_and_the_reply_text_is_not(plugin):
    module = plugin.module
    _chat(plugin, turn="turn-1", iteration=1)
    for piece in ("Check ", "the disk ", "first: " + PLANTED):
        module._on_stream_delta(delta=piece, kind="reasoning", session_id="sess-1",
                                surface="api_server", turn_id="turn-1", iteration=1)
    module._on_stream_delta(delta="The reply itself.", kind="text", session_id="sess-1",
                            surface="api_server")
    module._on_stream_end(session_id="sess-1", surface="api_server", final_text="x",
                          finished=True, error=None)
    _chat(plugin, turn="turn-1", iteration=2)          # a response with no thinking at all
    module._on_stream_end(session_id="sess-1", surface="api_server", final_text="x",
                          finished=True, error=None)
    lines = (plugin.spool / "think" / "sess-1.jsonl").read_text().splitlines()
    assert len(lines) == 1
    block = json.loads(lines[0])
    assert block["id"] == "turn-1:1" and block["text"] == "Check the disk first: [REDACTED]"
    assert "The reply itself." not in lines[0] and block["end"] >= block["at"]
    assert not (plugin.spool / "think" / "sess-1.live.json").exists()


def test_thinking_still_in_progress_is_readable_and_gone_when_it_ends(plugin, monkeypatch):
    module = plugin.module
    monkeypatch.setattr(module, "LIVE_EVERY_S", 0.0)
    _chat(plugin)
    module._on_stream_delta(delta="So far", kind="reasoning", session_id="sess-1",
                            surface="api_server", turn_id="turn-1", iteration=1)
    live = json.loads((plugin.spool / "think" / "sess-1.live.json").read_text())
    assert live["live"] is True and live["text"] == "So far" and live["id"] == "turn-1:1"
    module._on_stream_end(session_id="sess-1", surface="api_server", final_text="",
                          finished=True, error=None)
    assert not (plugin.spool / "think" / "sess-1.live.json").exists()


def test_old_files_are_removed_and_a_hook_never_raises(plugin, monkeypatch):
    module = plugin.module
    _chat(plugin)
    module._on_post_tool_call(tool_name="t", result="x", session_id="sess-1", tool_call_id="old")
    stale = plugin.spool / "tool" / "old.json"
    past = time.time() - module.KEEP_S - 60
    os.utime(stale, (past, past))
    monkeypatch.setattr(module, "_last_prune", 0.0)
    module._prune(time.time())
    assert not stale.exists()
    # A spool that cannot be written costs the record, never the turn.
    monkeypatch.setenv("CONSOLE_TRACE_DIR", "/proc/definitely/not/writable")
    module._on_post_tool_call(tool_name="t", result="x", session_id="sess-1", tool_call_id="c2")
    module._on_stream_delta(delta="x", kind="reasoning", session_id="sess-1", surface="api_server")
    module._on_stream_end(session_id="sess-1", surface="api_server")


# ── the relay reading the spool, and passing instructions on ───────────────────

def _relay_module(monkeypatch=None, trace_dir: str = "", upstream: str = "http://127.0.0.1:9"):
    saved = {name: os.environ.get(name) for name in
             ("RELAY_TRACE_DIR", "RELAY_HARNESS_REDACTOR", "RELAY_AGENT_UPSTREAM", "RELAY_EVENTS",
              "RELAY_EVENTS_IDLE_S")}
    os.environ.update({"RELAY_TRACE_DIR": trace_dir, "RELAY_HARNESS_REDACTOR": "0",
                       "RELAY_AGENT_UPSTREAM": upstream, "RELAY_EVENTS": "1",
                       "RELAY_EVENTS_IDLE_S": "0.2"})
    try:
        return _load("console_chat_relay_spool_under_test", RELAY)
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def test_the_relay_reads_a_kept_result_by_call_id_and_masks_it_again(tmp_path):
    relay = _relay_module(trace_dir=str(tmp_path))
    (tmp_path / "tool").mkdir()
    (tmp_path / "tool" / "call_.._1.json").write_text(json.dumps({
        "at": 1.0, "tool": "terminal", "text": "export API_TOKEN=%s and more" % PLANTED,
        "tail": "the end", "len": 9000, "omitted": 4000, "extra": "never relayed"}))
    kept = relay.tool_output("call/../1")
    assert kept == {"text": "export API_TOKEN=[masked] and more", "tail": "the end",
                    "len": 9000, "omitted": 4000}
    assert relay.tool_output("no-such-call") is None and relay.tool_output("") is None
    # A file that is not the plugin's (too large, or not JSON) is nothing, not an error.
    (tmp_path / "tool" / "big.json").write_text("x" * (relay.TRACE_FILE_BYTES + 10))
    (tmp_path / "tool" / "bad.json").write_text("{nope")
    assert relay.tool_output("big") is None and relay.tool_output("bad") is None


def test_with_no_spool_directory_the_relay_adds_nothing(tmp_path):
    relay = _relay_module(trace_dir="")
    assert relay.tool_output("anything") is None and relay.thinking("sess", 0.0) == []


def test_the_relay_gives_this_runs_thinking_oldest_first_then_the_live_block(tmp_path):
    relay = _relay_module(trace_dir=str(tmp_path))
    think = tmp_path / "think"
    think.mkdir()
    lines = [{"id": "t:1", "at": 100.0, "text": "from an earlier run"},
             {"id": "t:2", "at": 200.0, "text": "first, token=%s" % PLANTED, "len": 30,
              "omitted": 0},
             {"id": "t:3", "at": 210.0, "text": "head", "tail": "tail", "len": 9000,
              "omitted": 3000},
             {"id": "t:4", "at": 220.0, "text": "   "}]
    (think / "sess-1.jsonl").write_text("\n".join(json.dumps(line) for line in lines)
                                        + "\nnot json\n")
    (think / "sess-1.live.json").write_text(json.dumps(
        {"id": "t:5", "at": 230.0, "live": True, "text": "still going"}))
    blocks = relay.thinking("sess-1", 150.0)
    assert [(b["id"], b.get("live", False)) for b in blocks] == [("t_2", False), ("t_3", False),
                                                                   ("t_5", True)]
    assert blocks[0]["text"] == "first, token=[masked]" and PLANTED not in json.dumps(blocks)
    assert (blocks[1]["tail"], blocks[1]["omitted"]) == ("tail", 3000)
    # A block that finished between the two reads is given once, as finished.
    (think / "sess-1.live.json").write_text(json.dumps(
        {"id": "t:3", "at": 210.0, "live": True, "text": "it"}))
    assert [b["id"] for b in relay.thinking("sess-1", 150.0)] == ["t_2", "t_3"]
    assert relay.thinking("another-session", 0.0) == []


class _Upstream:
    """The assistant's run API as far as these tests need it: a new run, its status, its events."""

    def __init__(self) -> None:
        self.posts: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                return

            def _json(self, status, obj):
                data = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                outer.posts.append(body)
                self._json(202, {"run_id": "run_" + "c" * 32, "status": "started"})

            def do_GET(self):  # noqa: N802
                if self.path.endswith("/events?last_seq=-1"):
                    event = {"event": "tool.completed", "run_id": "run_" + "c" * 32, "seq": 0,
                             "timestamp": 205.0, "tool": "terminal", "preview": "",
                             "tool_call_id": "call-1", "duration": 0, "error": False}
                    data = (": open\n\nid: 0\ndata: %s\n\n: stream closed\n\n"
                            % json.dumps(event)).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                self._json(200, {"run_id": "run_" + "c" * 32, "status": "running",
                                 "session_id": "sess-1", "created_at": 200.0})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]


@pytest.fixture()
def door(tmp_path):
    upstream = _Upstream()
    relay = _relay_module(trace_dir=str(tmp_path), upstream=upstream.url)
    relay.Relay.relay_token = APP_TOKEN
    relay.Relay.agent_key = AGENT_KEY
    server = ThreadingHTTPServer(("127.0.0.1", 0), relay.Relay)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def call(method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=15)
        try:
            sent = {"Authorization": "Bearer " + APP_TOKEN, **(headers or {})}
            payload = None if body is None else json.dumps(body).encode()
            if payload is not None:
                sent["Content-Type"] = "application/json"
            conn.request(method, path, body=payload, headers=sent)
            response = conn.getresponse()
            return response.status, json.loads(response.read() or b"{}")
        finally:
            conn.close()

    yield types.SimpleNamespace(call=call, upstream=upstream, relay=relay, spool=tmp_path)
    server.shutdown()
    server.server_close()
    upstream.server.shutdown()
    upstream.server.server_close()


def test_a_page_of_events_carries_the_kept_result_and_the_runs_thinking(door):
    (door.spool / "tool").mkdir()
    (door.spool / "tool" / "call-1.json").write_text(json.dumps(
        {"at": 204.0, "tool": "terminal", "text": "total 0", "len": 7, "omitted": 0}))
    (door.spool / "think").mkdir()
    (door.spool / "think" / "sess-1.jsonl").write_text(
        json.dumps({"id": "t:0", "at": 50.0, "text": "an earlier run's"}) + "\n"
        + json.dumps({"id": "t:1", "at": 201.0, "text": "List the folder."}) + "\n")
    status, page = door.call("GET", "/v1/runs/run_%s/events" % ("c" * 32))
    assert status == 200 and page["closed"] is True
    done = page["events"][0]
    assert (done["event"], done["output"], done["output_len"], done["output_omitted"]) == (
        "tool.completed", "total 0", 7, 0)
    assert [(b["id"], b["text"]) for b in page["thinking"]] == [("t_1", "List the folder.")]


def test_instructions_are_passed_on_bounded_and_nothing_else_is_let_through(door):
    key = {"Idempotency-Key": "settings-test-0001"}
    status, _ = door.call("POST", "/v1/runs", {"input": "hello", "instructions": "Be brief."}, key)
    assert status == 202 and door.upstream.posts[-1] == {"input": "hello",
                                                         "instructions": "Be brief."}
    status, _ = door.call("POST", "/v1/runs", {"input": "hello"}, key)
    assert status == 202 and door.upstream.posts[-1] == {"input": "hello"}
    asked = len(door.upstream.posts)
    for body in ({"input": "x", "instructions": "y" * (door.relay.MAX_INSTRUCTIONS + 1)},
                 {"input": "x", "instructions": ""}, {"input": "x", "instructions": ["a"]},
                 {"input": "x", "model": "another"}, {"input": "x", "tools": []}):
        status, answer = door.call("POST", "/v1/runs", body, key)
        assert status == 400, body
    assert len(door.upstream.posts) == asked          # a refusal never reached the assistant


def test_a_missing_result_is_waited_for_only_when_its_event_is_new(door, monkeypatch):
    """A page of old calls with nothing kept must not spend a third of a second on each."""
    waits = []
    real = door.relay.tool_output
    monkeypatch.setattr(door.relay, "tool_output",
                        lambda call_id, wait_s=0.0: (waits.append(wait_s), real(call_id, 0.0))[1])
    status, page = door.call("GET", "/v1/runs/run_%s/events" % ("c" * 32))
    # The fake's event is stamped 205.0, decades old: no wait, and no result invented.
    assert status == 200 and waits == [0.0] and "output" not in page["events"][0]
    monkeypatch.setattr(door.relay.time, "time", lambda: 205.5)
    status, page = door.call("GET", "/v1/runs/run_%s/events" % ("c" * 32))
    assert waits == [0.0, door.relay.TRACE_WAIT_S]



# ── one damaged field costs only itself ──────────────

@pytest.mark.parametrize("damaged", [
    {"terminal_order": True}, {"terminal_order": 7}, {"terminal_order": {"a": 1}},
    {"requirements": True}, {"requirements": "text"}, {"history": 3},
    {"rev": "abc"}, {"rev": [1]}, {"rev": None},
    {"requirements": [{"id": "r1234567", "text": "Be brief", "created": "yesterday", "updated": [1]}]},
])
def test_one_damaged_field_does_not_break_the_others(held, damaged):
    path = held.tmp / "data" / "settings.json"
    path.parent.mkdir()
    good = {"prefs": {"mode": "light", "accent": "teal"}, "terminal_order": ["host-b/fixes"],
            "rev": 4}
    path.write_text(json.dumps(dict(good, **damaged)))
    assert held.store.light()["prefs"]["mode"] == "light"      # appearance still reads
    view = held.store.view()
    assert view["prefs"]["accent"] == "teal"
    if "terminal_order" not in damaged:
        assert view["terminal_order"] == ["host-b/fixes"]
    else:
        assert view["terminal_order"] == []                     # only the damaged field defaults
    if "rev" not in damaged:
        assert view["rev"] == 4
    assert isinstance(held.store.instructions(), str)


def test_a_bad_timestamp_on_a_requirement_keeps_the_requirement(held):
    made = held.store.add_requirement({"text": "Be brief"})
    rid = made["requirements"][0]["id"]
    path = held.tmp / "data" / "settings.json"
    stored = json.loads(path.read_text())
    stored["requirements"][0].update(created="yesterday", updated=True)
    stored["rev"] = "seven"
    path.write_text(json.dumps(stored))
    listed = held.store.view()["requirements"]
    assert [(r["id"], r["text"]) for r in listed] == [(rid, "Be brief")]
    assert listed[0]["created"] == 0.0 and listed[0]["updated"] == 0.0
    assert "Be brief" in held.store.instructions()
