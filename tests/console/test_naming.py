"""The assistant's display name: where it comes from, what is refused, and that a rename
changes presentation only."""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]


@pytest.fixture()
def naming(tmp_path, monkeypatch):
    monkeypatch.setenv("LO_CONSOLE_SETTINGS_FILE", str(tmp_path / "console.json"))
    monkeypatch.delenv("LO_CONSOLE_ASSISTANT_NAME", raising=False)
    spec = importlib.util.spec_from_file_location(
        "console_naming_under_test", REPO / "local_observe" / "console" / "naming.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_fresh_installation_shows_the_default(naming):
    assert naming.display_name() == "Assistant"
    assert naming.presentation() == {
        "product": "local-observe Console",
        "assistant": {"id": "assistant", "display_name": "Assistant"}}


def test_the_environment_supplies_the_name_setup_recorded(naming, monkeypatch):
    monkeypatch.setenv("LO_CONSOLE_ASSISTANT_NAME", "  Ada ")
    assert naming.display_name() == "Ada"


def test_an_unusable_environment_name_falls_back_to_the_default(naming, monkeypatch):
    monkeypatch.setenv("LO_CONSOLE_ASSISTANT_NAME", "two\nlines")
    assert naming.display_name() == "Assistant"


def test_a_rename_wins_over_the_environment_and_keeps_the_identifier(naming, monkeypatch):
    monkeypatch.setenv("LO_CONSOLE_ASSISTANT_NAME", "Ada")
    assert naming.rename("Grace") == "Grace"
    assert naming.display_name() == "Grace"
    assert naming.presentation()["assistant"]["id"] == "assistant"


def test_a_rename_keeps_other_settings_and_is_private_to_the_service(naming):
    path = naming.settings_file()
    path.write_text(json.dumps({"other": {"kept": True}, "assistant": {"note": "kept"}}))
    naming.rename("Lin")
    stored = json.loads(path.read_text())
    assert stored == {"other": {"kept": True}, "assistant": {"note": "kept", "display_name": "Lin"}}
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert not path.with_name(path.name + ".new").exists()


def test_a_change_on_disk_is_seen_without_a_restart(naming):
    path = naming.settings_file()
    naming.rename("First")
    assert naming.display_name() == "First"
    path.write_text(json.dumps({"assistant": {"display_name": "Second one"}}))
    os.utime(path, ns=(1, 1))      # a different modification time, whatever the clock's grain
    assert naming.display_name() == "Second one"


@pytest.mark.parametrize("content", ["", "{", "[]", '{"assistant": "x"}',
                                     '{"assistant": {"display_name": ""}}',
                                     '{"assistant": {"display_name": "<b>x</b>"}}'])
def test_a_malformed_settings_file_is_no_setting(naming, content):
    naming.settings_file().write_text(content)
    assert naming.display_name() == "Assistant"


@pytest.mark.parametrize("bad", [None, 7, "", "   ", "x" * 41, "a\nb", "a\tb", "a‮b",
                                 "<script>", "a\u0000b", "a b"])
def test_names_that_cannot_be_shown_safely_are_refused(naming, bad):
    with pytest.raises(naming.NameRefused):
        naming.rename(bad)
    assert not naming.settings_file().exists()


def test_a_name_at_the_limit_and_in_another_script_is_accepted(naming):
    assert naming.rename("x" * 40) == "x" * 40
    assert naming.rename("Ассистент") == "Ассистент"
    assert naming.rename("Café") == "Café"       # stored composed
