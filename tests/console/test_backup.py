"""The console's checkpoint tool: a consistent copy while the console writes, a manifest that
catches any change, and a restore that refuses to overwrite state by accident."""
from __future__ import annotations

import importlib.util
import json
import pathlib
import sqlite3

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]


@pytest.fixture()
def backup():
    spec = importlib.util.spec_from_file_location(
        "console_backup_under_test", REPO / "local_observe" / "console" / "backup.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _database(path: pathlib.Path, version: int, rows: int) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, text TEXT)")
    conn.executemany("INSERT INTO items (text) VALUES (?)", [("row %d" % n,) for n in range(rows)])
    conn.execute(f"PRAGMA user_version = {version}")
    conn.commit()
    return conn


@pytest.fixture()
def data(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    # Left open on purpose: committed rows are still in the write-ahead log, as on a live console.
    open_connections = [_database(root / "inbox.sqlite3", 3, 5),
                        _database(root / "chat.sqlite3", 4, 7)]
    (root / "subscriptions.json").write_text('{"phone": {"endpoint": "https://push.example/x"}}')
    (root / "vapid.json").write_text('{"public": "PUB", "private": "fixture-private"}')
    (root / "console.json").write_text('{"assistant": {"display_name": "Ada"}}')
    yield root
    for conn in open_connections:
        conn.close()


def _rows(path: pathlib.Path) -> int:
    conn = sqlite3.connect(path)
    try:
        return conn.execute("SELECT COUNT(*) FROM items").fetchone()[0]
    finally:
        conn.close()


def test_a_checkpoint_of_a_running_console_holds_every_committed_row(backup, data, tmp_path):
    out = tmp_path / "checkpoint"
    manifest = backup.create(data, out)
    assert manifest["databases"] == {"inbox.sqlite3": 3, "chat.sqlite3": 4}
    assert sorted(manifest["files"]) == ["chat.sqlite3", "console.json", "inbox.sqlite3",
                                         "subscriptions.json", "vapid.json"]
    assert (_rows(out / "inbox.sqlite3"), _rows(out / "chat.sqlite3")) == (5, 7)
    assert not list(out.glob("*-wal")), "the copy is one standalone file per database"
    assert (out.stat().st_mode & 0o777) == 0o700
    assert ((out / "vapid.json").stat().st_mode & 0o777) == 0o600
    assert backup.verify(out) == manifest


def test_a_checkpoint_is_always_a_new_directory(backup, data, tmp_path):
    out = tmp_path / "checkpoint"
    backup.create(data, out)
    with pytest.raises(backup.Refused, match="already exists"):
        backup.create(data, out)
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(backup.Refused, match="holds none of the console's state"):
        backup.create(empty, tmp_path / "nothing")
    assert not (tmp_path / "nothing").exists()


@pytest.mark.parametrize("damage", ["edit", "remove", "add", "corrupt"])
def test_any_change_after_the_checkpoint_fails_verification(backup, data, tmp_path, damage):
    out = tmp_path / "checkpoint"
    backup.create(data, out)
    if damage == "edit":
        (out / "console.json").write_text('{"assistant": {"display_name": "Eve"}}')
    elif damage == "remove":
        (out / "subscriptions.json").unlink()
    elif damage == "add":
        (out / "extra.txt").write_text("not part of the checkpoint")
    else:
        raw = bytearray((out / "chat.sqlite3").read_bytes())
        raw[100:200] = b"\x00" * 100
        (out / "chat.sqlite3").write_bytes(bytes(raw))
    with pytest.raises(backup.Refused):
        backup.verify(out)


def test_restore_verifies_first_and_does_not_overwrite_state_unasked(backup, data, tmp_path):
    out = tmp_path / "checkpoint"
    backup.create(data, out)
    fresh = tmp_path / "fresh"
    backup.restore(out, fresh, replace=False)
    assert (_rows(fresh / "inbox.sqlite3"), _rows(fresh / "chat.sqlite3")) == (5, 7)
    assert json.loads((fresh / "console.json").read_text())["assistant"]["display_name"] == "Ada"
    # A data directory that already holds a database is left alone unless told otherwise.
    later = sqlite3.connect(fresh / "chat.sqlite3")
    later.execute("INSERT INTO items (text) VALUES ('written after the checkpoint')")
    later.commit()
    later.close()
    with pytest.raises(backup.Refused, match="--replace"):
        backup.restore(out, fresh, replace=False)
    assert _rows(fresh / "chat.sqlite3") == 8
    backup.restore(out, fresh, replace=True)
    assert _rows(fresh / "chat.sqlite3") == 7
    # A damaged checkpoint restores nothing.
    (out / "vapid.json").write_text("{}")
    with pytest.raises(backup.Refused):
        backup.restore(out, tmp_path / "other", replace=False)
    assert not (tmp_path / "other" / "chat.sqlite3").exists()


def test_the_command_line_reports_what_it_did_and_refuses_with_a_sentence(backup, data, tmp_path, capsys):
    out = tmp_path / "checkpoint"
    assert backup.main(["create", "--data", str(data), "--output", str(out)]) == 0
    said = json.loads(capsys.readouterr().out)
    assert said["ok"] is True and said["files"] == 5 and said["databases"]["chat.sqlite3"] == 4
    assert backup.main(["verify", "--checkpoint", str(out)]) == 0
    capsys.readouterr()
    assert backup.main(["create", "--data", str(data), "--output", str(out)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert backup.main(["restore", "--checkpoint", str(out), "--data", str(data)]) == 2
    assert "--replace" in capsys.readouterr().err



def _first_row(path: pathlib.Path) -> str:
    conn = sqlite3.connect(path)
    try:
        return conn.execute("SELECT text FROM items ORDER BY id LIMIT 1").fetchone()[0]
    finally:
        conn.close()


@pytest.fixture()
def installed(backup, data, tmp_path):
    """A checkpoint of nine-row databases, and a data directory holding different, valid state."""
    out = tmp_path / "checkpoint"
    backup.create(data, out)
    target = tmp_path / "in-use"
    target.mkdir()
    for name, rows in (("inbox.sqlite3", 2), ("chat.sqlite3", 3)):
        conn = _database(target / name, 3 if name.startswith("inbox") else 4, rows)
        conn.execute("UPDATE items SET text='kept ' || text")
        conn.commit()
        conn.close()
    (target / "console.json").write_text('{"assistant": {"display_name": "Before"}}')
    return out, target


def _as_before(target: pathlib.Path) -> None:
    assert (_rows(target / "inbox.sqlite3"), _rows(target / "chat.sqlite3")) == (2, 3)
    assert _first_row(target / "inbox.sqlite3") == "kept row 0"
    assert _first_row(target / "chat.sqlite3") == "kept row 0"
    assert json.loads((target / "console.json").read_text())["assistant"]["display_name"] == "Before"
    assert not (target / ".restore-staged").exists() and not (target / ".restore-previous").exists()


def test_a_copy_that_fails_part_way_leaves_the_state_that_was_there(backup, installed, monkeypatch):
    out, target = installed
    real, copies = backup.shutil.copy2, []

    def failing(source, destination, **kwargs):
        copies.append(pathlib.Path(source).name)
        if len(copies) == 2:
            raise OSError(28, "No space left on device")
        return real(source, destination, **kwargs)

    monkeypatch.setattr(backup.shutil, "copy2", failing)
    with pytest.raises(backup.Refused, match="is as it was"):
        backup.restore(out, target, replace=True)
    assert len(copies) == 2            # staging had begun
    _as_before(target)


@pytest.mark.parametrize("fail_at", [1, 3, 5, 7])
def test_a_failure_during_the_exchange_puts_the_previous_state_back(backup, installed, monkeypatch, fail_at):
    out, target = installed
    real, calls = backup.os.replace, []

    def failing(source, destination):
        calls.append(str(destination))
        if len(calls) == fail_at and not getattr(failing, "done", False):
            failing.done = True
            raise OSError(5, "Input/output error")
        return real(source, destination)

    monkeypatch.setattr(backup.os, "replace", failing)
    with pytest.raises(backup.Refused, match="put back"):
        backup.restore(out, target, replace=True)
    _as_before(target)


def test_a_damaged_copy_is_caught_before_the_state_is_touched(backup, installed, monkeypatch):
    out, target = installed
    real = backup.shutil.copy2

    def corrupting(source, destination, **kwargs):
        real(source, destination, **kwargs)
        if pathlib.Path(source).name == "chat.sqlite3":
            with open(destination, "r+b") as handle:
                handle.seek(100)
                handle.write(b"\x00" * 64)

    monkeypatch.setattr(backup.shutil, "copy2", corrupting)
    with pytest.raises(backup.Refused, match="chat.sqlite3"):
        backup.restore(out, target, replace=True)
    _as_before(target)


def test_a_restore_that_succeeds_leaves_only_the_checkpoints_state(backup, installed):
    out, target = installed
    backup.restore(out, target, replace=True)
    assert (_rows(target / "inbox.sqlite3"), _rows(target / "chat.sqlite3")) == (5, 7)
    assert json.loads((target / "console.json").read_text())["assistant"]["display_name"] == "Ada"
    assert sorted(p.name for p in target.iterdir() if p.name.startswith(".restore")) == []
    assert not any(target.glob("*-wal")) and not any(target.glob("*-shm"))


def test_a_leftover_from_an_unfinished_restore_is_not_built_on(backup, installed):
    out, target = installed
    (target / ".restore-previous").mkdir()
    with pytest.raises(backup.Refused, match="earlier restore"):
        backup.restore(out, target, replace=True)
    (target / ".restore-previous").rmdir()
    _as_before(target)


SETTINGS = REPO / "local_observe" / "console" / "settings.py"


@pytest.fixture()
def preferences():
    """The shipped preference store, loaded from the tree, to read a restore back."""
    spec = importlib.util.spec_from_file_location("console_settings_for_backup", SETTINGS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_restore_into_an_empty_directory_brings_the_preferences_back(backup, preferences,
                                                                      data, tmp_path):
    held = preferences.Settings(data / "settings.json", now=lambda: 100.0)
    requirement = held.add_requirement({"text": "Answer in short paragraphs"})["requirements"][0]
    held.add_layout_note({"verdict": "too_small", "view": "chat", "what": "message text"})
    held.set_terminal_order({"order": ["workstation01/build", "workstation01/logs"]})
    # Remembered sign-ins and anything else beside the console's state are not swept in.
    (data / "sessions.json").write_text('{"synthetic": "session"}')

    out = tmp_path / "checkpoint"
    manifest = backup.create(data, out)
    assert manifest["preferences"] == "settings.json"
    assert (out / "settings.json").is_file()
    assert "sessions.json" not in manifest["files"]
    assert backup.verify(out) == manifest

    fresh = tmp_path / "fresh"
    restored = backup.restore(out, fresh, replace=False)
    assert restored["preferences"] == "settings.json" and restored["note"] is None
    read = preferences.Settings(fresh / "settings.json").view()
    assert [item["id"] for item in read["requirements"]] == [requirement["id"]]
    assert [item["text"] for item in read["requirements"]] == ["Answer in short paragraphs"]
    assert [note["verdict"] for note in read["layout_notes"]] == ["too_small"]
    assert [note["what"] for note in read["layout_notes"]] == ["message text"]
    assert read["terminal_order"] == ["workstation01/build", "workstation01/logs"]


def test_a_preferences_file_named_by_the_environment_is_honoured(backup, preferences, data,
                                                                 tmp_path, monkeypatch):
    named = data / "operator-settings.json"
    preferences.Settings(named).set_prefs({"mode": "dark", "accent": "violet"})
    monkeypatch.setenv(backup.PREFERENCES_ENV, str(named))

    out = tmp_path / "checkpoint"
    manifest = backup.create(data, out)
    assert manifest["preferences"] == "operator-settings.json"
    assert (out / "operator-settings.json").is_file()
    assert not (out / "settings.json").exists()
    assert backup.verify(out) == manifest

    fresh = tmp_path / "fresh"
    backup.restore(out, fresh, replace=False)
    assert preferences.Settings(fresh / "operator-settings.json").light()["prefs"] == {
        "mode": "dark", "accent": "violet", "show_tools": False, "show_reasoning": False}


def test_a_preferences_path_outside_the_data_directory_is_not_copied(backup, preferences, data,
                                                                     tmp_path, monkeypatch):
    preferences.Settings(data / "settings.json").set_prefs({"mode": "light"})
    elsewhere = tmp_path / "elsewhere" / "settings.json"
    elsewhere.parent.mkdir()
    preferences.Settings(elsewhere).set_prefs({"mode": "dark"})
    monkeypatch.setenv(backup.PREFERENCES_ENV, str(elsewhere))

    out = tmp_path / "checkpoint"
    manifest = backup.create(data, out)
    assert manifest["preferences"] == "settings.json"
    assert sorted(manifest["files"]) == ["chat.sqlite3", "console.json", "inbox.sqlite3",
                                         "settings.json", "subscriptions.json", "vapid.json"]
    fresh = tmp_path / "fresh"
    backup.restore(out, fresh, replace=False)
    assert preferences.Settings(fresh / "settings.json").light()["prefs"]["mode"] == "light"


def test_a_checkpoint_from_before_preferences_still_verifies_and_restores(backup, preferences,
                                                                        data, tmp_path, capsys):
    out = tmp_path / "old-checkpoint"
    manifest = backup.create(data, out)          # `data` holds no preferences file
    assert manifest["preferences"] is None
    # A checkpoint written before preferences were kept in it has no such key at all.
    manifest.pop("preferences")
    (out / backup.MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                       encoding="utf-8")
    assert backup.verify(out) == manifest

    fresh = tmp_path / "fresh"
    preferences.Settings(fresh / "settings.json").set_prefs({"mode": "dark"})
    restored = backup.restore(out, fresh, replace=False)
    assert restored["preferences"] is None
    assert "holds no preferences file" in restored["note"]
    assert str(fresh / "settings.json") in restored["note"]
    # The preferences already there are untouched, and the rest of the restore happened.
    assert preferences.Settings(fresh / "settings.json").light()["prefs"]["mode"] == "dark"
    assert (_rows(fresh / "inbox.sqlite3"), _rows(fresh / "chat.sqlite3")) == (5, 7)

    # The command line says the same thing.
    second = tmp_path / "second"
    preferences.Settings(second / "settings.json").set_prefs({"mode": "light"})
    assert backup.main(["restore", "--checkpoint", str(out), "--data", str(second)]) == 0
    said = json.loads(capsys.readouterr().out)
    assert said["preferences"] is None
    assert "holds no preferences file" in said["note"]
    assert preferences.Settings(second / "settings.json").light()["prefs"]["mode"] == "light"


def test_a_manifest_that_names_a_preferences_file_it_lacks_fails_verification(backup, data,
                                                                             tmp_path):
    out = tmp_path / "checkpoint"
    manifest = backup.create(data, out)
    manifest["preferences"] = "settings.json"    # named, but the checkpoint holds no such file
    (out / backup.MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                       encoding="utf-8")
    with pytest.raises(backup.Refused, match="preferences file the checkpoint does not hold"):
        backup.verify(out)
