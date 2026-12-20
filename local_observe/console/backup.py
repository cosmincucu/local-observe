#!/usr/bin/env python3
"""Take, verify and restore a consistent checkpoint of the console's state.

    python backup.py create  --data /data --output /backups/console-20260101
    python backup.py verify  --checkpoint /backups/console-20260101
    python backup.py restore --checkpoint /backups/console-20260101 --data /data

A checkpoint is a new directory holding:

    inbox.sqlite3, chat.sqlite3   copied with SQLite's online backup API, so a copy taken while
                                  the console runs is consistent, then integrity-checked.
                                  Files attached to chat messages are stored in chat.sqlite3
    subscriptions.json            the push subscriptions
    vapid.json                    the VAPID keypair (a secret: protect the checkpoint)
    console.json                  the settings file (the assistant's display name)
    settings.json                 the operator's preferences: how the app looks, the order of
                                  the terminal list, the requirements for Chat and the layout
                                  notes. Its name is whatever the console reads at
                                  ``LO_CONSOLE_PREFERENCES_FILE`` when that path is inside the
                                  data directory, and ``settings.json`` otherwise; the manifest
                                  records the name it holds, or ``null`` when there is none
    MANIFEST.json                 each file's size and SHA-256, both schema versions, and the
                                  preferences file the checkpoint holds

``create`` refuses an output directory that exists. ``verify`` re-reads every file against the
manifest and runs the integrity check again. ``restore`` verifies first, refuses a data
directory that already holds a database unless ``--replace`` is given, and expects the console
to be stopped. It copies the checkpoint into a staging directory inside the data directory and
checks the copies before it touches the state that is there; if anything fails, before or
during the exchange, the data directory is put back as it was and the command says so. A
checkpoint whose manifest names no preferences file still verifies and restores; the
preferences file already in the data directory is then left as it is, and the command says it
is not part of the checkpoint.
Remembered sign-ins are never part of a checkpoint: they live in memory only.

Copying only a running database's main file can lose committed data. Use this tool.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
from pathlib import Path

DATABASES = ("inbox.sqlite3", "chat.sqlite3")
FILES = ("subscriptions.json", "vapid.json", "console.json")
MANIFEST = "MANIFEST.json"
#: The variable the console reads its preferences path from, and the name it defaults to. The
#: checkpoint follows it only when it names a file inside the data directory: nothing outside
#: the data directory belongs in a checkpoint.
PREFERENCES_ENV = "LO_CONSOLE_PREFERENCES_FILE"
PREFERENCES_DEFAULT = "settings.json"


class Refused(Exception):
    """The operation was not done. The message says why."""


def _digest(path: Path) -> str:
    sha = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            sha.update(block)
    return sha.hexdigest()


def _check_database(path: Path) -> int:
    """The schema version of one SQLite file after it passes its integrity check."""
    # immutable: the file is read as it is and no journal file is created beside it.
    conn = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
    try:
        verdict = conn.execute("PRAGMA integrity_check").fetchone()[0]
        if verdict != "ok":
            raise Refused(f"{path.name} failed its integrity check: {verdict}")
        return int(conn.execute("PRAGMA user_version").fetchone()[0])
    except sqlite3.DatabaseError as broken:
        raise Refused(f"{path.name} is not a readable database: {broken}") from None
    finally:
        conn.close()


def _copy_database(source: Path, target: Path) -> None:
    src = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    try:
        dst = sqlite3.connect(target)
        try:
            src.backup(dst)
            # The copy inherits the source's write-ahead mode. A checkpoint is one standalone
            # file per database, so the copy is switched back before it is closed.
            dst.execute("PRAGMA journal_mode=DELETE")
            dst.commit()
        finally:
            dst.close()
    finally:
        src.close()


def _preferences(data: Path) -> str:
    """The preferences file's name inside the data directory, or the documented default."""
    configured = os.environ.get(PREFERENCES_ENV, "")
    if not configured:
        return PREFERENCES_DEFAULT
    try:
        relative = Path(configured).resolve().relative_to(data.resolve()).as_posix()
    except (OSError, ValueError):
        return PREFERENCES_DEFAULT
    return relative if relative not in ("", ".") else PREFERENCES_DEFAULT


def _entries(root: Path) -> dict:
    """Every file under a checkpoint except its manifest: relative path -> size and digest."""
    found = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != MANIFEST:
            found[path.relative_to(root).as_posix()] = {"bytes": path.stat().st_size,
                                                        "sha256": _digest(path)}
    return found


def create(data: Path, output: Path) -> dict:
    if output.exists():
        raise Refused(f"{output} already exists; a checkpoint is always a new directory")
    if not data.is_dir():
        raise Refused(f"{data} is not a directory")
    output.mkdir(parents=True, mode=0o700)
    schema = {}
    for name in DATABASES:
        if (data / name).is_file():
            _copy_database(data / name, output / name)
            schema[name] = _check_database(output / name)
    preferences = _preferences(data)
    names = FILES if preferences in FILES else (*FILES, preferences)
    for name in names:
        if (data / name).is_file():
            (output / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(data / name, output / name)
            os.chmod(output / name, 0o600)
    manifest = {"schema_version": 1,
                "preferences": preferences if (data / preferences).is_file() else None,
                "databases": schema, "files": _entries(output)}
    if not manifest["files"]:
        output.rmdir()
        raise Refused(f"{data} holds none of the console's state; nothing was written")
    (output / MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                   encoding="utf-8")
    return manifest


def verify(checkpoint: Path) -> dict:
    try:
        manifest = json.loads((checkpoint / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise Refused(f"{checkpoint} has no readable {MANIFEST}") from None
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise Refused(f"{checkpoint / MANIFEST} is not a checkpoint manifest")
    preferences = manifest.get("preferences")
    if preferences is not None and (not isinstance(preferences, str)
                                    or preferences not in manifest["files"]):
        raise Refused(f"{checkpoint / MANIFEST} names a preferences file the checkpoint does not"
                      " hold")
    present = _entries(checkpoint)
    if present != manifest["files"]:
        changed = sorted(set(present) ^ set(manifest["files"])
                         | {name for name in set(present) & set(manifest["files"])
                            if present[name] != manifest["files"][name]})
        raise Refused("the checkpoint does not match its manifest: " + ", ".join(changed))
    for name, version in (manifest.get("databases") or {}).items():
        if name not in DATABASES or _check_database(checkpoint / name) != version:
            raise Refused(f"{name} does not have the schema version the manifest records")
    return manifest


def _stage(checkpoint: Path, manifest: dict, stage: Path) -> None:
    """Copy the checkpoint into `stage` and prove every copy against the manifest."""
    for name, entry in manifest["files"].items():
        target = stage / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(checkpoint / name, target)
        if _digest(target) != entry["sha256"]:
            raise Refused(f"the copy of {name} does not match the checkpoint")
    for name, version in (manifest.get("databases") or {}).items():
        if _check_database(stage / name) != version:
            raise Refused(f"the copy of {name} does not have the schema version the manifest records")


def restore(checkpoint: Path, data: Path, replace: bool) -> dict:
    """Put a verified checkpoint into `data`, or leave `data` exactly as it was.

    The replacement set is staged and checked beside the state it replaces, on the same
    filesystem, so the exchange is renames only. The state that was there is moved aside, not
    deleted, until every replacement is in place; any failure moves it back.

    The answer is the manifest, the preferences file the checkpoint holds (or ``None``), and a
    ``note`` when a checkpoint from before preferences were kept leaves the one already in
    `data` untouched.
    """
    manifest = verify(checkpoint)
    data.mkdir(parents=True, exist_ok=True)
    held = [name for name in DATABASES if (data / name).exists()]
    if held and not replace:
        raise Refused(f"{data} already holds {', '.join(held)}; stop the console and pass "
                      "--replace to overwrite it")
    stage, previous = data / ".restore-staged", data / ".restore-previous"
    for leftover in (stage, previous):
        if leftover.exists():
            raise Refused(f"{leftover} is left from an earlier restore that did not finish; look at "
                          "what it holds, move it away, then run the restore again")
    try:
        stage.mkdir(mode=0o700)
        _stage(checkpoint, manifest, stage)
    except BaseException as failed:
        shutil.rmtree(stage, ignore_errors=True)
        if isinstance(failed, OSError):
            raise Refused(f"the checkpoint could not be copied ({failed}); {data} is as it was") from None
        raise
    # Everything the restore replaces or makes stale: both databases with their write-ahead
    # files, and each file the checkpoint carries.
    outgoing = [name + suffix for name in DATABASES for suffix in ("", "-wal", "-shm")]
    outgoing += [name for name in manifest["files"] if name not in outgoing]
    moved, installed = [], []
    try:
        previous.mkdir(mode=0o700)
        for name in outgoing:
            if (data / name).exists():
                (previous / name).parent.mkdir(parents=True, exist_ok=True)
                os.replace(data / name, previous / name)
                moved.append(name)
        for name in manifest["files"]:
            (data / name).parent.mkdir(parents=True, exist_ok=True)
            os.replace(stage / name, data / name)
            installed.append(name)
    except BaseException as failed:
        for name in installed:
            (data / name).unlink(missing_ok=True)
        for name in moved:
            os.replace(previous / name, data / name)
        shutil.rmtree(stage, ignore_errors=True)
        shutil.rmtree(previous, ignore_errors=True)
        if isinstance(failed, OSError):
            raise Refused(f"the restore could not be completed ({failed}); {data} was put back "
                          "as it was") from None
        raise
    shutil.rmtree(stage, ignore_errors=True)
    shutil.rmtree(previous, ignore_errors=True)
    preferences = manifest.get("preferences")
    note = None if preferences else (
        f"this checkpoint holds no preferences file, so {data / _preferences(data)} was left as "
        "it is")
    return {"manifest": manifest, "preferences": preferences, "note": note}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Checkpoint the console's state.")
    sub = parser.add_subparsers(dest="command", required=True)
    make = sub.add_parser("create", help="write a new checkpoint directory")
    make.add_argument("--data", type=Path, required=True)
    make.add_argument("--output", type=Path, required=True)
    check = sub.add_parser("verify", help="re-read a checkpoint against its manifest")
    check.add_argument("--checkpoint", type=Path, required=True)
    back = sub.add_parser("restore", help="put a verified checkpoint into a data directory")
    back.add_argument("--checkpoint", type=Path, required=True)
    back.add_argument("--data", type=Path, required=True)
    back.add_argument("--replace", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            manifest = create(args.data, args.output)
            report = {"manifest": manifest, "preferences": manifest.get("preferences")}
        elif args.command == "verify":
            manifest = verify(args.checkpoint)
            report = {"manifest": manifest, "preferences": manifest.get("preferences")}
        else:
            report = restore(args.checkpoint, args.data, args.replace)
            manifest = report["manifest"]
    except Refused as refused:
        print(f"error: {refused}", file=sys.stderr)
        return 2
    total = sum(entry["bytes"] for entry in manifest["files"].values())
    said = {"ok": True, "command": args.command, "files": len(manifest["files"]),
            "bytes": total, "databases": manifest.get("databases") or {},
            "preferences": report.get("preferences")}
    if report.get("note"):
        said["note"] = report["note"]
    print(json.dumps(said, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
