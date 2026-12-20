"""What the console calls the assistant, and the identifiers that never change.

An installation chooses a display name for its assistant and may change it at any time.
The name is presentation only. Stored messages, threads, credentials, approval targets and
audit references use ``ASSISTANT_ID``, so renaming keeps every conversation, pending decision
and link intact.

The name is read from, in order:

1. the settings file named by ``LO_CONSOLE_SETTINGS_FILE`` (default ``/data/console.json``),
   key ``assistant.display_name``. The console writes this file when the signed-in operator
   renames the assistant. It is re-read whenever it changes on disk, so a rename reaches every
   device on its next request without a restart;
2. the environment variable ``LO_CONSOLE_ASSISTANT_NAME`` (the value guided setup records);
3. ``DEFAULT_NAME``.

A missing, unreadable or malformed settings file is treated as no setting, never as an error
that stops the console.
"""
from __future__ import annotations

import json
import os
import threading
import unicodedata
from pathlib import Path

#: The assistant's stable actor identifier in stored records and on the wire.
ASSISTANT_ID = "assistant"
#: The name a fresh installation shows until one is chosen.
DEFAULT_NAME = "Assistant"
#: The product's own name: the installed app, its manifest and its notifications' fallback.
PRODUCT_NAME = "local-observe Console"
MAX_NAME = 40

_lock = threading.Lock()
_cached: tuple[tuple[str, int, int] | None, str | None] = (None, None)


class NameRefused(ValueError):
    """The proposed display name cannot be used. The message says why."""


def settings_file() -> Path:
    return Path(os.environ.get("LO_CONSOLE_SETTINGS_FILE", "/data/console.json"))


def clean(value) -> str:
    """The display name as it will be stored, or ``NameRefused``.

    One line of 1 to 40 characters after trimming, with no control, format, private-use or
    unassigned characters and no markup brackets: the name is placed in page text,
    notification titles and message templates.
    """
    if not isinstance(value, str):
        raise NameRefused("the name must be text")
    name = unicodedata.normalize("NFC", value).strip()
    if not name:
        raise NameRefused("the name must not be empty")
    if len(name) > MAX_NAME:
        raise NameRefused(f"the name must be at most {MAX_NAME} characters")
    for char in name:
        if unicodedata.category(char) in ("Cc", "Cf", "Co", "Cn", "Cs", "Zl", "Zp") or char in "<>":
            raise NameRefused("the name must be plain text on one line")
    return name


def _from_file(path: Path) -> str | None:
    """The stored name, cached until the file's identity, size or modification time changes."""
    global _cached
    try:
        stat = path.stat()
    except OSError:
        return None
    key = (str(path), stat.st_mtime_ns, stat.st_size)
    with _lock:
        if _cached[0] == key:
            return _cached[1]
    name = None
    try:
        if stat.st_size <= 65536:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("assistant"), dict):
                name = clean(data["assistant"].get("display_name"))
    except (OSError, ValueError):
        name = None
    with _lock:
        _cached = (key, name)
    return name


def display_name() -> str:
    """The name to show for the assistant right now."""
    stored = _from_file(settings_file())
    if stored:
        return stored
    try:
        return clean(os.environ.get("LO_CONSOLE_ASSISTANT_NAME", ""))
    except NameRefused:
        return DEFAULT_NAME


def rename(value) -> str:
    """Store a new display name and return it. Other settings in the file are kept.

    Written to a temporary file in the same directory and renamed into place, so a reader
    sees the old file or the new one and never a partial write.
    """
    name = clean(value)
    path = settings_file()
    with _lock:
        data: dict = {}
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, ValueError):
            data = {}
        assistant = data.get("assistant") if isinstance(data.get("assistant"), dict) else {}
        assistant["display_name"] = name
        data["assistant"] = assistant
        staged = path.with_name(path.name + ".new")
        handle = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            json.dump(data, out, ensure_ascii=False, indent=2)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(staged, path)
        global _cached
        _cached = (None, None)
    return name


def presentation() -> dict:
    """What a page needs to name things: safe to serve before sign-in."""
    return {"product": PRODUCT_NAME,
            "assistant": {"id": ASSISTANT_ID, "display_name": display_name()}}
