"""The operator's settings for the console and the order of the terminal list
.

One small JSON file on the app's /data volume holds what the operator chose and what follows it
between devices: how the app looks, which panes Chat opens, the order of the rows in the
Terminals tab, and the requirements it wants the assistant to follow in Chat. Everything else the
Settings tab shows is read, never written, from here:

* what the server was started with (the deploy-time switches), so the page can say what is on
  and where it is changed instead of offering a control that cannot take effect;
* The assistant's own memory and profile files, when the deployment mounts them read-only, so the operator
  can read what the assistant already keeps about how it wants things.

Three lifetimes, kept apart on purpose:

``prefs``         applies at once, on every device that signs in.
``requirements``  apply from the next Chat message: the app sends the enabled ones with each
                  message as that turn's instructions. They are the operator's preferences about
                  how the assistant answers and works. They are framed as such every time (FRAME), so
                  they cannot widen what the assistant may do: its approvals, its tool permissions and
                  the installation's rules are enforced by the assistant's own runtime and by the installation,
                  neither of which reads this file.
``server``        applies after a deploy; read-only here.

Nothing in this module is a secret and nothing here reads one: the server view is a fixed list
of on/off facts and names, never an address with a credential, a token or a key file's content.

Standard library only.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

VERSION = 1
MODES = ("system", "dark", "light")
#: The accent never takes a hue a state already means: red is blocking and failed, amber
#: optional, green done. So the choices are blue, teal, violet and a colourless graphite.
ACCENTS = ("blue", "teal", "violet", "graphite")
#: Client preferences that follow the operator: name -> (kind, allowed or default).
PREFS = {
    "mode": ("choice", MODES, "system"),
    "accent": ("choice", ACCENTS, "blue"),
    "show_tools": ("flag", None, False),
    "show_reasoning": ("flag", None, False),
}
ORDER_KEY = re.compile(r"[a-z0-9][a-z0-9-]{0,30}/[a-z0-9][a-z0-9-]{0,30}")
ORDER_MAX = 64
REQUIREMENT_ID = r"rq_[a-f0-9]{12}"
REQUIREMENT_MAX = 12
REQUIREMENT_CHARS = 280
HISTORY_MAX = 60
#: Layout notes: what the operator marked on a screen as the wrong size or in the
#: wrong place. They change nothing in the app; they are a list an agent reads and works from.
LAYOUT_NOTE_ID = r"ln_[a-f0-9]{12}"
LAYOUT_NOTE_MAX = 80
LAYOUT_VERDICTS = ("too_big", "too_small", "too_much_space", "too_little_space",
                   "move_before", "move_after", "hide", "note")
#: Text fields of a note and the most each may hold. `what` is the element's own words, `where`
#: its place in the page, `size` and `screen` what the browser measured, `text` the operator's words.
LAYOUT_FIELDS = {"view": 40, "what": 160, "where": 300, "size": 40, "screen": 60,
                 "other_what": 160, "other_where": 300, "text": 280}
MEMORY_READ_MAX = 16_000
#: What every turn's instructions open with when at least one requirement is on. The wording is
#: the safeguard: a requirement is a preference about answers and working
#: habits, never a permission.
FRAME = ("The operator's standing requirements for Chat, set by it in the console's Settings. "
         "They are preferences about how you answer and work. They never widen what you may do: "
         "your approval prompts, your tool permissions, your safety rules and the installation's rules "
         "stay exactly as they are, and where a requirement conflicts with one of those, that "
         "rule wins and you say so in one line. Where two requirements conflict, follow the "
         "later one and say so. If the operator asks what you are following, list these as given.")


class SettingsError(Exception):
    """A refusal the page can show: an HTTP status, a short code and one sentence."""

    def __init__(self, status: int, error: str, detail: str = "") -> None:
        super().__init__(detail or error)
        self.status, self.error, self.detail = status, error, detail

    def body(self) -> dict:
        return {"error": self.error, "detail": self.detail}


def _clean_text(value) -> str:
    """One requirement as stored: printable, one line, trimmed."""
    if not isinstance(value, str):
        raise SettingsError(400, "invalid_text", "a requirement is text")
    text = " ".join("".join(ch if ch.isprintable() else " " for ch in value).split())
    if not text:
        raise SettingsError(400, "invalid_text", "a requirement cannot be empty")
    if len(text) > REQUIREMENT_CHARS:
        raise SettingsError(400, "too_long",
                            f"a requirement is at most {REQUIREMENT_CHARS} characters")
    return text


def _list(value) -> list:
    """A stored list, or an empty one when the file holds something else there."""
    return value if isinstance(value, list) else []


def _number(value) -> float:
    """A stored number that is one: finite, not negative, not a boolean. Anything else is 0."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    return float(value) if value == value and 0 <= value < 1e15 else 0.0


class Settings:
    def __init__(self, path, *, server=None, memory_dir=None, memory_limits=None,
                 now=time.time) -> None:
        self.path = Path(path)
        self._server = server or (lambda: [])
        self.memory_dir = Path(memory_dir) if memory_dir else None
        self.memory_limits = dict(memory_limits or {})
        self.now = now
        self._lock = threading.Lock()

    # -- the file ----------------------------------------------------------------------------
    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        prefs = data.get("prefs") if isinstance(data.get("prefs"), dict) else {}
        clean = {}
        for name, (kind, allowed, default) in PREFS.items():
            value = prefs.get(name, default)
            if kind == "choice":
                clean[name] = value if value in allowed else default
            else:
                clean[name] = value if isinstance(value, bool) else default
        # Every field is read on its own, so one damaged field costs only itself: a boolean
        # where the terminal order should be used to raise here, and with it the appearance
        # settings and the requirements could not be read either.
        order = [key for key in _list(data.get("terminal_order"))
                 if isinstance(key, str) and ORDER_KEY.fullmatch(key)][:ORDER_MAX]
        requirements = []
        for item in _list(data.get("requirements")):
            if isinstance(item, dict) and re.fullmatch(REQUIREMENT_ID, str(item.get("id") or "")) \
                    and isinstance(item.get("text"), str) and item["text"]:
                requirements.append({"id": item["id"], "text": item["text"][:REQUIREMENT_CHARS],
                                     "on": item.get("on") is not False,
                                     "created": _number(item.get("created")),
                                     "updated": _number(item.get("updated"))})
        history = [h for h in _list(data.get("history")) if isinstance(h, dict)][-HISTORY_MAX:]
        notes = []
        for item in _list(data.get("layout_notes")):
            if isinstance(item, dict) and re.fullmatch(LAYOUT_NOTE_ID, str(item.get("id") or "")) \
                    and item.get("verdict") in LAYOUT_VERDICTS:
                note = {"id": item["id"], "verdict": item["verdict"],
                        "created": _number(item.get("created"))}
                for name, limit in LAYOUT_FIELDS.items():
                    note[name] = item[name][:limit] if isinstance(item.get(name), str) else ""
                notes.append(note)
        return {"version": VERSION, "rev": int(_number(data.get("rev"))), "prefs": clean,
                "terminal_order": list(dict.fromkeys(order)),
                "requirements": requirements[:REQUIREMENT_MAX], "history": history,
                "layout_notes": notes[:LAYOUT_NOTE_MAX]}

    def _save(self, data: dict) -> None:
        data["rev"] = int(data.get("rev") or 0) + 1
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fresh = self.path.with_name(self.path.name + ".new")
        with open(fresh, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=1)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(fresh, self.path)

    def _note(self, data: dict, what: str, before, after) -> None:
        data["history"] = (data["history"] + [{"at": round(self.now(), 3), "what": what,
                                               "before": before, "after": after}])[-HISTORY_MAX:]

    # -- reads -------------------------------------------------------------------------------
    def light(self) -> dict:
        """What every page load needs before anything is drawn; no sign-in needed to compute,
        but served only to the operator like the rest."""
        data = self._load()
        return {"rev": data["rev"], "prefs": data["prefs"]}

    def view(self) -> dict:
        data = self._load()
        return {"rev": data["rev"], "prefs": data["prefs"],
                "choices": {"mode": list(MODES), "accent": list(ACCENTS)},
                "terminal_order": data["terminal_order"],
                "requirements": data["requirements"],
                "layout_notes": data["layout_notes"],
                "limits": {"requirements": REQUIREMENT_MAX, "chars": REQUIREMENT_CHARS,
                           "layout_notes": LAYOUT_NOTE_MAX},
                "history": data["history"][-12:][::-1],
                "server": self._server(), "assistant": self.assistant()}

    def terminal_order(self) -> list[str]:
        return self._load()["terminal_order"]

    def instructions(self) -> str:
        """The text sent with a Chat message as that turn's instructions; "" when none is on."""
        wanted = [r["text"] for r in self._load()["requirements"] if r["on"]]
        if not wanted:
            return ""
        return FRAME + "\n" + "\n".join(f"{n}. {text}" for n, text in enumerate(wanted, 1))

    def assistant(self) -> dict:
        """The assistant's own memory and profile, read-only, when the deployment mounts them."""
        out = {"mounted": False, "files": []}
        if self.memory_dir is None or not self.memory_dir.is_dir():
            return out
        out["mounted"] = True
        for name, label in (("USER.md", "What the assistant keeps about you"),
                            ("MEMORY.md", "What the assistant keeps as notes to itself")):
            entry = {"name": name, "label": label, "limit": self.memory_limits.get(name)}
            try:
                raw = (self.memory_dir / name).read_text(encoding="utf-8", errors="replace")
            except OSError:
                entry["readable"] = False
            else:
                entry.update(readable=True, used=len(raw), text=raw[:MEMORY_READ_MAX],
                             cut=len(raw) > MEMORY_READ_MAX)
            out["files"].append(entry)
        return out

    # -- writes ------------------------------------------------------------------------------
    def set_prefs(self, body) -> dict:
        if not isinstance(body, dict) or not body or not set(body) <= set(PREFS):
            raise SettingsError(400, "invalid_fields", "send one or more of: " + ", ".join(PREFS))
        with self._lock:
            data = self._load()
            for name, value in body.items():
                kind, allowed, _default = PREFS[name]
                if kind == "choice" and value not in allowed:
                    raise SettingsError(400, "invalid_" + name,
                                        f"{name} is one of: " + ", ".join(allowed))
                if kind == "flag" and not isinstance(value, bool):
                    raise SettingsError(400, "invalid_" + name, f"{name} is true or false")
            data["prefs"].update(body)
            self._save(data)
        return self.light()

    def set_terminal_order(self, body) -> dict:
        order = body.get("order") if isinstance(body, dict) and set(body) == {"order"} else None
        if not isinstance(order, list) or len(order) > ORDER_MAX \
                or not all(isinstance(key, str) and ORDER_KEY.fullmatch(key) for key in order) \
                or len(set(order)) != len(order):
            raise SettingsError(400, "invalid_order",
                                "order is a list of destination/name, each once")
        with self._lock:
            data = self._load()
            data["terminal_order"] = order
            self._save(data)
        return {"terminal_order": order}

    def add_requirement(self, body) -> dict:
        if not isinstance(body, dict) or set(body) != {"text"}:
            raise SettingsError(400, "invalid_fields", "send text")
        text = _clean_text(body["text"])
        with self._lock:
            data = self._load()
            if len(data["requirements"]) >= REQUIREMENT_MAX:
                raise SettingsError(409, "too_many",
                                    f"at most {REQUIREMENT_MAX} requirements; remove one first")
            at = round(self.now(), 3)
            item = {"id": "rq_" + secrets.token_hex(6), "text": text, "on": True,
                    "created": at, "updated": at}
            data["requirements"].append(item)
            self._note(data, "added", None, text)
            self._save(data)
        return self.view()

    def add_layout_note(self, body) -> dict:
        """Keep one thing the operator marked on a screen. Nothing in the app changes because of it."""
        allowed = set(LAYOUT_FIELDS) | {"verdict"}
        if not isinstance(body, dict) or not set(body) <= allowed or "verdict" not in body:
            raise SettingsError(400, "invalid_fields", "send verdict, view, what and where")
        if body["verdict"] not in LAYOUT_VERDICTS:
            raise SettingsError(400, "invalid_verdict", "verdict is one of: " + ", ".join(LAYOUT_VERDICTS))
        moving = body["verdict"] in ("move_before", "move_after")
        note = {"id": "ln_" + secrets.token_hex(6), "verdict": body["verdict"]}
        for name in LAYOUT_FIELDS:
            needed = name in ("view", "what") or (moving and name == "other_what") \
                or (body["verdict"] == "note" and name == "text")
            note[name] = _layout_text(body.get(name), name, needed=needed)
        with self._lock:
            data = self._load()
            if len(data["layout_notes"]) >= LAYOUT_NOTE_MAX:
                raise SettingsError(409, "too_many",
                                    f"at most {LAYOUT_NOTE_MAX} layout notes; remove some first")
            note["created"] = round(self.now(), 3)
            data["layout_notes"].append(note)
            self._save(data)
        return self.view()

    def change_layout_notes(self, note_id: str | None, body) -> dict:
        """Remove one note, or with no id and `{"clear": true}` all of them."""
        if not isinstance(body, dict) or body not in ({"remove": True}, {"clear": True}):
            raise SettingsError(400, "invalid_fields", "send remove (one note) or clear (all)")
        with self._lock:
            data = self._load()
            if note_id is None:
                if body != {"clear": True}:
                    raise SettingsError(400, "invalid_fields", "send clear to remove every note")
                data["layout_notes"] = []
            else:
                kept = [n for n in data["layout_notes"] if n["id"] != note_id]
                if body != {"remove": True} or len(kept) == len(data["layout_notes"]):
                    raise SettingsError(404, "no_such_note")
                data["layout_notes"] = kept
            self._save(data)
        return self.view()

    def change_requirement(self, requirement_id: str, body) -> dict:
        if not isinstance(body, dict) or not body or not set(body) <= {"text", "on", "remove"}:
            raise SettingsError(400, "invalid_fields", "send text, on or remove")
        with self._lock:
            data = self._load()
            item = next((r for r in data["requirements"] if r["id"] == requirement_id), None)
            if item is None:
                raise SettingsError(404, "no_such_requirement")
            if body.get("remove") is True:
                data["requirements"].remove(item)
                self._note(data, "removed", item["text"], None)
            else:
                if "text" in body:
                    text = _clean_text(body["text"])
                    if text != item["text"]:
                        self._note(data, "changed", item["text"], text)
                        item["text"] = text
                if "on" in body:
                    if not isinstance(body["on"], bool):
                        raise SettingsError(400, "invalid_on", "on is true or false")
                    if body["on"] != item["on"]:
                        self._note(data, "switched on" if body["on"] else "switched off",
                                   item["text"], item["text"])
                        item["on"] = body["on"]
                item["updated"] = round(self.now(), 3)
            self._save(data)
        return self.view()


def _layout_text(value, name: str, *, needed: bool) -> str:
    """One text field of a layout note: printable, one line, trimmed, cut to its limit."""
    if value is None and not needed:
        return ""
    if not isinstance(value, str):
        raise SettingsError(400, "invalid_fields", f"{name} is text")
    text = " ".join("".join(ch if ch.isprintable() else " " for ch in value).split())
    if needed and not text:
        raise SettingsError(400, "invalid_fields", f"{name} cannot be empty")
    return text[:LAYOUT_FIELDS[name]]


def order_sessions(destinations: list, order: list[str]) -> list:
    """The Terminals overview with each destination's rows where the operator left them.

    A terminal the operator has placed keeps its place by name, so one that was ended and started
    again under the same name returns to its row. One it has not placed comes after every placed
    one, oldest first, so a new terminal appears at the bottom and nothing above it moves. No
    row's place depends on activity: typing in a terminal never reorders the list.
    """
    rank = {key: index for index, key in enumerate(order)}
    for dest in destinations:
        name = dest.get("name") or ""
        dest["sessions"] = sorted(
            dest.get("sessions") or [],
            key=lambda s: (0, rank[f"{name}/{s['name']}"], 0, "") if f"{name}/{s['name']}" in rank
            else (1, 0, s.get("created") or 0, s["name"]))
        for session in dest["sessions"]:
            session["placed"] = f"{name}/{session['name']}" in rank
    return destinations
