"""Approved metadata only. One ordered stream per declared source, UUID and question."""
from __future__ import annotations

import hmac
import json
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict
from uuid import UUID

from local_observe.credentials import read_credential
from local_observe.http import JsonClient
from . import index
from .validation import canonical, digest, observed, timestamp, utc_text

FIELDS = {
    "inventory": {"name", "kind"}, "network": {"address", "segment", "peer"},
    "image": {"image", "version"}, "package": {"package", "version"},
    "config": {"config_digest"}, "schedule": {"schedule"}, "permissions": {"roles"},
    "ai": {"model", "version", "auth", "client", "route", "tools"},
}
TOKEN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:/@+-]{0,127}")
HASH = re.compile("[a-f0-9]{64}")
HEALTH = {"ok", "absent", "partial", "sleep", "error", "ambiguous", "malformed"}
WINDOW = 256


class Coverage(TypedDict):
    source: str
    resource_id: str
    question: str
    status: str
    expected: dict
    previous: dict | None
    current: dict | None
    sequence: int | None
    changes: list[str]
    gaps: list[int]
    corroborated_by: list[str]
    identity: str
    age_seconds: float | None


def check(condition):
    if not condition:
        raise ValueError("invalid sensor metadata")


def tag(value):
    check(isinstance(value, str) and TOKEN.fullmatch(value))
    return value


def _definition(value, field=""):
    # Retain ordered arguments and tuple schemas. Only set-like schema arrays commute.
    if isinstance(value, dict):
        return {k: _definition(v, k) for k, v in value.items()}
    if isinstance(value, list):
        items = [_definition(v) for v in value]
        return sorted(items, key=canonical) if field in ("required", "enum") else items
    return value


def project(question, raw, *, wire=False):
    """Collector projection. Never persist raw config, tool schemas, headers or credential fields."""
    allowed = FIELDS[question]
    check(type(raw) is dict and allowed <= raw.keys())
    out = {}
    for field in sorted(allowed):
        value = raw[field]
        if field == "tools":
            check(type(value) is list and len(value) <= 64)
            tools = {}
            for tool in value:
                check(type(tool) is dict)
                name = tag(tool["name"])
                check(name not in tools)
                if wire:
                    fingerprint = tool["digest"]
                    check(isinstance(fingerprint, str) and HASH.fullmatch(fingerprint))
                else:
                    schema = tool["inputSchema"]
                    check(type(schema) is dict and len(canonical(tool)) <= 32768)
                    fingerprint = digest(_definition({k: tool[k] for k in (
                        "inputSchema", "outputSchema", "description", "annotations") if k in tool}))
                tools[name] = fingerprint
            out[field] = [{"name": k, "digest": v} for k, v in sorted(tools.items())]
        elif field == "roles":
            check(type(value) is list and len(value) <= 64)
            out[field] = sorted(set(map(tag, value)))
        elif field == "schedule":
            check(isinstance(value, str) and re.fullmatch(r"[0-9*/ ,+-]{1,100}", value))
            out[field] = value
        else:
            out[field] = tag(value)
            if field == "version":
                check(value.lower() not in {"unknown", "missing", "null", "n/a"})
            if field == "config_digest":
                check(HASH.fullmatch(value))
            if field == "auth":
                check(value in ("required", "optional", "disabled"))
    return out


@dataclass(frozen=True)
class Expectation:
    source: str
    resource_id: str
    question: str
    host: str
    trust: str
    expected: dict
    ttl: int = 3600
    sleeping: bool = False
    approved_clients: tuple[str, ...] = ()

    def __post_init__(self):
        tag(self.source)
        tag(self.host)
        check(str(UUID(self.resource_id)) == self.resource_id and self.question in FIELDS)
        check(self.trust in ("self", "collector", "independent") and 0 < self.ttl <= 604800)
        check(project(self.question, self.expected, wire=True) == self.expected)
        if self.question == "ai":
            check(self.expected["client"] in self.approved_clients)

    @property
    def stream(self):
        return (self.source, self.resource_id, self.question)


def discovery_pass(policy, document, db, now):
    """Read a version-one discovery snapshot against a rebuildable declaration index."""
    check(policy.question == "inventory")
    observed(document, now)
    check(document["source"] == policy.source)
    check(index.resolve(db, resource_id=policy.resource_id)["status"] == "resolved")
    if document["status"] == "error":
        return "error", {}
    matches = []
    uncertain = False
    for item in document["observations"]:
        uid = item.get("resource_id")
        resolved = index.resolve(db, resource_id=uid, aliases=item["aliases"])
        if uid == policy.resource_id and resolved["status"] == "resolved":
            matches.append(item)
        elif policy.resource_id in resolved["candidates"] or not uid or resolved["status"] != "resolved":
            uncertain = True
    if len(matches) > 1 or uncertain:
        return "ambiguous", {}
    if not document["complete"] or policy.resource_id not in document["scope"]:
        return "partial", {}
    if matches:
        return "ok", matches[0]
    return "absent", {}


def mounted(path):
    check(Path(path).is_absolute())
    return read_credential("LO_SENSOR", environ={"LO_SENSOR_FILE": str(path)})


def transport(base, token_file):
    return JsonClient(base, mounted(token_file))


def _signature(key, body):
    check(isinstance(key, bytes) and 32 <= len(key) <= 4096)
    return hmac.digest(key, canonical(body).encode(), "sha256").hex()


def seal(policy, key, sequence, when, raw, *, health="ok", effective=None):
    check(health in HEALTH and type(sequence) is int and 0 < sequence < 2**63)
    check(when.tzinfo and (effective is None or effective.tzinfo and effective <= when))
    values = {}
    if health == "ok":
        try:
            values = project(policy.question, raw)
            if policy.question == "ai":
                check(values["client"] in policy.approved_clients)
        except (KeyError, ValueError, TypeError, RecursionError, OverflowError):
            health = "malformed"
            values = {}
    body = dict(schema_version=1, stream=list(policy.stream), sequence=sequence,
                observed_at=utc_text(when), effective_at=utc_text(effective or when), health=health, values=values)
    return dict(body, signature=_signature(key, body))


def verify(policy, key, event):
    check(isinstance(event, dict) and len(canonical(event)) <= 65536)
    body = event.copy()
    mac = body.pop("signature", None)
    check(isinstance(mac, str) and HASH.fullmatch(mac) and hmac.compare_digest(_signature(key, body), mac))
    check(set(body) == {"schema_version", "stream", "sequence", "observed_at", "effective_at", "health", "values"})
    check(type(body["schema_version"]) is int and body["schema_version"] == 1 and body["stream"] == list(policy.stream))
    check(type(body["sequence"]) is int and 0 < body["sequence"] < 2**63)
    check(timestamp(body["effective_at"]) <= timestamp(body["observed_at"]) and body["health"] in HEALTH)
    projected = project(policy.question, body["values"], wire=True) if body["health"] == "ok" else {}
    check(projected == body["values"])
    if policy.question == "ai" and projected:
        check(projected["client"] in policy.approved_clients)
    return body


class Ledger:
    """Separate collector and receiver files. A single writer serializes each transaction."""
    def __init__(self, path):
        path = Path(path)
        check(not path.is_symlink())
        if not path.exists():
            path.touch(mode=0o600, exist_ok=False)
        self.db = sqlite3.connect(path)
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        if version == 0 and not self.db.execute("SELECT 1 FROM sqlite_master").fetchone():
            self.db.executescript("""
                BEGIN;
                CREATE TABLE pending(stream TEXT, seq INTEGER, event TEXT, PRIMARY KEY(stream,seq));
                CREATE TABLE cursor(stream TEXT PRIMARY KEY, seq INTEGER);
                CREATE TABLE history(stream TEXT, seq INTEGER, fingerprint TEXT, entry TEXT, PRIMARY KEY(stream,seq));
                CREATE TABLE latest(stream TEXT PRIMARY KEY, state TEXT);
                PRAGMA application_id=1280267009;
                PRAGMA user_version=1;
                COMMIT;
            """)
        elif version != 1 or self.db.execute("PRAGMA application_id").fetchone()[0] != 1280267009:
            self.db.close()
            raise ValueError("foreign sensor ledger")

    def close(self):
        self.db.close()

    def collect(self, policy, key, when, raw, **options):
        """Allocate the next sequence and persist the signed pass in one transaction."""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            stream = canonical(policy.stream)
            row = self.db.execute("SELECT seq FROM cursor WHERE stream=?", (stream,)).fetchone()
            seq = row[0] + 1 if row else 1
            event = seal(policy, key, seq, when, raw, **options)
            verify(policy, key, event)
            self._append(stream, seq, event)
            return seq

    def _append(self, stream, seq, event):
        if self.db.execute("SELECT count(*) FROM pending").fetchone()[0] >= WINDOW:
            raise BufferError("collector queue full")
        self.db.execute("INSERT INTO pending VALUES(?,?,?)", (stream, seq, canonical(event)))
        self.db.execute("INSERT INTO cursor VALUES(?,?) ON CONFLICT(stream) DO UPDATE SET seq=max(seq,excluded.seq)",
                        (stream, seq))

    def enqueue(self, policy, key, event):
        body = verify(policy, key, event)
        stream, seq = canonical(policy.stream), body["sequence"]
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute("SELECT event FROM pending WHERE stream=? AND seq=?", (stream, seq)).fetchone()
            if row:
                check(row[0] == canonical(event))
                return False
            self._append(stream, seq, event)
        return True

    def flush(self, client):
        delivered = 0
        for stream, seq, raw in self.db.execute("SELECT * FROM pending ORDER BY stream,seq LIMIT 256").fetchall():
            event = json.loads(raw)
            status, ack = client.request("POST", "/observations", event)
            check(status == 200 and ack == {"received": digest(event)})
            with self.db:
                self.db.execute("DELETE FROM pending WHERE stream=? AND seq=? AND event=?", (stream, seq, raw))
            delivered += 1
        return delivered

    def _state(self, policy):
        row = self.db.execute("SELECT state FROM latest WHERE stream=?", (canonical(policy.stream),)).fetchone()
        return json.loads(row[0]) if row else {}

    def receive(self, policy, key, event, now):
        body = verify(policy, key, event)
        when = timestamp(body["observed_at"])
        check(when <= now)
        stream, seq = canonical(policy.stream), body["sequence"]
        ack = {"received": digest(event)}
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            state = self._state(policy)
            high = state.get("sequence", 0)
            check(seq > high - WINDOW)
            row = self.db.execute("SELECT fingerprint FROM history WHERE stream=? AND seq=?", (stream, seq)).fetchone()
            if row:
                check(row[0] == digest(event))
                return ack
            status = body["health"]
            if seq < high or state and when < timestamp(state["last_poll"]):
                status = "late"
            elif (now - when).total_seconds() > policy.ttl:
                status = "stale"
            elif status == "absent" and policy.sleeping:
                status = "sleep"
            entry = dict(body, status=status, received_at=utc_text(now), trust=policy.trust, host=policy.host,
                         expected=policy.expected, last_good=state.get("last_good"),
                         previous=state.get("current"), first_seen=state.get("first_seen"),
                         last_seen=state.get("last_seen"), current=state.get("current"), changes=[])
            if status in ("ok", "absent"):
                current = body["values"] if status == "ok" else None
                previous = entry["previous"]
                if previous is not None and current is not None:
                    entry["changes"] = sorted(k for k in current if current[k] != previous[k])
                elif previous is not None or state.get("last_good") == "absent" and current is not None:
                    entry["changes"] = ["presence"]
                if current is not None:
                    entry.update(first_seen=entry["first_seen"] or body["observed_at"], last_seen=body["observed_at"])
                entry["current"] = current
                entry["last_good"] = status
            entry["last_poll"] = max(body["observed_at"], state.get("last_poll", ""))
            if seq > high:
                self.db.execute("INSERT OR REPLACE INTO latest VALUES(?,?)", (stream, canonical(entry)))
            self.db.execute("INSERT INTO history VALUES(?,?,?,?)", (stream, seq, digest(event), canonical(entry)))
            self.db.execute("DELETE FROM history WHERE stream=? AND seq<=?", (stream, seq - WINDOW))
        return ack

    def history(self, policy):
        return [json.loads(row[0]) for row in self.db.execute(
            "SELECT entry FROM history WHERE stream=? ORDER BY seq", (canonical(policy.stream),))]

    def coverage(self, policies, now) -> list[Coverage]:
        result = []
        for p in policies:
            state = self._state(p)
            high = state.get("sequence", 0)
            start = max(1, high - WINDOW + 1)
            received = {r[0] for r in self.db.execute("SELECT seq FROM history WHERE stream=?", (canonical(p.stream),))}
            status = state.get("status", "missing")
            age = (now - timestamp(state["observed_at"])).total_seconds() if state else None
            if age is not None and not 0 <= age <= p.ttl:
                status = "stale"
            valid = status in ("ok", "absent")
            result.append(dict(state, source=p.source, resource_id=p.resource_id, question=p.question,
                               previous=state.get("previous"), current=state.get("current"), sequence=high or None,
                               status=status, expected=p.expected, matches=state.get("current") == p.expected
                               if valid else None, age_seconds=age, identity="declared" if valid else "uncertain",
                               gaps=sorted(set(range(start, high + 1)) - received), window_start=start,
                               corroborated_by=[], changes=state.get("changes", []) if valid else []))
        for row in result:
            if row["status"] != "ok":
                continue
            row["corroborated_by"] = [other["source"] for other in result
                                      if other["status"] == "ok" and other["trust"] == "independent"
                                      and other["resource_id"] == row["resource_id"]
                                      and other["question"] == row["question"] and other["host"] != row["host"]
                                      and other["source"] != row["source"] and other["current"] == row["current"]]
        return result
