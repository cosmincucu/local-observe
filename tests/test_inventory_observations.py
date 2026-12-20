"""Offline collector, authenticated receiver and declaration recovery."""
import copy
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from local_observe.inventory import discovery, index, observations as obs
from local_observe.inventory.validation import read_document, timestamp

ROOT = Path(__file__).resolve().parents[1]
DATA = read_document(ROOT / "tests/fixtures/observer/signals.json")
NOW = timestamp("2026-01-01T12:00:00Z")
POLICY = obs.Expectation(**DATA["policy"])
KEY = b"x" * 32


class Receiver:
    def __init__(self, ledger):
        self.ledger = ledger
        self.fail = True

    def request(self, method, path, event):
        if (method, path) != ("POST", "/observations"):
            raise AssertionError
        reply = self.ledger.receive(POLICY, KEY, event, NOW)
        if self.fail:
            raise TimeoutError
        return 200, reply


class SensorTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.db = obs.Ledger(self.root / "receiver")
        self.addCleanup(self.db.close)

    def apply(self, p, i, raw, health="ok", when=NOW):
        event = obs.seal(p, KEY, i, when, raw, health=health)
        self.db.receive(p, KEY, event, NOW)
        return self.db.coverage([p], NOW)[0]

    def test_examples(self):
        for item in DATA["passes"]:
            row = self.apply(POLICY, item["sequence"], item["values"], when=timestamp(item["at"]))
            self.assertEqual(row["changes"], ["version"] if item["case"] == "positive" else [])
            if item["case"] == "positive":
                self.assertEqual(row["previous"], POLICY.expected)
                self.assertFalse(row["matches"])
        self.assertEqual(row["status"], "malformed")
        self.assertEqual(row["current"]["version"], "2")
        self.assertEqual(self.db.coverage([replace(POLICY, source=DATA["missing_source"])], NOW)[0]["status"], "missing")
        self.assertEqual(len(self.db.history(POLICY)), 4)

    def test_tools(self):
        raw = dict(model="abc", version="1", auth="required", client="approved", route="pool", token="never-emit",
                   tools=[dict(name="read", inputSchema={"required": ["a", "b"], "prefixItems": [1, 2]}),
                          dict(name="list", inputSchema={})])
        p = replace(POLICY, question="ai", expected=obs.project("ai", raw), approved_clients=("approved",))
        self.apply(p, 1, raw)
        raw["tools"].reverse()
        schema = raw["tools"][1]["inputSchema"]
        schema["required"].reverse()
        self.assertTrue(self.apply(p, 2, raw)["matches"])
        schema["prefixItems"].reverse()
        self.assertEqual(self.apply(p, 3, raw)["changes"], ["tools"])
        new = dict(raw, model="xyz", route="other", auth="disabled")
        self.assertEqual(self.apply(p, 4, new)["changes"], ["auth", "model", "route"])
        for i, bad in enumerate((dict(raw, client="never-emit"), dict(raw, tools=[{}]), {},
                                 dict(raw, version=None), dict(raw, tools="invalid")), 5):
            self.assertEqual(self.apply(p, i, bad)["status"], "malformed")
        self.assertNotIn("never-emit", json.dumps(self.db.history(p)))
        self.assertNotIn("inputSchema", json.dumps(self.db.history(p)))

    def test_discovery_and_rebuild(self):
        declarations = read_document(ROOT / "examples/inventory/declared.yaml")
        original = copy.deepcopy(declarations)
        host = declarations["resources"][0]
        p = replace(POLICY, source="fixture", resource_id=host["id"], question="inventory",
                    expected=dict(name=host["name"], kind="host"))
        item = discovery.Observation(source=p.source, observed_at=NOW, observation_id="host",
                                     name=host["name"], kind="host", evidence=("fixture",), resource_id=p.resource_id)

        def poll(i, items, complete=True):
            doc = discovery.snapshot(p.source, items, now=NOW, scope=[p.resource_id], complete=complete)
            with index.readonly(location) as db:
                health, raw = obs.discovery_pass(p, doc, db, NOW)
            return self.apply(p, i, raw, health)

        location = self.root / "first"
        index.build(declarations, location, "one", now=NOW)
        self.assertTrue(poll(1, [item])["matches"])
        rename = replace(item, name="renamed")
        self.assertEqual(poll(2, [rename])["changes"], ["name"])
        self.assertEqual(poll(3, [], False)["status"], "partial")
        alias = ({"type": "ip", "value": "10.11.0.21"},)
        for i, uid in enumerate((None, declarations["resources"][1]["id"]), 4):
            row = poll(i, [replace(item, resource_id=uid, aliases=alias)])
            self.assertEqual((row["status"], row["changes"]), ("ambiguous", []))
        for i, reason in enumerate(("sleep", "error"), 6):
            self.assertFalse(self.apply(p, i, {}, reason)["changes"])
        location = self.root / "rebuilt"
        index.build(declarations, location, "two", now=NOW)
        self.assertEqual(poll(8, [])["changes"], ["presence"])
        self.assertEqual(poll(9, [])["changes"], [])
        self.assertEqual(declarations, original)
        self.assertTrue(poll(10, [item])["matches"])
        self.assertEqual(self.apply(replace(p, sleeping=True), 11, {}, "absent")["status"], "sleep")

    def test_outage_restart_and_gaps(self):
        path = self.root / "queue"
        first, second, third = [obs.seal(POLICY, KEY, i, NOW, dict(POLICY.expected, version=str(i)))
                                for i in range(1, 4)]
        client = Receiver(self.db)
        with closing(obs.Ledger(path)) as queue:
            queue.enqueue(POLICY, KEY, first)
            self.assertFalse(queue.enqueue(POLICY, KEY, first))
            queue.enqueue(POLICY, KEY, third)
            with self.assertRaises(TimeoutError):
                queue.flush(client)
        client.fail = False
        with closing(obs.Ledger(path)) as queue:
            self.assertEqual(queue.flush(client), 2)
            self.assertEqual(queue.flush(client), 0)
        self.assertEqual(len(self.db.history(POLICY)), 2)
        self.assertEqual(self.db.coverage([POLICY], NOW)[0]["gaps"], [2])
        self.db.receive(POLICY, KEY, second, NOW)
        row = self.db.coverage([POLICY], NOW)[0]
        self.assertEqual((row["gaps"], row["current"]["version"]), ([], "3"))
        self.assertEqual(self.db.history(POLICY)[1]["status"], "late")
        for bad in (dict(first, sequence=4), dict(first, extra=True), dict(first, signature="0"*64),
                    obs.seal(replace(POLICY, source="other"), KEY, 5, NOW, POLICY.expected),
                    obs.seal(POLICY, KEY, 1, NOW, dict(POLICY.expected, version="other"))):
            with self.assertRaises(ValueError):
                self.db.receive(POLICY, KEY, bad, NOW)
        self.assertEqual(len(self.db.history(POLICY)), 3)

    def test_collector_cursor_and_acknowledgement(self):
        path = self.root / "sender"
        client = Receiver(self.db)
        client.fail = False
        with closing(obs.Ledger(path)) as sender:
            self.assertEqual(sender.collect(POLICY, KEY, NOW, POLICY.expected), 1)
            self.assertEqual(sender.flush(client), 1)
        with closing(obs.Ledger(path)) as sender:
            self.assertEqual(sender.collect(POLICY, KEY, NOW, {}, health="partial"), 2)
            with self.assertRaises(ValueError):
                sender.flush(type("Wrong", (), {"request": lambda *_: (200, {})})())
            self.assertEqual(sender.flush(client), 1)
        self.assertEqual([r["status"] for r in self.db.history(POLICY)], ["ok", "partial"])

    def test_bounds_and_restore(self):
        with closing(obs.Ledger(self.root / "outbox")) as queue:
            for i in range(1, obs.WINDOW + 1):
                queue.enqueue(POLICY, KEY, obs.seal(POLICY, KEY, i, NOW, POLICY.expected))
            with self.assertRaises(BufferError):
                queue.enqueue(POLICY, KEY, obs.seal(POLICY, KEY, 999, NOW, POLICY.expected))
        self.apply(POLICY, 1, POLICY.expected)
        self.apply(POLICY, 300, POLICY.expected)
        with self.assertRaises(ValueError):
            self.apply(POLICY, 1, POLICY.expected)
        saved = self.root / "backup"
        with closing(sqlite3.connect(saved)) as dest:
            self.db.db.backup(dest)
        with closing(obs.Ledger(saved)) as restored:
            self.assertEqual(restored.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(restored.history(POLICY), self.db.history(POLICY))

    def test_corroboration(self):
        policies = [POLICY, replace(POLICY, source="same", trust="independent"),
                    replace(POLICY, source="remote", trust="independent", host="observer")]
        for p in policies:
            self.assertFalse(self.apply(p, 1, p.expected)["corroborated_by"])
        self.assertEqual(self.db.coverage(policies, NOW)[0]["corroborated_by"], ["remote"])
        self.assertEqual(self.db.coverage(policies, NOW + timedelta(hours=2))[0]["status"], "stale")
        p = replace(POLICY, source="old")
        self.assertEqual(self.apply(p, 1, p.expected, when=NOW - timedelta(hours=2))["status"], "stale")
        self.assertIsNone(self.db.coverage([p], NOW)[0]["current"])

    def test_reviewed_fields(self):
        examples = dict(network=dict(address="192.0.2.1", segment="test", peer="app"),
                        image=dict(image="demo", version="2"), config=dict(config_digest="a"*64),
                        permissions=dict(roles=["read"]), schedule=dict(schedule="0 * * * *"))
        for kind, raw in examples.items():
            p = replace(POLICY, question=kind, expected=raw)
            self.assertTrue(self.apply(p, 1, dict(raw, authorization="never-emit"))["matches"])
        keyfile = self.root / "credential"
        keyfile.write_text("z"*32, encoding="utf-8")
        self.assertIsInstance(obs.transport("https://example.invalid", keyfile), obs.JsonClient)
