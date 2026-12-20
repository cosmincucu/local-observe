"""Shared hourly storage replay and recording-only comparison."""
import copy
from contextlib import closing
from datetime import timedelta
import json
from pathlib import Path
import tempfile
from time import perf_counter
import unittest
from uuid import UUID

from local_observe.inventory.observations import Expectation, Ledger, seal
from local_observe.observer import Journal, Observer
from local_observe.observer.contract import Config, encoded, instant, utc
from local_observe.platform.proactive import analyse, impact
from local_observe.topology import DeclaredEdge, ObservedEdge
from test_observer_facts import NOW, Replay

SIGNALS = json.loads((Path(__file__).parent / "fixtures/observer/signals.json").read_text(encoding="utf-8"))
A = SIGNALS["policy"]["resource_id"]
B, C, D = Replay().data["context"]["slow_callers"]


def declared(a, b):
    return DeclaredEdge(a, b, "depends-on", "fixture", "0"*64)


def traffic(a, b, age=0):
    return ObservedEdge(a, b, "calls", "trace", utc(NOW-timedelta(seconds=age)), "sample", ("flow",))


class Hourly(Replay):
    def __init__(self, variant="positive", size=1):
        super().__init__()
        self.variant = variant
        self.size = size

    def read(self, source, window, now):
        day = (NOW - now).days
        if self.variant == "offline" or self.variant == "cold" and day:
            raise OSError
        doc = copy.deepcopy(super().read(source, window, now))
        doc.update(window=window, observed_at=utc(now))
        rows = doc["rows"]
        for row in rows:
            row["timestamp"] = utc(instant(row["timestamp"]) - timedelta(days=day))
        if source.id == "caller":
            if day or self.variant == "normal":
                rows[0].update(severity="INFO", body=self.data["variants"]["normal"]["caller_body"])
            elif self.variant == "partial":
                doc.update(self.data["variants"]["partial"])
            elif self.variant == "malformed":
                rows[0].update(self.data["variants"]["malformed"])
            elif self.variant == "rate":
                rows[0].update(severity="INFO")
                rows.extend([copy.deepcopy(rows[0]) for _ in range(4)])
        else:
            if day:
                rows[-1]["value"] = self.data["context"]["prior_backups"][-day]["write_latency_ms"]
            elif self.variant == "normal":
                rows[-1]["value"] = 6.2
            elif self.variant == "rising":
                rows[-1]["value"] = 9
                rows.insert(1, dict(rows[0], timestamp="2026-01-01T11:54:00Z", value=7))
            if self.variant == "missing" and day:
                rows.append(dict(rows[-1], labels={"other": 1}))
            if self.size > 1:
                doc["rows"] = [dict(row, labels={"device": {"unit": n, "tiers": ["data", "cache"]}},
                                    value=row["value"] if n < 3 else 42)
                               for n in range(self.size) for row in rows]
        return doc

    def screen(self, **options):
        ctx = self.data["context"]
        return analyse(self.config(), NOW, reader=self, edges=[declared(x["caller"], x["uses"])
                       for x in ctx["dependencies"]], slow=[] if self.variant == "normal" else ctx["slow_callers"],
                       probes=SIGNALS["probes"], context=SIGNALS["context"],
                       missing=[] if self.variant == "normal" else [(A, q) for q in ctx["missing"]], **options)


class ProactiveTests(unittest.TestCase):
    def test_scheduled_quiet_and_selection(self):
        normal, _ = Hourly("normal").screen()
        self.assertEqual((normal["status"], normal["omitted"]), ("quiet", {"ordinary": 2}))
        for variant, reason in (("rising", "rising"), ("rate", "rate_shift"), ("missing", "missing_series")):
            report, _ = Hourly(variant).screen()
            self.assertIn(reason, [item["reason"] for item in report["selected"]])
        rising = Hourly("rising").screen()[0]["selected"][0]
        self.assertLess(rising["peak"], 10)
        self.assertEqual((rising["periods"], rising["samples"]), (2, 4))
        for variant in ("offline", "cold"):
            report, _ = Hourly(variant).screen()
            self.assertEqual(report["status"], "unknown")
            self.assertFalse(report["selected"])
        for variant in ("malformed", "partial"):
            report, _ = Hourly(variant).screen()
            self.assertIn("caller", [gap[0] for gap in report["gaps"]])
            self.assertNotEqual(report["status"], "quiet")

    def test_joint_replay(self):
        reader = Hourly()
        with tempfile.TemporaryDirectory() as tmp, closing(Journal(Path(tmp)/"journal")) as journal:
            observer = Observer(reader.config(), journal, sources=reader, model=reader.model(), clock=lambda: NOW)
            observer.run("joint")
            cycle = journal.replay("joint")
            self.assertEqual(cycle["status"], "completed")
            self.assertEqual(len(reader.sent), 2)
            self.assertFalse(cycle["delivery"]["external_send"])
            report, local = reader.screen()
            store, caller = report["selected"]
            self.assertEqual([store["evidence_id"], caller["evidence_id"]], [e["evidence_id"] for e in cycle["evidence"]])
            self.assertEqual((store["delta"], store["correlated"], caller["reason"]), (78.1, [B], "new_category"))
            self.assertEqual(len(store["context"]), 6)
            self.assertEqual(report["impact"][A]["affected"], [B, C, D])
            self.assertEqual(len(local["snapshots"]), 6)
            self.assertIn([A, "per_disk_queue", "missing"], report["gaps"])
            self.assertEqual([f["value"] for f in local["facts"].values() if f["calculation"] == "delta"], [78.1])
            self.assertEqual(len(reader.sent), 2)

    def test_coverage(self):
        policy = Expectation(**SIGNALS["policy"])
        with tempfile.TemporaryDirectory() as tmp, closing(Ledger(Path(tmp)/"ledger")) as ledger:
            for entry in SIGNALS["passes"][:3]:
                event = seal(policy, b"x"*32, entry["sequence"], instant(entry["at"]), entry["values"])
                ledger.receive(policy, b"x"*32, event, NOW)
            report, _ = Hourly("normal").screen(coverage=ledger.coverage([policy], NOW))
            self.assertEqual(report["selected"][0]["changes"], ["version"])

    def test_quiet_scheduler(self):
        class Stop:
            done = False

            def is_set(self):
                return self.done

            def wait(self, timeout):
                self.done = True

        reader = Hourly("normal")
        report, local = reader.screen()
        self.assertEqual(report["status"], "quiet")
        fid = next(k for k, fact in local["facts"].items() if fact["source"] == "latency")
        answer = dict(schema_version=2, decision="quiet", rationale="Ordinary range", fact_ids=[fid],
                      conflicts=[], findings=[], follow_up=[])
        reader.reply = lambda: (200, {"model": "example-model", "choices": [
            {"message": {"content": encoded(answer)}, "finish_reason": "stop"}]})
        with tempfile.TemporaryDirectory() as tmp, closing(Journal(Path(tmp)/"journal")) as journal:
            observer = Observer(reader.config(), journal, sources=reader, model=reader.model(), clock=lambda: NOW)
            observer.serve(stop=Stop())
            replay = journal.replay(f"scheduled-3600-{int(NOW.timestamp())//3600}")
            self.assertEqual(replay["status"], "completed", replay["error"])
            self.assertEqual(replay["answer"]["decision"], "quiet")
            self.assertFalse(replay["delivery"]["external_send"])

    def test_walk(self):
        other = str(UUID(int=50))
        edges = [declared(x, A) for x in (B, C, D)] + [declared(A, B), declared(C, B),
                 traffic(other, A), traffic(A, other), traffic(B, A, 3601)]
        report = impact(A, edges, NOW, slow=[B, C, D, other], probes=SIGNALS["probes"])
        self.assertEqual(report["affected"], [B, C, D])
        self.assertEqual(report["excluded"], {"stale": 1})
        self.assertEqual(report["availability"], "mixed")
        self.assertEqual(report["probes"]["west"]["latency_ms"], 20)
        for direction in ("callers", "upstream"):
            self.assertEqual([r["resource_id"] for r in report["paths"]["observed_"+direction]], [other])
        self.assertEqual(impact(A, edges, NOW, probes=SIGNALS["probes"][:1])["availability"], "single_vantage")
        down = [dict(p, available=False) for p in SIGNALS["probes"]]
        self.assertEqual(impact(A, edges, NOW, probes=down)["availability"], "all_tested_vantages_failed")
        self.assertIn("depth", impact(A, [declared(B, A), declared(C, B)], NOW, depth=1)["excluded"])
        many = [declared(str(UUID(int=i)), A) for i in range(1, 4001)]
        first = impact(A, many, NOW)
        self.assertEqual(first, impact(A, many[::-1], NOW))
        self.assertEqual(len(first["paths"]["declared_callers"]), 8)

    def test_scale(self):
        reader = Hourly(size=100)
        report, _ = reader.screen(limit=2)
        self.assertEqual(report, reader.screen(limit=2)[0])
        self.assertEqual(report["count"], 101)
        self.assertEqual(report["omitted"], {"ordinary": 97, "rank_limit": 2})
        self.assertLessEqual(len(encoded(report).encode()), 65536)


def benchmark():
    """Compare one independent recording request per metric series using the same model adapter."""
    reader = Hourly(size=100)
    config = Config((reader.config().sources[0],), mode="recording", schema_version=2)
    start = perf_counter()
    report, evidence = analyse(config, NOW, reader=reader)
    screening = perf_counter() - start
    current = evidence["snapshots"][0]
    results = {"screen_ms": round(screening * 1000, 2), "report_bytes": len(encoded(report).encode())}
    for label, candidates in (("unshaped", evidence["assessments"]), ("selected", report["selected"])):
        replay = Replay()
        model = replay.model()
        start = perf_counter()
        for entry in candidates:
            raw = copy.deepcopy(replay.data["observations"][0])
            raw["rows"] = [current["rows"][i] for i in entry["row_indices"]]
            from local_observe.observer.contract import snapshot
            item = snapshot(config.sources[0], raw, raw["window"], config, NOW)
            model.complete([item], set(), config, NOW)
        results[label] = dict(candidates=len(candidates), calls=len(replay.sent),
                              bytes=sum(size for size, _ in replay.sent), ms=round((perf_counter()-start)*1000, 2))
    return results


if __name__ == "__main__":
    print(encoded(benchmark()))
