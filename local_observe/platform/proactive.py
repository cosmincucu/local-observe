"""Read-only scheduled screening. Keep validated evidence separate from the bounded review."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta
from math import isfinite
from statistics import median
from uuid import UUID

from local_observe.observer.adapters import Sources
from local_observe.observer.facts import packet
from local_observe.observer.contract import ObserverError, digest, encoded, instant, name, require, snapshot, utc
from local_observe.topology import DeclaredEdge, ObservedEdge
from . import anomaly


def _id(value):
    require(isinstance(value, str) and str(UUID(value)) == value, "invalid_node")
    return value


def _fresh(stamp, now, age):
    return 0 <= (now - instant(stamp)).total_seconds() <= age


def impact(root, edges, now, *, slow=(), probes=(), depth=3, fanout=8, age=3600):
    """Walk each provenance and direction independently. Only declared callers can be affected."""
    _id(root)
    for value, ceiling in ((depth, 6), (fanout, 32), (age, 604800)):
        require(type(value) is int and 1 <= value <= ceiling, "invalid_walk_limit")
    require(len(edges) <= 4096 and len(probes) <= 64 and len(slow) <= 4096, "graph_too_large")
    graph = defaultdict(set)
    excluded = Counter()
    for edge in edges:
        require(isinstance(edge, DeclaredEdge | ObservedEdge), "unknown_edge")
        if isinstance(edge, ObservedEdge) and not _fresh(edge.observed_at, now, age):
            excluded["stale"] += 1
            continue
        a, b = _id(edge.source_id), _id(edge.target_id)
        graph[edge.plane, "upstream", a].add(b)
        graph[edge.plane, "callers", b].add(a)
    paths = {}
    for plane in ("declared", "observed"):
        for direction in ("callers", "upstream"):
            seen = {root}
            layer = [root]
            found = []
            for level in range(1, depth + 1):
                new = []
                for node in layer:
                    targets = sorted(graph[plane, direction, node] - seen)
                    take = targets[:min(fanout, 32 - len(found))]
                    if len(targets) > len(take):
                        excluded["fanout_or_nodes"] += len(targets) - len(take)
                    for uid in take:
                        found.append(dict(resource_id=uid, via=node, hops=level))
                        seen.add(uid)
                        new.append(uid)
                layer = new
            for node in layer:
                if graph[plane, direction, node] - seen:
                    excluded["depth"] += 1
            paths[f"{plane}_{direction}"] = found
    affected = sorted({x["resource_id"] for x in paths["declared_callers"]} & set(slow))
    external = {}
    for p in sorted(probes, key=lambda item: (instant(item["at"]), encoded(item))):
        if p["resource_id"] != root or not _fresh(p["at"], now, age):
            continue
        latency = p["latency_ms"]
        require(type(p["available"]) is bool and (latency is None or
                type(latency) in (int, float) and isfinite(latency) and latency >= 0), "invalid_probe")
        external[name(p["vantage"])] = dict(at=p["at"], latency_ms=latency, available=p["available"])
    failures = sum(not p["available"] for p in external.values())
    if not external:
        verdict = "unknown"
    elif not failures:
        verdict = "reachable"
    elif len(external) == 1:
        verdict = "single_vantage"
    elif failures == len(external):
        verdict = "all_tested_vantages_failed"
    else:
        verdict = "mixed"
    return dict(root=root, paths=paths, affected=affected, probes=external, availability=verdict,
                excluded=dict(excluded), limits=dict(depth=depth, fanout=fanout, nodes_per_walk=32, age=age))


def _series(doc):
    groups = defaultdict(list)
    for i, row in enumerate(doc["rows"]):
        key = digest(row["labels"]) if "value" in row else "logs"
        groups[key].append((instant(row["timestamp"]), i, row))
    return {k: sorted(rows) for k, rows in groups.items()}


def _compare(source, key, rows, history, now):
    points = [(day, series[key]) for day, series in history if key in series]
    base = dict(resource_id=source.resource_id, source=source.id, series=key, periods=len(points),
                baseline=[utc(day) for day, _ in points], samples=sum(len(group) for _, group in points))
    if not rows:
        if len(points) < 2:
            return dict(base, reason="cold_start", score=0)
        return dict(base, reason="missing_series", score=2)
    base.update(count=len(rows), latest=utc(rows[-1][0]), age_seconds=(now - rows[-1][0]).total_seconds(),
                row_indices=[rows[0][1], rows[-1][1]])
    if len(points) < 2:
        return dict(base, reason="cold_start", score=0)
    if key == "logs":
        known = {row.get("severity") for _, group in points for _, _, row in group}
        novel = sorted({row.get("severity") for _, _, row in rows} - known - {None})
        typical = median(len(group) for _, group in points)
        shift = len(rows) / typical
        changed = not 0.5 <= shift <= 2
        return dict(base, reason="new_category" if novel else "rate_shift" if changed else "ordinary",
                    score=3 if novel or changed else 0, rate_ratio=shift, new_categories=[s[:64] for s in novel[:8]],
                    omitted_categories=max(0, len(novel) - 8))
    # Each complete comparable period gets one vote, regardless of scrape density.
    peaks = [((day - timedelta(seconds=1)).timestamp(), max(r["value"] for _, _, r in group))
             for day, group in points]
    model = anomaly.train(peaks, min_per_bucket=2)
    stamp = (now - timedelta(seconds=1)).timestamp()
    lo, hi = anomaly.band(model, stamp)
    values = [r["value"] for _, _, r in rows]
    peak = max(values)
    typical = median(v for _, v in peaks)
    margin = max(abs(typical) * 0.1, 1e-9)
    abnormal = peak > hi + margin or peak < lo - margin
    require(all(isfinite(v) for v in (lo, hi, margin, values[-1] - values[0])), "unrepresentable_shift")
    rising = len(values) >= 3 and all(a < b for a, b in zip(values, values[1:], strict=False))
    reason = ("rising" if rising else "level_shift") if abnormal else "ordinary"
    return dict(base, reason=reason, score=4 if abnormal else 0, band=[lo - margin, hi + margin],
                first=values[0], last=values[-1], delta=round(values[-1] - values[0], 9),
                peak=peak, peak_index=rows[values.index(peak)][1],
                anomaly_rate=sum(v > hi + margin for v in values) / len(values))


def _context(uid, items, now):
    notes = []
    for item in items:
        if item["resource_id"] != uid or not _fresh(item["at"], now, 86400):
            continue
        require(item["kind"] in ("change", "schedule", "maintenance", "workload", "guide", "backup"),
                "unknown_context")
        require(item["plane"] in ("declared", "observed", "external", "corrected"), "unknown_plane")
        notes.append(dict(at=item["at"], plane=item["plane"], kind=item["kind"], ref=name(item["ref"])))
    return sorted(notes, key=lambda n: (instant(n["at"]), encoded(n)), reverse=True)


def analyse(config, now, *, reader=None, days=2, limit=5, edges=(), slow=(), probes=(), context=(), coverage=(),
            missing=()):
    """Read current and previous UTC slots. Return (bounded summary, local evidence for replay)."""
    require(config.window_seconds == 3600 and config.mode == "recording", "requires_hourly_recording")
    require(type(days) is int and 2 <= days <= 14 and type(limit) is int and 1 <= limit <= 10, "invalid_budget")
    require(len(context) <= 512 and len(coverage) <= 512, "context_too_large")
    reader = reader or Sources(config)
    evidence = {}
    candidates = []
    require(len(missing) <= 64, "too_many_missing_questions")
    gaps = [[_id(uid), name(question), "missing"] for uid, question in missing]
    for position, source in enumerate(sorted(config.sources, key=lambda s: s.id)):
        if position >= config.max_sources:
            gaps.append([source.id, 0, "source_budget"])
            continue
        history = []
        current = {}
        for offset in range(days + 1):
            end = now - timedelta(days=offset)
            window = dict(start=utc(end - timedelta(hours=1)), end=utc(end))
            try:
                raw = reader.read(source, window, end)
                doc = snapshot(source, raw, window, config, end, getattr(reader, "secrets", ()))
            except (ValueError, OSError, LookupError, TypeError, OverflowError) as exc:
                reason = str(exc) if isinstance(exc, ObserverError) and str(exc) in (
                    "stale_samples", "stale_observation", "source_unavailable") else "unavailable_or_invalid"
                gaps.append([source.id, offset, reason])
                continue
            evidence[source.id, offset] = doc
            if doc["coverage"] != "complete":
                gaps.append([source.id, offset, "partial_or_empty"])
                continue
            grouped = _series(doc)
            if offset:
                grouped = {k: v for k, v in grouped.items()
                           if (end - v[-1][0]).total_seconds() <= config.max_age_seconds}
            if offset:
                history.append((end, grouped))
            else:
                current = grouped
        if not current:
            continue
        keys = set(current).union(*(set(series) for _, series in history))
        for key in sorted(keys):
            try:
                item = _compare(source, key, current.get(key), history, now)
            except (ArithmeticError, ObserverError):
                gaps.append([source.id, 0, "unrepresentable_shift"])
                continue
            if item.get("age_seconds", 0) > config.max_age_seconds:
                item.update(reason="stale_series", score=2)
            item["evidence_id"] = evidence[source.id, 0]["evidence_id"]
            candidates.append(item)
    for row in coverage:
        if row["status"] != "ok" or row["gaps"]:
            gaps.append([row["source"], row["question"], row["status"] if not row["gaps"] else "delivery_gap"])
        if row["changes"] and row["status"] in ("ok", "absent"):
            candidates.append(dict(source=row["source"], resource_id=row["resource_id"], series=row["question"],
                                   score=3, reason="observed_change", sequence=row["sequence"],
                                   changes=row["changes"], evidence_id=digest(row)))
    ranked = sorted(candidates, key=lambda r: (-r["score"], r["source"], r["resource_id"], r["series"]))
    selected = []
    omitted = Counter()
    graphs = {}
    for item in ranked:
        if not item["score"] or len(selected) >= limit:
            omitted[item["reason"] if not item["score"] else "rank_limit"] += 1
            continue
        uid = item["resource_id"]
        graph = graphs.get(uid) or impact(uid, edges, now, slow=slow, probes=probes)
        notes = _context(uid, context, now)
        related = {r["resource_id"] for r in graph["paths"]["declared_callers"] + graph["paths"]["declared_upstream"]}
        correlated = sorted({r["resource_id"] for r in ranked if r["score"] >= 3 and r["resource_id"] in related})
        pick = dict(item, context=notes[:8], omitted_context=max(0, len(notes) - 8), correlated=correlated)
        if len(encoded([*selected, pick, {**graphs, uid: graph}]).encode()) > 49152:
            omitted["byte_limit"] += 1
            continue
        graphs[uid] = graph
        selected.append(pick)
    uncertain = gaps or not ranked or any(r["reason"] == "cold_start" for r in ranked)
    report = dict(schema_version=1, end=utc(now), days=days, count=len(ranked), limit=limit, selected=selected,
                  status="watch" if selected else "unknown" if uncertain or omitted["byte_limit"] else "quiet",
                  omitted=dict(omitted), gaps=gaps[:32], omitted_gaps=max(0, len(gaps) - 32), impact=graphs,
                  assessments=ranked[:8], omitted_assessments=max(0, len(ranked) - 8))
    while len(encoded(report).encode()) > 65536 and report["assessments"]:
        report["assessments"].pop()
        report["omitted_assessments"] += 1
    require(len(encoded(report).encode()) <= 65536, "summary_limit")
    current_docs = [evidence[k] for k in sorted(evidence) if k[1] == 0 and evidence[k]["coverage"] == "complete"]
    _, facts = packet(current_docs)
    return report, {"snapshots": [evidence[k] for k in sorted(evidence)], "assessments": ranked,
                    "facts": facts, "coverage": list(coverage), "gaps": gaps,
                    "edges": [edge.as_dict() for edge in edges], "slow": sorted(slow),
                    "context": list(context), "probes": list(probes)}
