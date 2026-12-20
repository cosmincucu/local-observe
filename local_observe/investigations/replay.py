"""Deterministic recording-only investigations with bounded read capabilities."""
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import replace
from typing import Any

from .detectors import ABSENT, DETECTORS, FINDING, OBSERVED, PARTIAL, STOPPED, UNKNOWN, Outcome
from .errors import InvestigationError
from .evidence import Evidence, Recording, canonical_identifier
from .library import DETECTOR_IDS, catalog
from .loader import load

READ_ONLY = True
#: Bounded timeline entries in a report. A timeline longer than this is truncated and stated as such.
MAX_TIMELINE = 64
VERDICTS = ('clean', 'findings', 'unknown', 'incomplete')


def _digest(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(text.encode()).hexdigest()


def _resolve_session(value: Any, recording: Recording) -> str:
    if value is None:
        value = str(uuid.uuid5(uuid.NAMESPACE_OID, recording.digest()))
    else:
        value = canonical_identifier(value)
    if value in recording.resource_ids():
        raise InvestigationError('session_shares_evidence_identity')
    return value


def _outcomes(definition: dict[str, Any], evidence: Evidence) -> dict[str, Outcome]:
    outcomes: dict[str, Outcome] = {}
    for name in definition['detectors']:
        detector = DETECTORS.get(name)
        if detector is None:
            raise InvestigationError('unapproved_detector', name)
        evidence.begin()
        outcome = replace(detector(evidence), detector=name, evidence=evidence.touched())
        if (outcome.status in (OBSERVED, FINDING) and not outcome.evidence
                or (outcome.status == FINDING) != bool(outcome.findings)):
            raise InvestigationError('proof_absent', name)
        outcomes[name] = outcome
    return outcomes


def _collect(outcomes: dict[str, Outcome], session: str, package: str) -> dict[str, list[Any]]:
    findings: list[dict[str, Any]] = []
    hypotheses: list[dict[str, Any]] = []
    facts: list[dict[str, Any]] = []
    unknowns: list[str] = []
    contrary: list[str] = []
    known_findings: set[str] = set()
    for name, outcome in outcomes.items():
        for finding in outcome.findings:
            identity = _digest([session, package, name, finding])
            if identity in known_findings:
                continue
            known_findings.add(identity)
            findings.append({'id': identity, 'session': session, 'detector': name, **finding})
        for hypothesis in outcome.hypotheses:
            hypotheses.append({'detector': name, **hypothesis})
        for fact in outcome.facts:
            facts.append({'detector': name, **fact})
        unknowns.extend(f'{name}:{text}' for text in outcome.unknowns)
        contrary.extend(f'{name}:{text}' for text in outcome.contrary)
    return {'findings': findings, 'hypotheses': hypotheses, 'facts': facts,
            'unknowns': unknowns, 'contrary': contrary}


def _verdict(definition: dict[str, Any], evidence: Evidence, outcomes: dict[str, Outcome],
             collected: dict[str, list[Any]]) -> tuple[str, str]:
    statuses = {name: outcome.status for name, outcome in outcomes.items()}
    stopped = any(result.status == STOPPED for result in evidence.steps.values())
    if FINDING in statuses.values():
        return 'findings', 'detector-finding'
    if evidence.gaps:
        return 'incomplete', 'source-gap'
    if stopped:
        return 'incomplete', 'step-item-budget'
    if ABSENT in statuses.values() or STOPPED in statuses.values():
        return 'incomplete', 'evidence-absent'
    if PARTIAL in statuses.values():
        return 'unknown', 'evidence-partial'
    if (UNKNOWN in statuses.values() or collected['hypotheses']
            or collected['contrary'] or collected['unknowns']):
        return 'unknown', 'evidence-undecided'
    # Every declared detector ran, observed and proved its evidence; the definition's proof is checked
    # by the caller before this verdict is returned.
    if set(statuses) != set(definition['detectors']) or set(statuses.values()) != {OBSERVED}:
        return 'unknown', 'detector-incomplete'
    return 'clean', 'observed-with-proof'


def _views(definition: dict[str, Any], evidence: Evidence, outcomes: dict[str, Outcome],
           collected: dict[str, list[Any]], verdict: str, reason: str) -> dict[str, Any]:
    timeline: list[dict[str, Any]] = []
    for name, result in evidence.steps.items():
        for item in result.items:
            row = item.get('row')
            if not isinstance(row, dict):
                continue
            timeline.append({'at': row['timestamp'], 'source': item.get('source'), 'step': name,
                             'resource_id': item.get('resource_id'), 'citation': _digest(item)})
    timeline.sort(key=lambda entry: (entry['at'], entry['step'], entry['source'] or ''))
    truncated = len(timeline) > MAX_TIMELINE
    if truncated:
        timeline = timeline[:MAX_TIMELINE]
    detectors = [{'detector': name, 'status': outcome.status, 'reason': outcome.reason,
                  'evidence': list(outcome.evidence), 'facts': list(outcome.facts)}
                 for name, outcome in outcomes.items()]
    return {
        'timeline': timeline,
        'timeline_truncated': truncated,
        'evidence': {'steps': [result.as_dict() for result in evidence.steps.values()],
                     'detectors': detectors},
        'unknowns': {'unknowns': collected['unknowns'], 'hypotheses': collected['hypotheses'],
                     'contrary': collected['contrary'],
                     'unanswered': list(definition['unanswered'])},
        'decision': {'verdict': verdict, 'reason': reason,
                     'findings': [finding['id'] for finding in collected['findings']],
                     'complete': (not any(result.status == STOPPED for result in evidence.steps.values())
                                  and not evidence.gaps and not collected['unknowns']
                                  and not any(entry['status'] in (ABSENT, PARTIAL, STOPPED, UNKNOWN)
                                              for entry in detectors))},
    }


def _check_proof(definition: dict[str, Any], evidence: Evidence, outcomes: dict[str, Outcome],
                 views: dict[str, Any]) -> None:
    available = {'step': set(evidence.steps), 'detector': set(outcomes), 'view': set(views)}
    for reference in definition['proof']:
        kind, _, identifier = reference.partition(':')
        if identifier not in available[kind]:
            raise InvestigationError('proof_absent', reference)


FOLLOW_UP = {
    'storage-backup': 'Compare disk queues and matching backup runs. Verify restore evidence separately.',
    'service-reliability': 'Compare the failing vantage with internal health and recent dependency changes.',
    'network-equipment': 'Confirm controller reachability and sleep state before attributing a disappearance.',
    'ai-infrastructure': 'Compare member, weights and tool fingerprints with the approved change and measured scores.',
    'agent-automation': 'Check the last progress event and pending approvals in the same session.',
    'software-security': 'Confirm the running build, feed date and advisory range before reviewing a fix.',
}


def guide(package, evidence, outcomes, verdict):
    """Display text stays separate from the only identifiers eligible for a follow-up."""
    checks = list(dict.fromkeys(step for result in outcomes.values() if result.status != OBSERVED
                                for step in result.evidence))
    missing = [name for name, result in evidence.steps.items() if result.status != OBSERVED]
    if verdict == 'clean':
        return {'steps': [], 'stop': 'complete', 'display': 'No follow-up for this window.', 'view': 'decision'}
    if evidence.gaps or missing:
        return {'steps': [], 'stop': 'missing-or-budget', 'display': FOLLOW_UP[package], 'view': 'unknowns'}
    return {'steps': checks[:3], 'stop': 'once-per-step', 'display': FOLLOW_UP[package], 'view': 'evidence'}


def _package(package: str, definition: dict[str, Any], recording: Recording, session: str) -> dict[str, Any]:
    evidence = Evidence(recording, definition)
    outcomes = _outcomes(definition, evidence)
    collected = _collect(outcomes, session, package)
    collected['unknowns'].extend('missing-or-stale:' + source for source in sorted(evidence.gaps))
    for finding in collected['findings']:
        finding['resource_id'] = recording.subject
        finding['evidence'] = list(outcomes[finding['detector']].evidence)
    verdict, reason = _verdict(definition, evidence, outcomes, collected)
    views = _views(definition, evidence, outcomes, collected, verdict, reason)
    _check_proof(definition, evidence, outcomes, views)
    return {
        'package': package,
        'resource_id': recording.subject,
        'guide': guide(package, evidence, outcomes, verdict),
        'title': definition['title'],
        'version': definition['version'],
        'session': session,
        'verdict': verdict,
        'reason': reason,
        'complete': views['decision']['complete'],
        'findings': collected['findings'],
        'hypotheses': collected['hypotheses'],
        'facts': collected['facts'],
        'unknowns': collected['unknowns'],
        'contrary': collected['contrary'],
        'steps': [result.as_dict() for result in evidence.steps.values()],
        'views': views,
        'limits': {'limits': definition['limits'], 'cost': definition['cost'],
                   'applicability': definition['applicability'],
                   'rollback': definition['rollback'], 'unanswered': list(definition['unanswered'])},
    }


def replay(selection: Any, recording: Any, *, session: Any = None) -> dict[str, Any]:
    """Replay the selected packages over one recording and return the read-only report.

    Args:
        selection: the selection document accepted by :func:`.loader.load`.
        recording: a :class:`~.evidence.Recording` or a recording document to validate.
        session: an optional canonical UUID for this run; derived from the inputs when omitted. It must
            not equal a resource identifier the recording attributes evidence to.

    Raises:
        InvestigationError: the selection, recording or a package contract is invalid, a detector claimed
            an observation without evidence, a proof reference is absent, or the detector table drifted.
    """
    if set(DETECTORS) != set(DETECTOR_IDS):
        raise InvestigationError('detector_table_mismatch')
    selected = load(selection)
    document = recording if isinstance(recording, Recording) else Recording(recording)
    session_id = _resolve_session(session, document)

    packages: dict[str, Any] = {}
    for package, definition in selected.items():
        packages[package] = _package(package, definition, document, session_id)

    report = {'schema_version': 1, 'read_only': READ_ONLY, 'session': session_id,
              'observed_at': document.observed_at(), 'packages': packages, 'effects': []}
    report['replay'] = _digest(report)
    return report


__all__ = ['READ_ONLY', 'VERDICTS', 'catalog', 'replay']
