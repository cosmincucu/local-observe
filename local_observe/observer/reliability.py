"""Scheduled completion over a bounded UTC interval, independent of the delivery session."""
from __future__ import annotations

from collections import Counter
import datetime as dt
import re

from .contract import instant, require, utc
from .provenance import is_digest, label


def _cause(document, fallback):
    # Partial cycles can have no top-level error but retain a specific source error.
    errors = [document.get('error'), *(a.get('error') for a in document['activity'])]
    return next((e for e in errors if isinstance(e, str) and re.fullmatch('[a-z0-9_]{1,64}', e)), fallback)


def _outcome(document, slot, cadence):
    if document is None:
        return 'missing', 'not_recorded'
    if (document.get('trigger', 'scheduled') != 'scheduled'
            or int(instant(document['started_at']).timestamp()) // cadence != slot):
        return 'failed', 'schedule_mismatch'
    status = document['status']
    if status == 'completed':
        if document['coverage'] == 'complete':
            return 'completed', None
        status = 'partial'
    if status == 'running':
        return 'in_flight', 'still_running'
    if status not in ('partial', 'failed', 'skipped'):
        return 'failed', 'invalid_status'
    return status, _cause(document, status)


def report(journal, *, since: str, until: str, cadence_seconds: int = 3600, include_slots: bool = False) -> dict:
    """One indexed read per expected ID. Manual and event rows cannot fill missing hours."""
    start, end = instant(since), instant(until)
    require(type(cadence_seconds) is int and 60 <= cadence_seconds <= 86400, 'invalid_reliability_cadence')
    require(0 < (end - start).total_seconds() <= 31 * 86400, 'invalid_reliability_window')
    require(all(bound.timestamp() % cadence_seconds == 0 for bound in (start, end)), 'unaligned_reliability_window')
    first, stop = (int(bound.timestamp()) // cadence_seconds for bound in (start, end))
    expected = stop - first
    require(expected <= 1488, 'reliability_too_many_slots')
    counts = dict.fromkeys(('completed', 'partial', 'failed', 'skipped', 'missing', 'in_flight'), 0)
    causes = Counter()
    identities = {key: Counter() for key in ('configured_model', 'provider', 'response_model', 'member_sha256')}
    slots = []
    for slot in range(first, stop):
        cycle_id = f'scheduled-{cadence_seconds}-{slot}'
        document = journal.get(cycle_id)
        status, cause = _outcome(document, slot, cadence_seconds)
        counts[status] += 1
        if cause:
            causes[cause] += 1
        if document:
            for call in document['model_calls']:
                provenance = call.get('provenance') or {}
                for key in ('configured_model', 'provider', 'response_model'):
                    identities[key][label(provenance.get(key)) or 'unknown'] += 1
                member = call.get('model_route', {}).get('member_sha256')
                identities['member_sha256'][member if is_digest(member) else 'unknown'] += 1
        if include_slots:
            time = dt.datetime.fromtimestamp(slot * cadence_seconds, dt.timezone.utc)
            slots.append({'cycle_id': cycle_id, 'start': utc(time), 'status': status, 'cause': cause})

    completed = counts['completed']
    return {'schema_version': 1, 'kind': 'scheduled-reliability', 'authorizes_delivery': False,
            'window': {'since': utc(start), 'until': utc(end), 'cadence_seconds': cadence_seconds},
            'counts': counts, 'causes': dict(causes), 'model_calls_by': identities,
            'completion': {'expected': expected, 'completed': completed, 'basis_points': completed * 10000 // expected,
                           'target_percent': 99, 'meets': completed * 100 >= 99 * expected},
            **({'slots': slots} if include_slots else {})}
