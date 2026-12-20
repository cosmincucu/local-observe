"""Read platform history and record proposals without touching the delivery rail."""
from __future__ import annotations

import datetime as dt
import json
import math
import sqlite3
from collections.abc import Mapping, Sequence
from contextlib import closing
from pathlib import Path
from typing import Any

from local_observe.inventory.validation import canonical, digest, timestamp, utc_text
from local_observe.observer import contract
from . import correlation, escalation, suppression
from .state import (Actor, StateError, Store, clock, control_declare, control_read,
                    control_write, identifier, label, require, validate_event)

SCHEMA_VERSION = 1

#: The most occurrences, decisions, deliveries and proposals one projection reads. They bound a
#: single incident's history, not the tables: reaching one is reported as a gap, so an operator
#: sees "this page is short" instead of an exact count the read did not have.
MAX_OCCURRENCES = 2000
MAX_DECISIONS = 250
MAX_DELIVERIES = 250
MAX_PROPOSALS = 100
#: SQLite VM instructions a history read may spend before it stops. The budget is spent on the
#: scan-shaped reads (`audit`, `outbox`), not on the indexed primary-key lookups.
READ_INSTRUCTIONS = 128_000
CHECK_INSTRUCTIONS = 100

PROPOSAL_PREFIX = 'incident-proposal:'
SILENCE_PREFIX = 'incident-silence:'
AI_LEDGER_PREFIX = 'incident-ai:'
AI_DAILY_CAP = 2

#: The audit operations this projection treats as decisions. Proposal and delivery operations are
#: separate because they are about a proposal or an outbox row, not the incident's own action set.
DECISION_OPERATIONS = (
    'escalation.enrolled', 'escalation.stage', 'escalation.acknowledged', 'escalation.suppressed',
    'escalation.closed', 'incident.silenced', 'incident.resumed', 'incident.dismissed', 'incident.observed',
)
DELIVERY_RETRY_OPERATION = 'notification.retry_requested'

#: The observer evidence query types `state.validate_event` admits, repeated here because a replay
#: document carries the same six words and a seventh would be a foreign claim, not a shorter read.
EVIDENCE_QUERY_TYPES = ('gatus-result', 'observed-snapshot', 'metric-threshold', 'source-heartbeat',
                        'sigma-count', 'sigma-source-coverage', 'log-records')
#: The proposals an operator can see. A proposal kind is bounded so a view never has to guess at
#: an arbitrary stored word; `material` is the caller's statement, not a severity.
PROPOSAL_KINDS = ('impact', 'severity', 'recovery', 'recurrence', 'delivery', 'maintenance', 'explanation')
PROPOSAL_ORIGINS = ('ai', 'rule', 'observer', 'human')


class IncidentHistoryError(ValueError):
    """A history or replay document this build cannot describe without guessing."""


def _prefix_range(prefix: str) -> tuple[str, str]:
    """Return the inclusive/exclusive bounds for one control-key prefix range."""
    return prefix, prefix[:-1] + chr(ord(prefix[-1]) + 1)


def _proposal_prefix(incident_id: str) -> str:
    return PROPOSAL_PREFIX + incident_id + ':'


def _proposal_key(incident_id: str, proposal_id: str) -> str:
    return _proposal_prefix(incident_id) + proposal_id


def _silence_key(incident_id: str) -> str:
    return SILENCE_PREFIX + incident_id


def _ai_key(now: dt.datetime) -> str:
    return AI_LEDGER_PREFIX + now.astimezone(dt.timezone.utc).date().isoformat()


def _gap(gaps: list[dict[str, str]], code: str, detail: str) -> None:
    """Record one gap once. A gap is a fact about the read, not a per-row error counter."""
    if not any(item['code'] == code and item['detail'] == detail for item in gaps):
        gaps.append({'code': code, 'detail': detail})


def _readonly(store: Store) -> sqlite3.Connection:
    """Open one read-only connection with a deferred transaction, never `Store.transaction`."""
    connection = sqlite3.connect(Path(store.path).resolve().as_uri() + '?mode=ro', uri=True,
                                 isolation_level=None, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute('BEGIN')
    return connection


def _bounded(connection: sqlite3.Connection, sql: str, parameters: Sequence[Any], *,
             budget: int = READ_INSTRUCTIONS) -> tuple[list[sqlite3.Row], bool]:
    """Run one statement under a VM-instruction budget; `(rows, complete)`.

    An interrupted statement returns no rows and `complete=False`; the caller reports a gap. A
    bound that returned a partial list would be the one answer this module must not give.
    """
    spent = 0

    def progress() -> int:
        nonlocal spent
        spent += CHECK_INSTRUCTIONS
        return int(spent > budget)

    connection.set_progress_handler(progress, CHECK_INSTRUCTIONS)
    try:
        rows = connection.execute(sql, parameters).fetchall()
        return rows, True
    except sqlite3.Error:
        return [], False
    finally:
        connection.set_progress_handler(None, 0)


def _payload(value: Any) -> Mapping[str, Any] | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _uuid(value: Any) -> str | None:
    try:
        identifier(value)
    except (StateError, TypeError, ValueError):
        return None
    return value


def _moment(value: Any) -> str | None:
    try:
        return utc_text(timestamp(value))
    except (TypeError, ValueError):
        return None


def _occurrence(row: Mapping[str, Any], number: int, *,
                gaps: list[dict[str, str]]) -> dict[str, Any] | None:
    """Turn one stored event row into an occurrence, or refuse the row as a named gap.

    A payload this build cannot read is not shown as an event with empty fields. Its row is on
    record, and the gap says so; the next occurrence is judged on its own merits.
    """
    event = _payload(row['payload'])
    if event is None:
        _gap(gaps, 'occurrence-unreadable', 'one or more event payloads for this incident are not readable JSON')
        return None
    resource_id = event.get('resource_id')
    if resource_id is not None and _uuid(resource_id) is None:
        _gap(gaps, 'occurrence-resource-invalid',
             'one or more events name a resource that is not a canonical UUID')
        return None
    try:
        validate_event(event, timestamp(row['received_at']))
        condition_key = suppression.condition_key(event)
    except (StateError, TypeError, ValueError, KeyError):
        _gap(gaps, 'occurrence-condition-invalid', 'one or more events do not carry a complete condition identity')
        return None
    observed_at = _moment(event.get('observed_at'))
    window = event.get('window')
    if observed_at is None or not isinstance(window, Mapping) or set(window) != {'start', 'end'}:
        _gap(gaps, 'occurrence-time-invalid', 'one or more events do not carry a readable evaluation window')
        return None
    status = event.get('status')
    transition = 'repeat'
    if number == 1:
        transition = 'opened'
    elif status == 'resolved':
        transition = 'recovery'
    refs: list[dict[str, Any]] = []
    for item in event.get('evidence') or []:
        if item['parameters'].get('resource_id', resource_id) == resource_id:
            refs.append({'resource_id': resource_id, **dict(item)})
        else:
            _gap(gaps, 'occurrence-evidence-invalid',
                 'one or more event evidence references do not belong to their event')
    return {
        'number': number,
        'event_id': row['id'],
        'condition_key': condition_key,
        'source': event.get('source'),
        'source_event_id': event.get('source_event_id'),
        'rule_id': event.get('rule_id'),
        'rule_version': event.get('rule_version'),
        'kind': event.get('kind'),
        'severity': event.get('severity'),
        'status': status,
        'resource_id': resource_id,
        'observed_at': observed_at,
        'received_at': row['received_at'],
        'window': dict(window),
        'transition': transition,
        'evidence': refs,
    }


def _occurrences(connection: sqlite3.Connection, incident_id: str, gaps: list[dict[str, str]]
                 ) -> list[dict[str, Any]]:
    rows, complete = _bounded(connection,
        'SELECT id, source_event_id, received_at, payload FROM events WHERE incident_id=?'
        ' ORDER BY rowid LIMIT ?', (incident_id, MAX_OCCURRENCES + 1))
    if not complete:
        _gap(gaps, 'occurrences-incomplete', 'The event read exceeded its budget.')
    if len(rows) > MAX_OCCURRENCES:
        _gap(gaps, 'occurrences-capped',
             f'the incident has more than {MAX_OCCURRENCES} occurrence rows; this page shows its oldest')
        rows = rows[:MAX_OCCURRENCES]
    occurrences: list[dict[str, Any]] = []
    previous = {}
    for row in rows:
        item = _occurrence(row, len(occurrences) + 1, gaps=gaps)
        if item is not None:
            occurrences.append(item)
            key = item['condition_key']
            if previous.get(key) == 'resolved' and item['status'] == 'firing':
                item['transition'] = 'recurrence'
            previous[key] = item['status']
    return occurrences


def _resources(occurrences: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """Per-resource occurrence and evidence sets, kept in first-seen order."""
    resources: dict[str, dict[str, Any]] = {}
    seen = set()
    for item in occurrences:
        resource_id = item.get('resource_id')
        if resource_id is None:
            continue
        entry = resources.setdefault(resource_id, {'occurrences': 0, 'first_seen': item['observed_at'],
                                                   'last_seen': item['observed_at'],
                                                   'severities': [], 'evidence': []})
        entry['occurrences'] += 1
        entry['first_seen'] = min(entry['first_seen'], item['observed_at'])
        entry['last_seen'] = max(entry['last_seen'], item['observed_at'])
        if item.get('severity') and item['severity'] not in entry['severities']:
            entry['severities'].append(item['severity'])
        for ref in item.get('evidence') or []:
            key = digest(ref)
            if key not in seen:
                seen.add(key)
                entry['evidence'].append({**ref, 'digest': key})
    return resources


def _updates(occurrences: Sequence[Mapping[str, Any]], deliveries: Sequence[Mapping[str, Any]],
             windows: Sequence[Mapping[str, Any]], gaps: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Material changes the operator must see, derived only from durable rows and deduplicated."""
    updates: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, subject: str, **detail: Any) -> None:
        key = (kind, subject)
        if key in seen:
            return
        seen.add(key)
        updates.append({'kind': kind, 'subject': subject, 'material': True, **detail})

    first_resource: str | None = None
    previous_severity: dict[str | None, str | None] = {}
    for item in occurrences:
        resource_id = item.get('resource_id')
        if first_resource is None and resource_id is not None:
            first_resource = resource_id
        elif resource_id is not None and first_resource != resource_id:
            add('new-impact', resource_id, at=item['observed_at'], severity=item.get('severity'))
        severity = item.get('severity')
        if item['condition_key'] in previous_severity and severity != previous_severity[item['condition_key']]:
            add('severity-change', item['event_id'], resource_id=resource_id, at=item['observed_at'],
                previous=previous_severity[item['condition_key']], severity=severity)
        previous_severity[item['condition_key']] = severity
        if item.get('transition') == 'recovery':
            add('recovery', item['event_id'], at=item['observed_at'], resource_id=resource_id)
        elif item.get('transition') == 'recurrence':
            add('recurrence', item['event_id'], at=item['observed_at'], resource_id=resource_id)
    for delivery in deliveries:
        if delivery.get('unresolved'):
            add('unresolved-delivery', delivery['delivery_id'], transition=delivery.get('transition'),
                status=delivery.get('outcome'))
        if delivery.get('suppressed'):
            add('maintenance' if 'maintenance' in str(delivery['suppressed']) else 'delivery-suppressed',
                delivery['delivery_id'], reason=delivery['suppressed'])
    for window in windows:
        add('maintenance', str(window.get('id')), selector=window.get('resource_id') or window.get('rule_id'),
            ends_at=window.get('ends_at'), reason=window.get('reason'))
    return updates


def _decisions(connection: sqlite3.Connection, incident_id: str, occurrences: Sequence[Mapping[str, Any]],
               windows: Sequence[Mapping[str, Any]], gaps: list[dict[str, str]]) -> tuple[list[dict[str, Any]],
                                                                                          bool]:
    decisions: list[dict[str, Any]] = []
    acknowledged = False
    rows, complete = _bounded(
        connection,
        'SELECT sequence,at,actor,operation,subject,detail FROM audit WHERE subject=?'
        ' AND operation IN (' + ','.join('?' * len(DECISION_OPERATIONS)) + ') ORDER BY sequence LIMIT ?',
        (incident_id, *DECISION_OPERATIONS, MAX_DECISIONS + 1))
    if not complete:
        _gap(gaps, 'decisions-incomplete',
             'the incident decision history stopped at its read budget; an acknowledgement or'
             ' ladder rung may be missing')
    elif len(rows) > MAX_DECISIONS:
        _gap(gaps, 'decisions-capped',
             f'the incident has more than {MAX_DECISIONS} decision rows; this page shows its oldest')
    for row in rows[:MAX_DECISIONS]:
        detail = _payload(row['detail'])
        if detail is None:
            _gap(gaps, 'decision-unreadable', 'one or more stored decision rows are not readable JSON')
            detail = {}
        item = {'kind': 'audit', 'operation': row['operation'], 'at': row['at'], 'actor': row['actor'],
                'sequence': row['sequence'], 'detail': detail}
        decisions.append(item)
        if row['operation'] == 'escalation.acknowledged':
            acknowledged = True
    actions, complete = _bounded(
        connection,
        'SELECT id,requester,status,created_at,expires_at,decided_by,payload FROM actions'
        " WHERE CASE WHEN json_valid(payload) THEN json_extract(payload,'$.incident_id') END=?"
        ' ORDER BY rowid LIMIT ?', (incident_id, MAX_DECISIONS + 1))
    if not complete:
        _gap(gaps, 'decisions-incomplete',
             'the incident action history stopped at its read budget; a human decision may be missing')
    elif len(actions) > MAX_DECISIONS:
        _gap(gaps, 'decisions-capped',
             f'the incident has more than {MAX_DECISIONS} action rows; this page shows its oldest')
    for row in actions[:MAX_DECISIONS]:
        payload = _payload(row['payload'])
        if payload is None:
            _gap(gaps, 'decision-unreadable', 'one or more stored action payloads are not readable JSON')
            payload = {}
        decisions.append({'kind': 'action', 'action_id': row['id'], 'status': row['status'],
                          'requester': row['requester'], 'decided_by': row['decided_by'],
                          'created_at': row['created_at'], 'expires_at': row['expires_at'],
                          'action': payload.get('action')})
        if row['status'] in escalation.ACK_STATUSES:
            acknowledged = True
    for window in windows:
        decisions.append({'kind': 'maintenance', **dict(window)})
    return decisions, acknowledged


def _deliveries(connection: sqlite3.Connection, store: Store, incident_id: str,
                gaps: list[dict[str, str]]) -> list[dict[str, Any]]:
    rows, complete = _bounded(
        connection,
        'SELECT sequence,id,payload,status,attempts,available_at,channel FROM outbox'
        ' WHERE incident_id=? ORDER BY sequence LIMIT ?', (incident_id, MAX_DELIVERIES + 1))
    if not complete:
        _gap(gaps, 'deliveries-incomplete',
             'the incident delivery history stopped at its read budget; an unresolved delivery may be missing')
    elif len(rows) > MAX_DELIVERIES:
        _gap(gaps, 'deliveries-capped',
             f'the incident has more than {MAX_DELIVERIES} delivery rows; this page shows its oldest')
    rows = rows[:MAX_DELIVERIES]
    primary = store.notification_policy.channel
    configured = set(store.channel_policies)
    items: list[dict[str, Any]] = []
    for row in rows:
        payload = _payload(row['payload'])
        transition = payload.get('transition') if payload else None
        delivery_id = row['id']
        channel = row['channel'] or primary
        board = channel if channel in configured else None
        if board is None:
            _gap(gaps, 'notification-board-missing',
                 'one or more deliveries name a channel this process has not configured')
        reservation = connection.execute(
            'SELECT channel,destination FROM notification_reservations WHERE outbox_id=?'
            ' ORDER BY id DESC LIMIT 1', (delivery_id,)).fetchone()
        suppression = connection.execute('SELECT reason FROM notification_suppressions WHERE outbox_id=?',
                                         (delivery_id,)).fetchone()
        attempts = [dict(item) for item in connection.execute(
            'SELECT started_at,finished_at,result,cause FROM notification_attempts WHERE outbox_id=?'
            ' ORDER BY rowid DESC LIMIT 20', (delivery_id,)).fetchall()]
        latest = attempts[0] if attempts else None
        outcome = row['status']
        if row['status'] == 'sending' or (latest and latest.get('result') in ('sending', 'unknown')):
            outcome = 'unknown'
        elif suppression is not None:
            outcome = 'suppressed'
        elif row['status'] == 'dead':
            outcome = 'failed'
        unresolved = outcome in ('pending', 'sending', 'unknown', 'failed') and suppression is None
        items.append({'delivery_id': delivery_id, 'sequence': row['sequence'],
                      'transition': transition if isinstance(transition, str) else None,
                      'status': row['status'], 'outcome': outcome,
                      'attempts': row['attempts'], 'attempt_history': attempts,
                      'cause': latest.get('cause') if latest else None,
                      'available_at': row['available_at'], 'channel': channel,
                      'board': board,
                      'destination': reservation['destination'] if reservation else None,
                      'suppressed': suppression['reason'] if suppression else None,
                      'unresolved': unresolved, 'retried': False})
        if payload is not None and payload.get('delivery_id') not in (None, delivery_id):
            _gap(gaps, 'delivery-payload-mismatch',
                 'one or more delivery payloads name a different delivery identity')
    if items:
        marks = ','.join('?' * len(items))
        retried, complete = _bounded(
            connection,
            f"SELECT subject FROM audit WHERE operation=? AND subject IN ({marks})",
            (DELIVERY_RETRY_OPERATION, *[item['delivery_id'] for item in items]))
        if not complete:
            _gap(gaps, 'deliveries-incomplete',
                 'the delivery retry history stopped at its read budget; a retry may be missing')
        retried_ids = {row['subject'] for row in retried}
        for item in items:
            item['retried'] = item['delivery_id'] in retried_ids
    return items


def _proposals(connection: sqlite3.Connection, incident_id: str, now: dt.datetime,
               gaps: list[dict[str, str]]) -> dict[str, Any]:
    start, end = _prefix_range(_proposal_prefix(incident_id))
    rows, complete = _bounded(
        connection,
        'SELECT key,value,updated_at FROM notification_control WHERE key>=? AND key<? ORDER BY key LIMIT ?',
        (start, end, MAX_PROPOSALS + 1))
    if not complete:
        _gap(gaps, 'proposals-incomplete',
             'the incident proposal history stopped at its read budget; a proposal may be missing')
    elif len(rows) > MAX_PROPOSALS:
        _gap(gaps, 'proposals-capped',
             f'the incident has more than {MAX_PROPOSALS} proposals; this page shows its oldest')
    items: list[dict[str, Any]] = []
    for row in rows[:MAX_PROPOSALS]:
        document = _payload(row['value'])
        if not isinstance(document, dict) or document.get('incident_id') != incident_id:
            _gap(gaps, 'proposal-unreadable', 'one or more stored proposals do not belong to this incident')
            continue
        items.append(document)
    silence_raw = control_read(connection, _silence_key(incident_id))
    silent = False
    if silence_raw is not None:
        document = _payload(silence_raw)
        if document is None:
            _gap(gaps, 'silence-unreadable', 'the stored silence switch for this incident is not readable JSON')
        else:
            silent = bool(document.get('silent'))
    ledger = control_read(connection, _ai_key(now))
    try:
        ai_created = int(ledger) if ledger is not None else 0
    except (TypeError, ValueError):
        ai_created = 0
        _gap(gaps, 'ai-ledger-unreadable', 'the AI proposal ledger for today is not a canonical integer')
    return {'silent': silent, 'items': items, 'ai_created_today': ai_created, 'ai_daily_cap': AI_DAILY_CAP}


def _recurrence(connection: sqlite3.Connection, incident_id: str, condition_key: str,
                opened_at: str) -> dict[str, Any]:
    """The same condition's nearest resolved predecessor and open successor, both by instants."""
    def adjacent(direction, order):
        row = connection.execute(
            f'SELECT id FROM incidents WHERE condition_key=? AND (opened_at,rowid) {direction} '
            '(?,(SELECT rowid FROM incidents WHERE id=?)) '
            f'ORDER BY opened_at {order},rowid {order} LIMIT 1',
            (condition_key, opened_at, incident_id)).fetchone()
        return row['id'] if row else None

    return {'previous': adjacent('<', 'DESC'), 'next': adjacent('>', 'ASC')}


def project(store: Store, incident_id: str, *, now: dt.datetime | None = None,
            replay: Mapping[str, Any] | None = None,
            context: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Return the bounded, read-only history of one incident.

    Args:
        store: The operational store whose file is read. Nothing is written and no delivery is
            claimed.
        incident_id: A canonical incident UUID. An id that names no row returns a projection whose
            `status` is ``missing`` rather than raising, so a page can say that plainly.
        now: The UTC instant used for maintenance windows and the AI day; defaults to the clock.
        replay: An optional cycle document from `observer.journal.Journal.replay`. Its findings
            are validated and must name only resources that occur in this incident; foreign or
            malformed evidence raises `IncidentHistoryError` instead of being attached.
        context: The optional synthetic context that belongs to that replay (missing inputs and
            backup timing). It is reported as gaps and hypotheses, never as incident evidence.

    Returns:
        A mapping with `incident_id`, `incident_key`, `status`, `resource_id`, `occurrences`,
        `decisions` and `deliveries`, plus the per-resource evidence, material `updates`, durable
        `proposals`, recurrence links, gaps and the validated replay when one was supplied.

    Raises:
        StateError: The incident id is not a canonical UUID, or the operational file cannot be
            read as this build's schema.
        IncidentHistoryError: Supplied replay evidence is malformed or belongs to another
            incident.
    """
    incident_id = identifier(incident_id)
    now = clock(now)
    gaps: list[dict[str, str]] = []
    try:
        with closing(_readonly(store)) as connection:
            row = connection.execute(
                'SELECT id,condition_key,resource_id,status,opened_at,updated_at,last_event_id'
                ' FROM incidents WHERE id=?', (incident_id,)).fetchone()
            if row is None:
                return {'schema_version': SCHEMA_VERSION, 'incident_id': incident_id,
                        'incident_key': None, 'status': 'missing', 'resource_id': None,
                        'occurrences': [], 'occurrence_count': 0, 'resources': {}, 'decisions': [],
                        'deliveries': [], 'updates': [], 'proposals': {'silent': False, 'items': [],
                        'ai_created_today': 0, 'ai_daily_cap': AI_DAILY_CAP}, 'silent': False,
                        'evidence': [],
                        'recurrence': {'previous': None, 'next': None}, 'gaps': [
                            {'code': 'incident-missing', 'detail': 'no incident row has this id'}],
                        'replay': None}
            status = row['status'] if row['status'] in ('open', 'resolved') else 'unknown'
            if status == 'unknown':
                _gap(gaps, 'incident-status-invalid',
                     'the incident row carries a status this build does not admit')
            anchor = connection.execute('SELECT payload FROM events WHERE id=?',
                                        (row['last_event_id'],)).fetchone()
            anchor_event = _payload(anchor['payload']) if anchor is not None else None
            if anchor_event is None:
                _gap(gaps, 'incident-anchor-unreadable',
                     'the event that opened this incident is absent or has an unreadable payload')
            occurrences = _occurrences(connection, incident_id, gaps)
            links = {link['condition_key']: correlation.parse_rationale(link['rationale'])
                     for link in connection.execute(
                         'SELECT condition_key,rationale FROM incident_members WHERE incident_id=? LIMIT ?',
                         (incident_id, MAX_OCCURRENCES))}
            for item in occurrences:
                item['correlation'] = links.get(item['condition_key'], [])
            resources = _resources(occurrences)
            windows: list[Mapping[str, Any]] = []
            try:
                live = suppression._scan(connection, now)
                if live.get('bound_exceeded') or live.get('unusable') or live.get('unattested'):
                    _gap(gaps, 'maintenance-read-incomplete',
                         'the live maintenance windows could not all be checked; a maintenance boundary may be missing')
                rules = {item['rule_id'] for item in occurrences}
                for window in live.get('windows', []):
                    if window['covers_now'] and (window.get('resource_id') in resources
                                                 or window.get('rule_id') in rules):
                        windows.append(window)
            except (StateError, sqlite3.Error):
                _gap(gaps, 'maintenance-read-incomplete',
                     'the live maintenance windows could not be read; a maintenance boundary may be missing')
            decisions, acknowledged = _decisions(connection, incident_id, occurrences, windows, gaps)
            deliveries = _deliveries(connection, store, incident_id, gaps)
            proposals = _proposals(connection, incident_id, now, gaps)
            recurrence = _recurrence(connection, incident_id, row['condition_key'], row['opened_at'])
            updates = _updates(occurrences, deliveries, windows, gaps)
            if recurrence['previous'] is not None and status == 'open':
                updates.append({'kind': 'recurrence', 'subject': recurrence['previous'],
                                'material': True, 'incident_id': incident_id})
            evidence: list[dict[str, Any]] = []
            seen = set()
            for item in occurrences:
                for ref in item['evidence']:
                    key = digest(ref)
                    if key not in seen:
                        seen.add(key)
                        evidence.append({**ref, 'digest': key, 'event_id': item['event_id']})
            projection = {'schema_version': SCHEMA_VERSION, 'incident_id': incident_id,
                          'incident_key': row['condition_key'], 'status': status,
                          'resource_id': row['resource_id'], 'opened_at': row['opened_at'],
                          'updated_at': row['updated_at'], 'last_event_id': row['last_event_id'],
                          'occurrences': occurrences, 'occurrence_count': len(occurrences),
                          'resources': resources, 'decisions': decisions,
                          'acknowledged': acknowledged, 'deliveries': deliveries,
                          'updates': updates, 'proposals': proposals,
                          'silent': proposals['silent'], 'evidence': evidence,
                          'recurrence': recurrence, 'gaps': gaps}
    except sqlite3.Error as exc:
        raise StateError('Incident history could not be read') from exc
    if replay is not None:
        projection['replay'] = replay_evidence(replay, resources=set(resources), context=context)
        for gap in projection['replay']['gaps']:
            _gap(gaps, gap['code'], gap['detail'])
    return projection


def _proposal_document(incident: Mapping[str, Any], proposal: Any, actor: Actor,
                       now: dt.datetime, resources: set[str]) -> tuple[dict[str, Any], bool]:
    """Validate one proposal and return `(document, ai_spend)`; `ai_spend` says it consumes a slot."""
    if not isinstance(proposal, Mapping):
        raise StateError('Proposal must be an object')
    allowed = {'schema_version', 'proposal_id', 'kind', 'summary', 'resource_id', 'evidence',
               'origin', 'mandatory', 'material'}
    if set(proposal) - allowed or 'kind' not in proposal or 'summary' not in proposal:
        raise StateError('Invalid proposal fields')
    kind = proposal['kind']
    if kind not in PROPOSAL_KINDS:
        raise StateError('Invalid proposal kind')
    summary = proposal['summary']
    if not isinstance(summary, str) or not 1 <= len(summary) <= 2000:
        raise StateError('Invalid proposal summary')
    origin = proposal.get('origin', 'ai')
    if origin not in PROPOSAL_ORIGINS:
        raise StateError('Invalid proposal origin')
    require(actor, {'rule': 'producer', 'human': 'human'}.get(origin, 'proposer'))
    mandatory = proposal.get('mandatory', False)
    material = proposal.get('material', False)
    notify = mandatory or (material and origin == 'rule')
    if type(mandatory) is not bool or type(material) is not bool or type(notify) is not bool:
        raise StateError('Invalid proposal flags')
    if mandatory and origin != 'rule':
        raise StateError('Only a rule proposal may be mandatory')
    resource_id = proposal.get('resource_id')
    if resource_id is not None:
        identifier(resource_id)
        if resource_id not in resources:
            raise StateError('Proposal evidence belongs to another incident')
    evidence = proposal.get('evidence', [])
    if not isinstance(evidence, list) or len(evidence) > 20:
        raise StateError('Proposal evidence must be a bounded list')
    checked: list[dict[str, Any]] = []
    for item in evidence:
        if not isinstance(item, Mapping) or len(canonical(item).encode()) > 4096:
            raise StateError('Proposal evidence must be bounded objects')
        item_resource = item.get('resource_id')
        if item_resource is not None:
            identifier(item_resource)
            if item_resource not in resources or (resource_id and resource_id != item_resource):
                raise StateError('Proposal evidence belongs to another incident')
        checked.append(dict(item))
    if 'proposal_id' in proposal:
        label(proposal['proposal_id'])
        proposal_id = proposal['proposal_id']
    else:
        proposal_id = digest(canonical([incident['id'], kind, resource_id, summary, origin, checked]))
    document = {'schema_version': SCHEMA_VERSION, 'proposal_id': proposal_id,
                'incident_id': incident['id'], 'kind': kind, 'summary': summary,
                'resource_id': resource_id, 'evidence': checked, 'origin': origin,
                'mandatory': mandatory, 'material': material, 'notify': bool(notify),
                'status': 'proposed', 'created_at': utc_text(now), 'created_by': actor.identity,
                'dismissed_at': None, 'dismissed_by': None}
    return document, origin in ('ai', 'observer')


def _same_proposal(stored: Mapping[str, Any], document: Mapping[str, Any]) -> bool:
    """Compare the immutable half of a proposal; `created_at`, status and notify are not identity."""
    fields = ('schema_version', 'proposal_id', 'incident_id', 'kind', 'summary', 'resource_id',
              'evidence', 'origin', 'mandatory', 'material')
    return all(stored.get(name) == document.get(name) for name in fields)


def propose(store, incident_id, proposal, actor, *, now=None, model_available=True, board_available=True):
    """Simulate a typed policy input. Journal observations use record_replay."""
    if isinstance(proposal, Mapping) and proposal.get('origin') == 'observer':
        raise StateError('Observer proposals require journal replay')
    return _propose(store, incident_id, proposal, actor, now=now,
                    model_available=model_available, board_available=board_available)


def _propose(store: Store, incident_id: str, proposal: Mapping[str, Any], actor: Actor, *,
            now: dt.datetime | None = None, model_available: bool = True,
            board_available: bool = True) -> dict[str, Any]:
    """File one recording-only proposal, idempotently, under the AI daily cap.

    A proposal is durable state, not a message. The same identity returns the original document;
    a changed document under an existing identity is refused. An AI proposal is refused before it
    is stored when the model is unavailable or the UTC day already holds `AI_DAILY_CAP` AI
    creations; a mandatory rule proposal bypasses both, because the urgent rule lane must work
    when the model does not.
    """
    incident_id = identifier(incident_id)
    require(actor, 'proposer', 'human', 'producer')
    now = clock(now)
    with store.transaction() as connection:
        incident = connection.execute('SELECT id,condition_key,resource_id,status FROM incidents WHERE id=?',
                                      (incident_id,)).fetchone()
        if incident is None:
            raise StateError('Unknown incident')
        rows = connection.execute('SELECT payload FROM events WHERE incident_id=? LIMIT ?',
                                  (incident_id, MAX_OCCURRENCES)).fetchall()
        resources = set()
        for row in rows:
            event = _payload(row['payload'])
            resource = event.get('resource_id') if event else None
            if _uuid(resource):
                resources.add(resource)
        if incident['resource_id'] is not None:
            resources.add(incident['resource_id'])
        document, ai_spend = _proposal_document(incident, proposal, actor, now, resources)
        key = _proposal_key(incident_id, document['proposal_id'])
        silence_raw = control_read(connection, _silence_key(incident_id))
        silence_doc = _payload(silence_raw) if silence_raw else None
        silent = bool(silence_doc and silence_doc.get('silent'))
        existing = control_read(connection, key)
        if ai_spend and (silent or not board_available or not model_available):
            reason = 'silent' if silent else 'board-missing' if not board_available else 'model-unavailable'
            store.audit(connection, now, actor.identity, 'incident.proposal_refused',
                        document['proposal_id'], {'reason': reason, 'origin': document['origin']})
            return {**document, 'created': False, 'status': 'refused', 'reason': reason}
        if existing is not None:
            stored = _payload(existing)
            if stored and stored.get('origin') == document['origin'] == 'observer':
                return _observe(connection, store, stored, document, actor, now)
            if stored is None or not _same_proposal(stored, document):
                raise StateError('Proposal retry changed contents')
            return {**stored, 'created': False}
        if ai_spend:
            ledger_key = _ai_key(now)
            ledger = control_read(connection, ledger_key)
            try:
                spent = int(ledger) if ledger is not None else 0
            except (TypeError, ValueError):
                spent = AI_DAILY_CAP
            if not 0 <= spent < AI_DAILY_CAP:
                store.audit(connection, now, actor.identity, 'incident.proposal_refused',
                            document['proposal_id'], {'reason': 'ai-daily-cap', 'origin': 'ai'})
                return {**document, 'created': False, 'status': 'refused', 'reason': 'ai-daily-cap'}
        if control_declare(connection, key, canonical(document), now) == 0:
            stored = _payload(control_read(connection, key))
            if stored is None or not _same_proposal(stored, document):
                raise StateError('Proposal retry changed contents')
            return {**stored, 'created': False}
        if ai_spend:
            control_write(connection, ledger_key, str(spent + 1), now)
        store.audit(connection, now, actor.identity, 'incident.proposed', document['proposal_id'],
                    {'incident_id': incident_id, 'origin': document['origin'],
                     'mandatory': document['mandatory'], 'material': document['material'],
                     'resource_id': document['resource_id']})
        if document['origin'] == 'observer':
            return _observe(connection, store, document, document, actor, now, created=True)
        return {**document, 'created': True}


def _observe(connection, store, stored, document, actor, now, *, created=False):
    """Keep a single proposal with an immutable audit trail of distinct investigations."""
    incident = document['incident_id']
    cycle = document['evidence'][0]['cycle_id']
    receipt = 'incident-cycle:' + digest([incident, cycle])
    fingerprint = digest(document['evidence'])
    if not control_declare(connection, receipt, fingerprint, now):
        if control_read(connection, receipt) != fingerprint:
            raise StateError('Changed observation under an existing cycle')
        return {**stored, 'created': False, 'updated': False}
    subjects = set(stored.get('subjects', []))
    impacts = {item['resource_id'] for item in document['evidence']}
    material = bool(impacts - subjects)
    stored.update(subjects=sorted(subjects | impacts), updated_at=utc_text(now),
                  material=material, evidence=document['evidence'])
    control_write(connection, _proposal_key(incident, stored['proposal_id']), canonical(stored), now)
    store.audit(connection, now, actor.identity, 'incident.observed', incident,
                {'proposal_id': stored['proposal_id'], 'material': material,
                 'evidence': document['evidence']})
    return {**stored, 'created': created, 'updated': not created}


def record_replay(store, incident_id, journal, cycle_id, actor, *, now, board_available=True):
    """Record a validated final answer against an explicitly selected incident."""
    require(actor, 'proposer')
    cycle = journal.replay(cycle_id)
    if cycle.get('status') not in ('completed', 'partial') or not cycle.get('answer'):
        return {'status': 'unavailable', 'created': False, 'notify': False}
    view = project(store, incident_id, replay=cycle, now=now)
    if view['status'] == 'missing':
        raise StateError('Unknown incident')
    findings = view['replay']['findings']
    if not findings:
        return {'status': 'no-finding', 'created': False, 'notify': False}
    evidence = [{'cycle_id': cycle_id, 'resource_id': finding['resource_id'],
                 'kind': finding['kind'], 'observed_at': finding['observed_at'],
                 'evidence_ids': finding['evidence_ids']} for finding in findings]
    return _propose(store, incident_id, {
        'origin': 'observer', 'proposal_id': digest(['observer', incident_id]),
        'kind': 'impact', 'summary': 'Recorded investigation evidence',
        'material': True, 'evidence': evidence,
    }, actor, now=now, board_available=board_available)


def dismiss(store: Store, incident_id: str, proposal_id: str, actor: Actor, *,
            now: dt.datetime | None = None) -> dict[str, Any]:
    """Dismiss one proposal without deleting it or changing the incident's claim."""
    incident_id = identifier(incident_id)
    label(proposal_id)
    require(actor, 'human')
    now = clock(now)
    with store.transaction() as connection:
        key = _proposal_key(incident_id, proposal_id)
        raw = control_read(connection, key)
        if raw is None:
            raise StateError('Unknown proposal')
        document = _payload(raw)
        if document is None:
            raise StateError('Stored proposal is not readable')
        if document.get('mandatory'):
            raise StateError('Mandatory rules cannot be dismissed through proposal review')
        if document.get('status') == 'dismissed':
            return document
        document.update(status='dismissed', dismissed_at=utc_text(now), dismissed_by=actor.identity)
        control_write(connection, key, canonical(document), now)
        store.audit(connection, now, actor.identity, 'incident.dismissed', incident_id,
                    {'proposal_id': proposal_id})
        return document


def silence(store: Store, incident_id: str, actor: Actor, *, silent: bool = True,
            now: dt.datetime | None = None) -> dict[str, Any]:
    """Set the durable silence switch for this incident's proposals; the record stays writable."""
    incident_id = identifier(incident_id)
    if type(silent) is not bool:
        raise StateError('Silence must be a boolean')
    require(actor, 'human')
    now = clock(now)
    with store.transaction() as connection:
        if connection.execute('SELECT 1 FROM incidents WHERE id=?', (incident_id,)).fetchone() is None:
            raise StateError('Unknown incident')
        document = {'schema_version': SCHEMA_VERSION, 'incident_id': incident_id, 'silent': silent,
                    'updated_at': utc_text(now), 'updated_by': actor.identity}
        control_write(connection, _silence_key(incident_id), canonical(document), now)
        store.audit(connection, now, actor.identity,
                    'incident.silenced' if silent else 'incident.resumed', incident_id,
                    {'silent': silent})
        return document


def replay_evidence(replay: Mapping[str, Any], *, resources: set[str] | None = None,
                    context: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Validate one `Journal.replay` document and return its per-resource findings and gaps.

    The replay is the observer's own retained record. Its evidence items are bound to one
    resource UUID each and its findings must cite evidence about that same resource; a row that
    contradicts that binding is refused, not attached to the incident. A partial observation is
    a gap, a missing input is a gap, and a backup-timing explanation is a hypothesis with
    `verified: False`, never a cause.
    """
    if not isinstance(replay, Mapping):
        raise IncidentHistoryError('Replay must be an object')
    if type(replay.get('schema_version')) is not int or replay['schema_version'] != 1:
        raise IncidentHistoryError('Replay has an unsupported schema version')
    status = replay.get('status')
    if status not in ('completed', 'partial'):
        raise IncidentHistoryError('Replay is not a validated completed or partial cycle')
    cycle_id = replay.get('cycle_id')
    if not isinstance(cycle_id, str) or not cycle_id:
        raise IncidentHistoryError('Replay names no cycle')
    answer = replay.get('answer')
    if not isinstance(answer, Mapping):
        raise IncidentHistoryError('Replay has no validated answer')
    gaps: list[dict[str, str]] = []
    evidence_rows = replay.get('evidence')
    if not isinstance(evidence_rows, list):
        raise IncidentHistoryError('Replay evidence is not a list')
    if status == 'partial':
        _gap(gaps, 'cycle-partial', 'Investigation coverage is incomplete.')
    if resources is not None:
        resources = {identifier(item) for item in resources}
    indexed: dict[str, dict[str, Any]] = {}
    evidence: list[dict[str, Any]] = []
    for row in evidence_rows:
        if not isinstance(row, Mapping):
            raise IncidentHistoryError('Replay evidence item is not an object')
        item = dict(row)
        resource_id = item.get('resource_id')
        if _uuid(resource_id) is None:
            raise IncidentHistoryError('Replay evidence names an invalid resource')
        if resources is not None and resource_id not in resources:
            raise IncidentHistoryError('Replay evidence belongs to another incident')
        evidence_id = item.get('evidence_id')
        if not isinstance(evidence_id, str) or not evidence_id:
            raise IncidentHistoryError('Replay evidence has no identity')
        try:
            label(item.get('source'))
        except StateError as exc:
            raise IncidentHistoryError('Replay evidence names an invalid source') from exc
        if item.get('query_type') not in EVIDENCE_QUERY_TYPES:
            raise IncidentHistoryError('Replay evidence names an unsupported query type')
        window = item.get('window')
        if not isinstance(window, Mapping) or set(window) != {'start', 'end'}:
            raise IncidentHistoryError('Replay evidence has no readable window')
        try:
            start, end = timestamp(window['start']), timestamp(window['end'])
            timestamp(item.get('observed_at'))
        except (TypeError, ValueError) as exc:
            raise IncidentHistoryError('Replay evidence has an unreadable instant') from exc
        rows = item.get('rows')
        if not isinstance(rows, list):
            raise IncidentHistoryError('Replay evidence rows are malformed')
        checked_rows: list[dict[str, Any]] = []
        for sample in rows:
            if not isinstance(sample, Mapping) or 'timestamp' not in sample or 'labels' not in sample:
                raise IncidentHistoryError('Replay evidence row is malformed')
            if not isinstance(sample['labels'], Mapping):
                raise IncidentHistoryError('Replay evidence labels are malformed')
            for owner in (sample, sample['labels']):
                if any(owner.get(key, resource_id) != resource_id for key in ('resource_id', 'resource.id')):
                    raise IncidentHistoryError('Observation subject mismatch')
            try:
                moment = timestamp(sample['timestamp'])
            except (TypeError, ValueError) as exc:
                raise IncidentHistoryError('Replay evidence row has an unreadable instant') from exc
            if not start <= moment < end:
                raise IncidentHistoryError('Replay evidence row is outside its window')
            value = sample.get('value', sample.get('body'))
            if isinstance(value, bool) or not isinstance(value, (int, float, str)):
                raise IncidentHistoryError('Replay evidence row has an unsupported value')
            if isinstance(value, float) and not math.isfinite(value):
                raise IncidentHistoryError('Replay evidence row has a non-finite value')
            checked_rows.append(dict(sample))
        if evidence_id in indexed or evidence_id != contract.digest(
                {key: value for key, value in item.items() if key != 'evidence_id'}):
            raise IncidentHistoryError('Duplicate or altered evidence')
        stored = {**item, 'rows': checked_rows}
        if item.get('coverage') != 'complete':
            _gap(gaps, 'observation-partial', f'evidence {evidence_id} did not observe its whole window')
        indexed[evidence_id] = stored
        evidence.append(stored)
    try:
        checked = contract.model_answer(contract.encoded(answer), evidence, set())
    except (ValueError, TypeError, KeyError) as exc:
        raise IncidentHistoryError('Invalid replay answer or citation') from exc
    validated = []
    per_resource = {}
    for finding in checked['findings']:
        resource_id = finding['resource_id']
        cited = [indexed[key] for key in finding['evidence_ids']]
        document = {**finding, 'validated': True}
        validated.append(document)
        entry = per_resource.setdefault(resource_id, {'findings': [], 'evidence': []})
        entry['findings'].append(document)
        for item in cited:
            if not any(existing.get('evidence_id') == item['evidence_id'] for existing in entry['evidence']):
                entry['evidence'].append(item)
    if answer.get('decision') in ('watch', 'tell') and not validated:
        _gap(gaps, 'finding-missing', 'the replay reached a finding decision but holds no validated finding')
    missing = context.get('missing') if isinstance(context, Mapping) else None
    if isinstance(missing, list):
        for name in missing:
            if isinstance(name, str) and name:
                _gap(gaps, 'missing-input', f'the observation did not include {name}')
    hypotheses: list[dict[str, Any]] = []
    if isinstance(context, Mapping) and context.get('backup_started'):
        hypotheses.append({'kind': 'backup-contention', 'verified': False,
                           'basis': 'timing only; no backup verification was observed',
                           'backup_started': context.get('backup_started'),
                           'prior_backups': len(context.get('prior_backups') or [])})
        _gap(gaps, 'backup-unverified', 'the backup coincidence is a hypothesis, not a verified cause')
    delivery = replay.get('delivery')
    if delivery is not None and not isinstance(delivery, Mapping):
        raise IncidentHistoryError('Replay delivery is malformed')
    return {'schema_version': SCHEMA_VERSION, 'cycle_id': cycle_id, 'status': status,
            'citations': checked['citations'],
            'review': replay.get('review'), 'findings': validated, 'resources': per_resource,
            'evidence': evidence, 'gaps': gaps, 'hypotheses': hypotheses,
            'delivery': dict(delivery) if delivery else {'status': 'not_attempted'}}


__all__ = ['AI_DAILY_CAP', 'IncidentHistoryError', 'PROPOSAL_KINDS', 'SCHEMA_VERSION', 'dismiss',
           'project', 'propose', 'record_replay', 'replay_evidence', 'silence']
