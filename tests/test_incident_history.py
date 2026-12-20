"""Incident history: one cause, every occurrence, every decision and every delivery, read-only.

The fixtures are synthetic and local. There is no network, no channel client and no delivery
attempt: an outbox row is inspected, never claimed by a transport. Every timestamp is UTC.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import json
from pathlib import Path
import socket
import sqlite3
import tempfile
import unittest
from unittest import mock
import uuid

from local_observe.inventory import index
from local_observe.inventory.validation import timestamp, utc_text
from local_observe.observer import Journal, Observer
from test_observer_facts import Replay, NOW as OBSERVED
from local_observe.platform import escalation, incident_history, suppression
from local_observe.platform.detections import event as build_event
from local_observe.platform.escalation import Chain, Stage
from local_observe.platform.notification_safety import NotificationPolicy
from local_observe.platform.state import Actor, StateError, Store

ROOT = Path(__file__).resolve().parents[1]
NOW = timestamp('2026-09-10T12:00:00Z')
WINDOW = {'start': '2026-09-10T11:00:00Z', 'end': '2026-09-10T12:00:00Z'}
PRODUCER = Actor('incident-history-fixture', 'producer')
PROPOSER = Actor('incident-history-proposer', 'proposer')
HUMAN = Actor('incident-history-operator', 'human')
POLICY = NotificationPolicy(delivery_mode='recording')
FIXTURE = ROOT / 'tests' / 'fixtures' / 'observer' / 'storage.json'
A = '00000000-0000-4000-8000-000000000001'
B = '00000000-0000-4000-8000-000000000002'
UNRELATED = '00000000-0000-4000-8000-000000000099'


def identifier(name: str) -> str:
    """A stable synthetic UUID, never a real estate id."""
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, 'incident-history-fixture/' + name))


def resource(name: str, *, relations: tuple[tuple[str, str], ...] = (), host: str | None = None) -> dict:
    return {'id': identifier(name), 'kind': 'host' if host == name else 'service', 'name': name,
            'aliases': [{'type': 'service.name', 'value': name, 'scope': 'fixture'}],
            'attributes': {'environment': 'fixture'},
            'relations': [{'type': relation, 'target': identifier(target)} for relation, target in relations]}


def declaration() -> dict:
    """A store with eleven slow callers and one resource related to nothing."""
    resources = [resource('store', host='store'),
                 resource('unrelated', host='unrelated')]
    resources.extend(resource('caller-' + str(number), relations=(('depends-on', 'store'),))
                     for number in range(1, 12))
    resources.extend([
        {'id': A, 'kind': 'host', 'name': 'storage-a',
         'aliases': [{'type': 'service.name', 'value': 'storage-a', 'scope': 'fixture'}],
         'attributes': {'environment': 'fixture'}, 'relations': []},
        {'id': B, 'kind': 'service', 'name': 'caller-b',
         'aliases': [{'type': 'service.name', 'value': 'caller-b', 'scope': 'fixture'}],
         'attributes': {'environment': 'fixture'},
         'relations': [{'type': 'depends-on', 'target': A}]}])
    return {'schema_version': 1, 'resources': resources}


def verdict(name: str, rule: str, *, at: dt.datetime = NOW, status: str = 'firing',
            version: str = '1', kind: str = 'availability', query_type: str = 'gatus-result') -> dict:
    end = at
    start = end - dt.timedelta(seconds=60)
    window = {'start': utc_text(start), 'end': utc_text(end)}
    return build_event(PRODUCER.identity, identifier(name), rule, kind, status, window,
                       {'rule_id': rule}, query_type=query_type, version=version)


class HistoryFixture(unittest.TestCase):
    """A real store, a built synthetic graph and the projection over both."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.inventory = self.root / 'inventory.db'
        index.build(declaration(), self.inventory, 'fixture', now=NOW)
        self.path = self.root / 'state.db'
        self.store = Store(self.path, POLICY)
        self.admission = self.store.grouping_admission(self.inventory, PRODUCER, now=NOW)

    def file(self, item: dict) -> dict:
        return self.store.intake(item, PRODUCER, now=timestamp(item['observed_at']), admission=self.admission)

    def grouped(self) -> tuple[str, str]:
        """One anchor and eleven linked symptoms; the unrelated fault stays its own incident."""
        anchor = self.file(verdict('store', 'store.write_latency', kind='threshold',
                                   query_type='metric-threshold'))
        main = anchor['incident_id']
        for number in range(1, 12):
            joined = self.file(verdict('caller-' + str(number), 'caller.slow',
                                       at=NOW + dt.timedelta(seconds=number)))
            self.assertEqual(joined['incident_id'], main)
        other = self.file(verdict('unrelated', 'host.temperature', kind='threshold',
                                  query_type='metric-threshold', at=NOW + dt.timedelta(seconds=30)))
        self.assertNotEqual(other['incident_id'], main)
        return main, other['incident_id']

    def raw(self, sql: str, parameters=()):
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            connection.row_factory = sqlite3.Row
            return connection.execute(sql, parameters).fetchall()


class ProjectionTests(HistoryFixture):
    def test_twelve_linked_symptoms_and_one_unrelated_fault_are_two_groups_and_thirteen_occurrences(self):
        main, other = self.grouped()
        projected = incident_history.project(self.store, main)
        self.assertEqual(projected['occurrence_count'], 12)
        self.assertEqual(len(self.raw('SELECT * FROM incidents')), 2)
        self.assertEqual(len(self.raw('SELECT * FROM events')), 13)
        self.assertTrue(all(row['correlation'] for row in projected['occurrences'][1:]))
        self.assertEqual(len(projected['occurrences']), 12)
        self.assertEqual(len({item['resource_id'] for item in projected['occurrences']}), 12)
        self.assertEqual(projected['resource_id'], identifier('store'))
        self.assertEqual(len(projected['deliveries']), 12)
        self.assertEqual(projected['occurrences'][0]['transition'], 'opened')
        self.assertEqual(len(projected['evidence']), 12)
        self.assertEqual(incident_history.project(self.store, other)['occurrence_count'], 1)
        self.assertEqual(projected['status'], 'open')
        self.assertEqual(projected['incident_key'], suppression.condition_key(
            json.loads(self.raw('SELECT payload FROM events WHERE incident_id=? ORDER BY rowid LIMIT 1',
                                (main,))[0]['payload'])))

    def test_same_host_fault_and_late_retry_do_not_change_the_group(self):
        main, other = self.grouped()
        independent = self.file(verdict('store', 'host.certificate', at=NOW + dt.timedelta(seconds=40)))
        self.assertNotIn(independent['incident_id'], (main, other))
        old = verdict('caller-3', 'caller.slow', at=NOW + dt.timedelta(seconds=3))
        later = verdict('caller-3', 'caller.slow', at=NOW + dt.timedelta(seconds=50))
        later['severity'] = 'critical'
        self.file(later)
        self.assertEqual(self.store.intake(old, PRODUCER, now=NOW + dt.timedelta(minutes=2))['status'],
                         'duplicate')
        view = incident_history.project(self.store, main)
        self.assertEqual(view['occurrence_count'], 13)
        self.assertEqual(view['resources'][identifier('caller-3')]['last_seen'], later['observed_at'])
        self.assertIn('severity-change', {item['kind'] for item in view['updates']})

    def test_a_retry_is_the_same_event_and_adds_no_occurrence_or_delivery(self):
        main, _ = self.grouped()
        before = incident_history.project(self.store, main)
        repeated = self.file(verdict('caller-3', 'caller.slow', at=NOW + dt.timedelta(seconds=3)))
        self.assertEqual(repeated['status'], 'duplicate')
        after = incident_history.project(self.store, main)
        self.assertEqual(after['occurrence_count'], before['occurrence_count'])
        self.assertEqual(len(after['deliveries']), len(before['deliveries']))
        self.assertEqual(after['decisions'], before['decisions'])

    def test_a_member_repeat_and_the_last_member_recovery_do_not_move_the_anchor(self):
        main, _ = self.grouped()
        anchor_event = self.raw('SELECT last_event_id FROM incidents WHERE id=?', (main,))[0]['last_event_id']
        self.file(verdict('caller-4', 'caller.slow', at=NOW + dt.timedelta(seconds=90)))
        self.assertEqual(self.raw('SELECT last_event_id FROM incidents WHERE id=?', (main,))[0]['last_event_id'],
                         anchor_event)
        # The anchor recovers first; the last caller closes the group. The anchor keeps the subject.
        self.file(verdict('store', 'store.write_latency', kind='threshold', query_type='metric-threshold',
                          at=NOW + dt.timedelta(seconds=120), status='resolved'))
        for number in range(1, 12):
            self.file(verdict('caller-' + str(number), 'caller.slow',
                              at=NOW + dt.timedelta(seconds=120 + number), status='resolved'))
        self.assertEqual(self.raw('SELECT status,last_event_id FROM incidents WHERE id=?',
                                  (main,))[0]['last_event_id'], anchor_event)
        projected = incident_history.project(self.store, main)
        self.assertEqual(projected['status'], 'resolved')
        self.assertEqual(projected['last_event_id'], anchor_event)
        self.assertEqual(projected['recurrence']['previous'], None)
        self.assertEqual([item['transition'] for item in projected['occurrences']].count('recovery'), 12)

    def test_acknowledgement_escalation_restart_recovery_and_recurrence_are_preserved(self):
        main, _ = self.grouped()
        cursor = self.root / 'escalation-cursor.json'
        chains = [Chain('on-call', 'store.write_latency', None,
                        (Stage(60, 'sigma', 'high'),))]
        round_one = escalation.tick(self.store, cursor, chains=chains, source='lo-escalation',
                                    now=NOW + dt.timedelta(seconds=90))
        self.assertEqual(round_one['enrolled'], 1, round_one)
        self.assertEqual(round_one['escalated'], 1, round_one)
        evidence = incident_history.project(self.store, main)['occurrences'][0]['event_id']
        action = self.store.propose_action(
            {'retry_key': 'history-ack', 'incident_id': main, 'action': 'inspect', 'version': '1',
             'targets': [identifier('store')], 'parameters': {}, 'evidence': [evidence],
             'expires_at': utc_text(NOW + dt.timedelta(hours=1))}, PROPOSER, lambda request: None,
            now=NOW + dt.timedelta(seconds=100))
        self.store.decide(action['action_id'], 'approved', HUMAN, now=NOW + dt.timedelta(seconds=110))
        escalation.tick(self.store, cursor, chains=chains, source='lo-escalation',
                        now=NOW + dt.timedelta(seconds=115))
        before = incident_history.project(self.store, main)
        self.assertTrue(before['acknowledged'])
        operations = {item.get('operation') for item in before['decisions'] if item['kind'] == 'audit'}
        self.assertIn('escalation.enrolled', operations)
        self.assertIn('escalation.stage', operations)
        self.assertIn('escalation.acknowledged', operations)
        self.assertTrue(any(item['kind'] == 'action' and item['status'] == 'approved'
                            for item in before['decisions']))
        self.store = Store(self.path, POLICY)
        after = incident_history.project(self.store, main)
        self.assertEqual(after['decisions'], before['decisions'])
        self.assertEqual(after['occurrences'], before['occurrences'])
        self.assertEqual(len(self.raw('SELECT * FROM notification_attempts')), 0)
        # Recovery and recurrence: the same condition opens a new incident after the group resolved.
        self.file(verdict('store', 'store.write_latency', kind='threshold', query_type='metric-threshold',
                          at=NOW + dt.timedelta(seconds=300), status='resolved'))
        for number in range(1, 12):
            self.file(verdict('caller-' + str(number), 'caller.slow',
                              at=NOW + dt.timedelta(seconds=300 + number), status='resolved'))
        resolved = incident_history.project(self.store, main)
        self.assertEqual(resolved['status'], 'resolved')
        recurrence = self.file(verdict('store', 'store.write_latency', kind='threshold',
                                       query_type='metric-threshold', at=NOW + dt.timedelta(seconds=600)))
        self.assertNotEqual(recurrence['incident_id'], main)
        again = incident_history.project(self.store, main)
        self.assertEqual(again['recurrence']['next'], recurrence['incident_id'])
        self.assertEqual(again['occurrence_count'], 24)
        self.assertTrue(again['acknowledged'])
        fresh = incident_history.project(self.store, recurrence['incident_id'])
        self.assertEqual(fresh['incident_key'], again['incident_key'])
        self.assertFalse(fresh['acknowledged'])
        self.assertEqual(fresh['occurrence_count'], 1)
        self.assertEqual(len(self.raw('SELECT * FROM incidents')), 4)  # includes the escalation rung
        self.assertEqual(len(self.raw('SELECT * FROM events')), 27)
        self.assertEqual(incident_history.project(self.store, recurrence['incident_id'])['recurrence']['previous'],
                         main)

    def test_a_missing_incident_is_reported_not_invented(self):
        missing = str(uuid.uuid4())
        projected = incident_history.project(self.store, missing)
        self.assertEqual((projected['status'], projected['occurrences']), ('missing', []))
        self.assertEqual(projected['gaps'][0]['code'], 'incident-missing')
        self.assertEqual(incident_history.project(self.store, missing)['gaps'], projected['gaps'])

    def test_unknown_delivery_outcome_and_retry_are_visible_without_sending(self):
        opened = self.file(verdict('unrelated', 'store.write_latency', kind='threshold',
                                   query_type='metric-threshold'))
        delivery = incident_history.project(self.store, opened['incident_id'])['deliveries'][0]
        claimed = self.store.claim_notification(now=NOW + dt.timedelta(seconds=1))
        self.assertIsNotNone(claimed)
        in_flight = incident_history.project(self.store, opened['incident_id'])['deliveries'][0]
        self.assertEqual(in_flight['outcome'], 'unknown')
        self.assertTrue(in_flight['unresolved'])
        self.store.finish_notification(claimed['id'], claimed['claim_token'], False,
                                       now=NOW + dt.timedelta(seconds=2), max_attempts=1, cause='transport')
        failed = incident_history.project(self.store, opened['incident_id'])['deliveries'][0]
        self.assertEqual((failed['status'], failed['cause'], failed['unresolved']),
                         ('dead', 'transport', True))
        self.store.retry_notification(delivery['delivery_id'], HUMAN, now=NOW + dt.timedelta(seconds=3))
        retried = incident_history.project(self.store, opened['incident_id'])['deliveries'][0]
        self.assertTrue(retried['retried'])
        self.assertEqual(retried['status'], 'pending')
        self.assertEqual(len(self.raw('SELECT * FROM notification_attempts')), 1)

    def test_a_delivery_naming_an_unconfigured_board_is_a_gap_not_a_send(self):
        opened = self.file(verdict('unrelated', 'store.write_latency', kind='threshold',
                                   query_type='metric-threshold'))
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            connection.execute("UPDATE outbox SET channel='not-configured' WHERE incident_id=?",
                               (opened['incident_id'],))
            connection.commit()
        projected = incident_history.project(self.store, opened['incident_id'])
        self.assertIsNone(projected['deliveries'][0]['board'])
        self.assertIn('notification-board-missing', [gap['code'] for gap in projected['gaps']])
        self.assertEqual(len(self.raw('SELECT * FROM notification_attempts')), 0)

    def test_maintenance_uses_half_open_boundaries(self):
        suppression.declare_window(self.store, {
            'resource_id': identifier('unrelated'), 'starts_at': utc_text(NOW),
            'ends_at': utc_text(NOW + dt.timedelta(minutes=10)), 'reason': 'fixture'},
            HUMAN, now=NOW - dt.timedelta(minutes=2))
        for offset, expected in [(-1, 'pending'), (0, 'suppressed'), (599, 'suppressed'), (600, 'pending')]:
            moment = NOW + dt.timedelta(seconds=offset)
            event = verdict('unrelated', 'check.' + str(offset + 1), at=moment)
            result = suppression.file_event(self.store, event, PRODUCER, now=moment)
            view = incident_history.project(self.store, result['intake']['incident_id'], now=moment)
            self.assertEqual(view['deliveries'][0]['outcome'], expected)

    def test_maintenance_suppression_is_recorded_and_readable(self):
        declaration = {'resource_id': identifier('unrelated'), 'starts_at': utc_text(NOW - dt.timedelta(minutes=5)),
                       'ends_at': utc_text(NOW + dt.timedelta(minutes=30)),
                       'reason': 'synthetic storage maintenance'}
        window = suppression.declare_window(self.store, declaration, HUMAN, now=NOW)
        filed = suppression.file_event(self.store, verdict('unrelated', 'store.write_latency',
                                                           kind='threshold', query_type='metric-threshold'),
                                       PRODUCER, now=NOW)
        projected = incident_history.project(self.store, filed['intake']['incident_id'], now=NOW)
        delivery = projected['deliveries'][0]
        self.assertEqual(delivery['outcome'], 'suppressed')
        self.assertIn('maintenance-window', delivery['suppressed'])
        self.assertIn('maintenance', [item['kind'] for item in projected['decisions']])
        self.assertIn('maintenance', [item['kind'] for item in projected['updates']])
        self.assertEqual(window['status'], 'declared')

    def test_project_is_read_only_and_a_backup_restores_without_replay(self):
        main, _ = self.grouped()
        before = incident_history.project(self.store, main)
        audit_before = self.raw('SELECT max(sequence) AS n, count(*) AS c FROM audit')[0]
        outbox_before = self.raw('SELECT count(*) AS n FROM outbox')[0]['n']
        incident_history.project(self.store, main)
        self.assertEqual(self.raw('SELECT max(sequence) AS n, count(*) AS c FROM audit')[0], audit_before)
        self.assertEqual(self.raw('SELECT count(*) AS n FROM outbox')[0]['n'], outbox_before)
        backup = self.root / 'backup.db'
        self.store.backup(backup)
        restored = Store(backup, POLICY)
        after = incident_history.project(restored, main)
        self.assertEqual(after['occurrences'], before['occurrences'])
        self.assertEqual(after['decisions'], before['decisions'])
        self.assertEqual(after['deliveries'], before['deliveries'])
        self.assertEqual(len(self.raw('SELECT * FROM notification_attempts')), 0)


class ProposalTests(HistoryFixture):
    def setUp(self) -> None:
        super().setUp()
        self.incident = self.file(verdict('unrelated', 'store.write_latency', kind='threshold',
                                          query_type='metric-threshold'))['incident_id']

    def test_three_ai_findings_create_two_and_a_mandatory_rule_is_independent(self):
        first = incident_history.propose(self.store, self.incident,
                                         {'kind': 'impact', 'summary': 'first synthetic caller', 'origin': 'ai',
                                          'material': True, 'evidence': [{'resource_id': identifier('unrelated')}]},
                                         PROPOSER, now=NOW)
        second = incident_history.propose(self.store, self.incident,
                                          {'kind': 'severity', 'summary': 'second synthetic severity', 'origin': 'ai'},
                                          PROPOSER, now=NOW + dt.timedelta(seconds=1))
        third = incident_history.propose(self.store, self.incident,
                                         {'kind': 'impact', 'summary': 'third synthetic finding', 'origin': 'ai'},
                                         PROPOSER, now=NOW + dt.timedelta(seconds=2))
        self.assertTrue(first['created'])
        self.assertFalse(first['notify'])
        self.assertTrue(second['created'])
        self.assertEqual((third['status'], third['reason']), ('refused', 'ai-daily-cap'))
        mandatory = incident_history.propose(self.store, self.incident,
                                             {'kind': 'impact', 'summary': 'mandatory rule finding',
                                              'origin': 'rule', 'mandatory': True},
                                             PRODUCER, now=NOW + dt.timedelta(seconds=3), model_available=False)
        self.assertTrue(mandatory['created'])
        self.assertTrue(mandatory['notify'])
        projected = incident_history.project(self.store, self.incident, now=NOW)
        self.assertEqual(projected['proposals']['ai_created_today'], 2)
        self.assertEqual(projected['proposals']['ai_daily_cap'], 2)
        self.assertEqual(len(projected['proposals']['items']), 3)
        self.assertTrue(any(item['mandatory'] and item['origin'] == 'rule'
                            for item in projected['proposals']['items']))
        self.assertTrue(any(item.get('material') for item in projected['proposals']['items']))

    def test_utc_cap_survives_restart_and_resets_at_midnight(self):
        trial = {'origin': 'ai', 'kind': 'impact'}
        for number in range(3):
            result = incident_history.propose(Store(self.path, POLICY), self.incident,
                                              dict(trial, summary=str(number)), PROPOSER, now=NOW)
            self.assertEqual(result['created'], number < 2)
        tomorrow = NOW + dt.timedelta(hours=12)
        admitted = incident_history.propose(self.store, self.incident, dict(trial, summary='2'),
                                            PROPOSER, now=tomorrow)
        self.assertTrue(admitted['created'])

    def test_ai_is_refused_when_the_model_is_down_but_the_rule_lane_still_records(self):
        refused = incident_history.propose(self.store, self.incident,
                                           {'kind': 'explanation', 'summary': 'model-authored synthetic note',
                                            'origin': 'ai'}, PROPOSER, now=NOW, model_available=False)
        self.assertEqual((refused['status'], refused['reason']), ('refused', 'model-unavailable'))
        rule = incident_history.propose(self.store, self.incident,
                                        {'kind': 'impact', 'summary': 'rule finding without a model',
                                         'origin': 'rule', 'mandatory': True},
                                        PRODUCER, now=NOW + dt.timedelta(seconds=1), model_available=False)
        self.assertTrue(rule['created'])

    def test_dismissal_is_durable_idempotent_and_keeps_the_record(self):
        proposal = incident_history.propose(self.store, self.incident,
                                            {'kind': 'impact', 'summary': 'dismissible synthetic finding',
                                             'origin': 'ai'}, PROPOSER, now=NOW)
        dismissed = incident_history.dismiss(self.store, self.incident, proposal['proposal_id'], HUMAN,
                                             now=NOW + dt.timedelta(seconds=1))
        self.assertEqual((dismissed['status'], dismissed['dismissed_by']), ('dismissed', HUMAN.identity))
        repeated = incident_history.dismiss(self.store, self.incident, proposal['proposal_id'], HUMAN,
                                            now=NOW + dt.timedelta(seconds=2))
        self.assertEqual(repeated, dismissed)
        stored = incident_history.project(self.store, self.incident, now=NOW)['proposals']['items'][0]
        self.assertEqual((stored['status'], stored['summary']), ('dismissed', proposal['summary']))
        self.assertIn('incident.dismissed', [item.get('operation') for item in
                                            incident_history.project(self.store, self.incident, now=NOW)['decisions']])

    def test_missing_board_and_model_loss_preserve_independent_urgent_rule(self):
        for n in range(3):
            ai = {'kind': 'impact', 'summary': str(n), 'origin': 'ai'}
            for flag, reason in [('board_available', 'board-missing'), ('model_available', 'model-unavailable')]:
                result = incident_history.propose(self.store, self.incident, ai, PROPOSER, now=NOW,
                                                  **{flag: False})
                self.assertEqual(result['reason'], reason)
        rule = {'kind': 'impact', 'summary': 'urgent', 'origin': 'rule', 'mandatory': True}
        with self.assertRaises(StateError):
            incident_history.propose(self.store, self.incident, rule, PROPOSER, now=NOW)
        urgent = incident_history.propose(self.store, self.incident, rule, PRODUCER, now=NOW,
                                          model_available=False, board_available=False)
        self.assertTrue(urgent['notify'])
        self.assertEqual(len(self.raw('SELECT * FROM notification_attempts')), 0)

    def test_silence_switch_preserves_mandatory_rules(self):
        incident_history.silence(self.store, self.incident, HUMAN, silent=True, now=NOW)
        proposal = incident_history.propose(self.store, self.incident,
                                            {'kind': 'impact', 'summary': 'silent synthetic finding',
                                             'origin': 'rule', 'mandatory': True},
                                            PRODUCER, now=NOW + dt.timedelta(seconds=1))
        self.assertTrue(proposal['notify'])
        projected = incident_history.project(self.store, self.incident, now=NOW)
        self.assertTrue(projected['silent'])
        blocked = incident_history.propose(Store(self.path, POLICY), self.incident,
                                           {'kind': 'impact', 'summary': 'new'}, PROPOSER, now=NOW)
        self.assertEqual(blocked['reason'], 'silent')
        self.assertTrue(projected['proposals']['silent'])
        self.assertTrue(projected['proposals']['items'][0]['notify'])
        incident_history.silence(self.store, self.incident, HUMAN, silent=False,
                                 now=NOW + dt.timedelta(seconds=2))
        self.assertFalse(incident_history.project(self.store, self.incident, now=NOW)['proposals']['silent'])

    def test_proposal_retry_returns_the_original_and_foreign_evidence_is_refused(self):
        proposal = {'proposal_id': 'a' * 64, 'kind': 'impact', 'summary': 'retried synthetic finding',
                    'origin': 'rule', 'mandatory': True}
        first = incident_history.propose(self.store, self.incident, proposal, PRODUCER, now=NOW)
        again = incident_history.propose(self.store, self.incident, proposal, PRODUCER,
                                         now=NOW + dt.timedelta(seconds=30))
        self.assertFalse(again['created'])
        self.assertEqual({key: first[key] for key in ('proposal_id', 'summary', 'created_at')},
                         {key: again[key] for key in ('proposal_id', 'summary', 'created_at')})
        with self.assertRaisesRegex(StateError, 'another incident'):
            incident_history.propose(self.store, self.incident,
                                     {'kind': 'impact', 'summary': 'foreign synthetic evidence',
                                      'origin': 'rule', 'mandatory': True,
                                      'evidence': [{'resource_id': identifier('store')}]},
                                     PRODUCER, now=NOW)
        changed = dict(proposal, summary='changed synthetic finding')
        with self.assertRaisesRegex(StateError, 'changed contents'):
            incident_history.propose(self.store, self.incident, changed, PRODUCER,
                                     now=NOW + dt.timedelta(seconds=31))


class ReplayEvidenceTests(unittest.TestCase):
    """The storage fixture, read back through `Journal.replay`, with no live provider."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = json.loads(FIXTURE.read_text(encoding='utf-8'))
        self.journal = Journal(self.root / 'journal')
        self.addCleanup(self.journal.close)
        no_socket = mock.patch.object(socket, 'create_connection',
                                      side_effect=AssertionError('real network forbidden'))
        no_socket.start()
        self.addCleanup(no_socket.stop)

    def replay(self, cycle='replay-1') -> dict:
        fixture = Replay()
        fixture.data = self.data
        Observer(fixture.config(), self.journal, sources=fixture, model=fixture.model(),
                 clock=lambda: OBSERVED).run(cycle)
        return self.journal.replay(cycle)

    def test_validated_replay_keeps_uuid_bound_evidence_missing_disk_and_unverified_backup(self):
        replay = self.replay()
        result = incident_history.replay_evidence(replay, resources={A, B}, context=self.data['context'])
        self.assertEqual({finding['resource_id'] for finding in result['findings']}, {A, B})
        self.assertEqual(set(result['resources']), {A, B})
        self.assertEqual(result['resources'][A]['evidence'][0]['rows'][0]['labels']['device']['tiers'],
                         ['data', 'cache'])
        self.assertEqual([row['value'] for row in result['resources'][A]['evidence'][0]['rows']],
                         [6.1, 84.2])
        gaps = {gap['code']: gap['detail'] for gap in result['gaps']}
        self.assertIn('missing-input', gaps)
        self.assertIn('per_disk_queue', gaps['missing-input'])
        self.assertIn('backup-unverified', gaps)
        backup = result['hypotheses'][0]
        self.assertEqual((backup['kind'], backup['verified']), ('backup-contention', False))
        self.assertFalse(result['delivery']['external_send'])

    def test_foreign_and_malformed_replay_evidence_is_refused(self):
        replay = self.replay()
        with self.assertRaisesRegex(incident_history.IncidentHistoryError, 'another incident'):
            incident_history.replay_evidence(replay, resources={A})
        broken = json.loads(json.dumps(replay))
        broken['evidence'][1]['rows'][0]['labels'] = ['unexpected']
        with self.assertRaisesRegex(incident_history.IncidentHistoryError, 'labels are malformed'):
            incident_history.replay_evidence(broken, resources={A, B})

    def test_normal_values_do_not_prove_a_cause_or_close_a_rule(self):
        normal = self.data['variants']['normal']
        self.data['observations'][0]['rows'][1]['value'] = normal['latency_ms']
        self.data['observations'][1]['rows'][0]['body'] = normal['caller_body']
        result = incident_history.replay_evidence(self.replay())
        self.assertEqual(result['hypotheses'], [])
        self.assertEqual(result['resources'][A]['evidence'][0]['rows'][1]['value'], 6.2)

    def test_partial_and_forged_citations(self):
        self.data['observations'][1]['truncated'] = True
        replay = self.replay()
        view = incident_history.replay_evidence(replay)
        self.assertIn('observation-partial', [gap['code'] for gap in view['gaps']])
        replay['answer']['citations'][0]['value'] = 'forged'
        with self.assertRaises(incident_history.IncidentHistoryError):
            incident_history.replay_evidence(replay)

    def test_project_attaches_replay_only_to_resources_it_owns(self):
        inventory = self.root / 'inventory.db'
        index.build(declaration(), inventory, 'fixture', now=NOW)
        store = Store(self.root / 'state.db', POLICY)
        admission = store.grouping_admission(inventory, PRODUCER)
        first = store.intake(build_event(PRODUCER.identity, A, 'storage.write_latency', 'threshold',
                                         'firing', {'start': '2026-01-01T11:53:00Z',
                                                    'end': '2026-01-01T12:00:00Z'},
                                         {'rule_id': 'storage.write_latency'},
                                         query_type='metric-threshold'), PRODUCER,
                             now=NOW, admission=admission)
        second = store.intake(build_event(PRODUCER.identity, B, 'caller.slow', 'anomaly',
                                          'firing', {'start': '2026-01-01T11:57:00Z',
                                                     'end': '2026-01-01T12:00:00Z'},
                                          {'rule_id': 'caller.slow'}, query_type='observed-snapshot'),
                              PRODUCER, now=NOW, admission=admission)
        self.assertEqual(second['incident_id'], first['incident_id'])
        projected = incident_history.project(store, first['incident_id'], replay=self.replay(),
                                             context=self.data['context'])
        self.assertEqual(set(projected['replay']['resources']), {A, B})
        incident = first['incident_id']
        def record(cycle):
            return incident_history.record_replay(store, incident, self.journal, cycle, PROPOSER, now=NOW)
        initial = record('replay-1')
        self.assertTrue(initial['created'])
        self.assertFalse(record('replay-1')['updated'])
        incident_history.dismiss(store, incident, initial['proposal_id'], HUMAN, now=NOW)
        self.replay('replay-2')
        updated = record('replay-2')
        self.assertTrue(updated['updated'])
        self.assertFalse(updated['material'])
        self.assertEqual(updated['status'], 'dismissed')
        self.assertEqual(updated['proposal_id'], initial['proposal_id'])
        view = incident_history.project(Store(store.path, POLICY), incident, now=NOW)
        self.assertEqual(view['proposals']['ai_created_today'], 1)
        self.assertEqual(len(view['proposals']['items']), 1)
        self.assertEqual(view['deliveries'], projected['deliveries'])
        self.assertEqual([item['detail']['evidence'][0]['cycle_id'] for item in view['decisions']
                          if item.get('operation') == 'incident.observed'], ['replay-1', 'replay-2'])
        self.assertIn('missing-input', [gap['code'] for gap in projected['gaps']])
        self.assertIn('backup-unverified', [gap['code'] for gap in projected['gaps']])
        self.assertIsNone(projected['replay']['resources'][A]['evidence'][0].get('raw'))


if __name__ == '__main__':
    unittest.main()
