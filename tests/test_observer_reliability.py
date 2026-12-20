"""Independent scheduled denominators, including hours with no journal row."""
import contextlib
import datetime as dt
import io
import json
from pathlib import Path
import tempfile
import unittest

from local_observe.observer import Journal, ObserverError
from local_observe.observer.cli import main
from local_observe.observer.contract import encoded, instant, utc
from local_observe.observer.reliability import report

START = instant('2026-01-01T00:00:00Z')
END = START + dt.timedelta(days=30)


class ReliabilityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name) / 'journal'
        self.journal = Journal(self.state)
        self.addCleanup(self.journal.close)

    def record(self, i, status='completed', coverage='complete', *, error=None, key=None):
        now = START + dt.timedelta(hours=i)
        key = key or f'scheduled-3600-{int(now.timestamp()) // 3600}'
        doc, _ = self.journal.begin(key, now, {'start': utc(now - dt.timedelta(hours=1)), 'end': utc(now)}, 'recording')
        doc.update(status=status, coverage=coverage, error=error, ended_at=utc(now))
        self.journal.save(doc)
        return doc

    def measure(self, **options):
        return report(self.journal, since=utc(START), until=utc(END), **options)

    def test_monthly_threshold_and_no_manual_credit(self):
        # Insert synthetic documents together to avoid 1,400 durability barriers.
        docs = []
        for i in range(712):
            now = START + dt.timedelta(hours=i)
            key = f'scheduled-3600-{int(now.timestamp()) // 3600}'
            doc = {'cycle_id': key, 'status': 'completed', 'coverage': 'complete', 'started_at': utc(now),
                   'ended_at': utc(now), 'activity': [], 'model_calls': []}
            docs.append((key, utc(now), utc(now), 'completed', encoded(doc)))
        with self.journal.db:
            self.journal.db.executemany('INSERT INTO cycles VALUES(?,?,?,?,?)', docs)
        self.record(712, key='human')
        self.record(712, key='event-abc')
        self.record(712, key='scheduled-1800-abc')
        self.record(720)
        args = ['--state', str(self.state), 'reliability', '--since', utc(START), '--until', utc(END), '--slots']
        for expected in (712, 713):
            if expected == 713:
                self.record(712)
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(args), 713 - expected)
            result = json.loads(output.getvalue())
            self.assertEqual(result['counts']['missing'], 720 - expected)
            self.assertEqual(len(result['slots']), 720)
            self.assertEqual(result['slots'][0]['start'], utc(START))
            self.assertEqual(result['completion'], {'completed': expected, 'expected': 720, 'target_percent': 99,
                                                   'meets': expected == 713, 'basis_points': 9902 if expected == 713 else 9888})
            self.assertFalse(result['authorizes_delivery'])
        self.assertEqual(self.measure(cadence_seconds=1800)['counts']['missing'], 1440)

    def test_each_hour_once_and_identity_separate(self):
        doc = self.record(0, 'failed', 'failed', error='forged_citation')
        doc['model_calls'] = [{'provenance': {'provider': 'fixture', 'configured_model': 'alias',
                                              'response_model': 'backend'}, 'model_route': {'member_sha256': 'a' * 64}},
                              {'provenance': {'configured_model': 'alias', 'response_model': None}}]
        self.journal.save(doc)
        self.record(1, 'skipped', 'skipped', error='already_running')
        self.record(2, 'running', 'unknown')
        doc = self.record(3, 'partial', 'partial')
        doc['activity'] = [{'error': 'stale_observation'}]
        self.journal.save(doc)
        self.record(4, 'completed', 'partial')
        self.record(5)
        result = self.measure()
        self.assertEqual(result['counts'], {'completed': 1, 'partial': 2, 'skipped': 1, 'in_flight': 1,
                                           'missing': 714, 'failed': 1})
        self.assertEqual(result['causes']['stale_observation'], 1)
        self.assertEqual(result['causes']['forged_citation'], 1)
        self.assertEqual(result['model_calls_by']['response_model'], {'backend': 1, 'unknown': 1})
        self.assertEqual(result['model_calls_by']['member_sha256'], {'a' * 64: 1, 'unknown': 1})
        self.assertEqual(result['model_calls_by']['configured_model'], {'alias': 2})
        self.assertEqual(sum(result['causes'].values()), 719)

    def test_invalid_measurement_cannot_create_or_change_state(self):
        path = self.state / 'absent'
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(['--state', str(path), 'reliability', '--since', utc(START), '--until', utc(END)]), 2)
        self.assertFalse(path.exists())
        for seconds in (-1, 0, 3601, 32 * 86400):
            with self.assertRaises(ObserverError):
                report(self.journal, since=utc(START), until=utc(START + dt.timedelta(seconds=seconds)))
        with self.assertRaises(ObserverError):
            self.measure(cadence_seconds=60)
