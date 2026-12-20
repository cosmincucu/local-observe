"""Independent expectations for the frozen day, retrieved corrections and local call receipts."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from local_observe.evaluation.model import CorpusError
from local_observe.evaluation.panel import compare, eligible, frozen, render
from local_observe.evaluation.replay_cost import effort, measure
from local_observe.inventory.validation import timestamp
from local_observe.observer import Config, Journal, ObserverError, facts
from local_observe.observer.contract import snapshot


class PanelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name) / 'private'
        with patch('socket.create_connection', side_effect=AssertionError('offline')):
            cls.result = compare(cls.root, 'a' * 40)

    def test_common_inputs_and_failed_gate(self):
        self.assertEqual(set(self.result['arms']), {'static-threshold', 'seasonal', 'shaping',
                                                   'observer', 'facts', 'with_reference', 'specialist'})
        self.assertEqual(len({m['corpus_sha256'] for m in self.result['manifests'].values()}), 1)
        for runs in self.result['arms'].values():
            self.assertEqual(len(runs), 3)
            for row in runs:
                self.assertEqual((row['windows'], row['coverage']), (24, 23))
                self.assertIn('missing', row['missed'])
                self.assertNotIn('missing', row['false_quiet'])
                self.assertEqual(row['unknown_hours'], [22])
                self.assertIsNone(row['flip_rate'])
        for gate in self.result['quality'].values():
            self.assertFalse(gate['authorizes_delivery'])
            self.assertEqual(gate['verdict'], 'fail')
        self.assertFalse(self.result['authorizes_delivery'])
        self.assertIn('hardware unmeasured', render(self.result))

    def test_optional_second_opinion_and_effort(self):
        for i in range(3):
            first = self.result['arms']['with_reference'][i]
            second = self.result['arms']['specialist'][i]
            self.assertEqual((first['precision'], first['duplicate_interruptions'], first['recall']), (.5, 1, .5))
            self.assertEqual(first['false_quiet'], ['gap'])
            self.assertEqual(first['decision_delays_seconds']['store-slow'], 3600)
            self.assertEqual(self.result['arms']['observer'][i]['decision_delays_seconds']['store-slow'], 7200)
            self.assertEqual((second['precision'], second['recall'], second['findings_per_day']), (1, .75, 3))
            self.assertEqual(second['novel_classes'], ['coverage'])
            self.assertEqual(second['completion'], 22)
            self.assertEqual(second['assessed_causes'], {'burst': True})
            self.assertEqual(second['subject_accuracy'], 1)
            self.assertEqual(self.result['specialist_delta'][i],
                             dict(gained=['gap'], lost=[], extra_false_positives=-2,
                                  additional_calls=22, extra_review_minutes=-2))
            self.assertEqual([r['minutes'] for r in second['sampled_review']], [10, 100, 1000])
        subset = compare(self.root.parent / 'solo', 'a' * 40, specialist=False)
        self.assertEqual(subset['specialist_delta'], [])
        self.assertNotIn('specialist', subset['arms'])
        self.assertEqual(subset['arms']['with_reference'], self.result['arms']['with_reference'])

    def test_feedback_export_and_strict_family_time_split(self):
        self.assertEqual([r['cycle_id'] for r in self.result['references']], ['eligible-quiet-miss'])
        path = self.root / 'corrections/examples.jsonl'
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        record = json.loads(path.read_text(encoding='utf-8'))
        self.assertEqual(record['decision'], 'quiet')
        self.assertEqual(record['feedback']['correctness'], 'incorrect')
        self.assertEqual(record['feedback']['usefulness'], 'useful')
        self.assertEqual(record['example']['sha256'], self.result['references'][0]['sha256'])
        journal = Journal(path.parent, create=False)
        self.addCleanup(journal.close)
        with self.assertRaises(FileExistsError):
            journal.create_file(path)
        panel = frozen('evaluation/panel.json')
        cutoff = timestamp(panel['start'])
        prior = panel['prior']
        raw = journal.retrieve(before=cutoff, limit=10, max_bytes=65536, exclude='current')
        self.assertEqual({r['cycle_id'] for r in raw}, {'eligible-unrelated', 'held-out-relative', 'eligible-quiet-miss'})
        for entry in (['store-slow', '2026-01-10T09:29:00Z'], ['other', panel['start']], ['other', None]):
            prior['eligible-quiet-miss'] = [*entry, 'feedback-quiet-miss']
            self.assertEqual(eligible(journal, prior, {'store-slow'}, cutoff, 'storage latency'), [])
        journal.feedback('eligible-quiet-miss', 'withdraw', {'correctness': 'unsure', 'usefulness': 'unsure'},
                         now=timestamp('2026-01-10T15:30:00Z'))
        self.assertEqual(eligible(journal, frozen('evaluation/panel.json')['prior'],
                                  {'store-slow'}, cutoff, 'storage latency'), [])

    def test_recorded_miss_and_fact_provenance_survive_restart(self):
        run = self.result['arms']['facts'][0]
        link = next(r for r in run['quiet_links'] if r['incident'] == 'gap')
        journal = Journal(self.root / 'facts/run-1', create=False)
        self.addCleanup(journal.close)
        doc = journal.replay(link['cycle_id'])
        self.assertEqual(doc['decision'], 'quiet')
        self.assertEqual(link['later_outcome']['expected_class'], 'coverage')
        self.assertEqual(doc['feedback'], [])
        self.assertFalse(doc['delivery']['external_send'])
        self.assertTrue(doc['provenance']['prompt_sha256'])
        self.assertEqual(doc['answer']['follow_up'], [])
        doc = journal.replay('evaluation-1768132800')
        assessment = doc['model_calls'][0]['assessment']
        self.assertEqual(assessment['facts'][0]['value'], 78.1)
        self.assertIn('Possible', assessment['hypothesis'])
        self.assertEqual(doc['answer']['findings'], [])

    def test_shared_storage_context_never_relabels_the_caller(self):
        data = frozen('observer/storage.json')
        cfg = Config.from_dict(dict(data['config'], schema_version=2))
        store, caller = cfg.sources
        context = data['context']
        self.assertEqual(len(context['prior_backups']), 2)
        self.assertEqual(len(context['slow_callers']), 3)
        self.assertIn('per_disk_queue', context['missing'])
        self.assertIn({'caller': caller.resource_id, 'uses': store.resource_id, 'kind': 'declared'}, context['dependencies'])
        latency, log = data['observations']
        self.assertEqual((timestamp(latency['rows'][1]['timestamp']) - timestamp(context['backup_started'])).total_seconds(), 240)

        def read(source, raw):
            return snapshot(source, raw, raw['window'], cfg, timestamp(raw['observed_at']))

        samples, index = facts.packet([read(store, latency), read(caller, log)])
        self.assertEqual(samples[0]['delta'][1], 78.1)
        self.assertEqual(index[samples[1]['rows'][0][0]]['resource_id'], caller.resource_id)
        latency['rows'][-1]['value'] = data['variants']['normal']['latency_ms']
        self.assertEqual(facts.packet([read(store, latency)])[0][0]['delta'][1], .1)
        self.assertEqual(read(caller, dict(log, **data['variants']['partial']))['coverage'], 'partial')
        log['rows'][0].update(data['variants']['malformed'])
        with self.assertRaises(ObserverError):
            read(caller, log)

    def test_grouped_cost_missing_prices_and_no_automatic_fit(self):
        base = dict(frozen('evaluation/panel.json')['sample_call'], model='example')
        second = dict(base, pool_member='other', weights_sha256='a' * 64,
                      usd_per_million={'input_tokens': 1, 'output_tokens': 2})
        result = measure([base, second], 1, simulated=True)
        self.assertIsNone(result['usd_per_useful'])
        self.assertEqual(len(result['members']), 2)
        self.assertFalse(result['hardware_certified'])
        self.assertAlmostEqual(measure([second, second], 2, simulated=True)['usd_per_useful'], .00098)
        self.assertIsNone(measure([second], 0, simulated=True)['usd_per_useful'])
        self.assertEqual(effort(2, 13, 90)[0]['minutes'], 6)
        with self.assertRaises(CorpusError):
            measure([dict(base, elapsed_ms=True)], 1, simulated=True)
