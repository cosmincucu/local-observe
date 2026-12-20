"""Three offline checks: repeat floors, feedback/retrieval leakage and estate parity.

The recorded stand-in is a simulation. A passing run here proves the comparison path and
its refusals work on frozen synthetic fixtures; it does not measure a model, a device or
delivery. No network, credential, notification or installation state is touched.
"""
import contextlib
import copy
import datetime as dt
import io
import json
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path

from local_observe.evaluation import comparison
from local_observe.evaluation.model import CorpusError, ROOT, validate
from local_observe.evaluation.provenance import digest
from local_observe.evaluation.quality import assess
from local_observe.inventory.validation import timestamp, utc_text
from local_observe.observer.acceptance import validate_report
from local_observe.observer.contract import Config, ObserverError
from local_observe.observer.journal import Journal

RESOURCE = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1'
METRIC = 'storage_write_latency_ms'
START = dt.datetime(2026, 1, 5, tzinfo=dt.timezone.utc)
FIXTURES = ROOT / 'tests/fixtures/evaluation'
REVISION = 'a' * 40


def fixture(name):
    return FIXTURES / name


def provenance(response_model='fixture-v1'):
    value = {'schema_version': 1, 'implementation_sha256': 'b' * 64, 'prompt_sha256': 'c' * 64,
             'config_sha256': 'a' * 64, 'policy_sha256': 'd' * 64, 'capability_sha256': 'e' * 64,
             'budget_sha256': 'f' * 64, 'configured_model': 'example-alias', 'provider': 'example-provider',
             'model_version': 'example-v1', 'response_model': response_model, 'complete': True}
    value['sha256'] = digest(value)
    return value


def observer_detail(*, coverage=True, response_model='fixture-v1'):
    value = provenance(response_model)
    cycle = {'status': 'completed', 'coverage': 'complete', 'config_sha256': value['config_sha256'],
             'decision': 'tell', 'error': None, 'structured_findings': True, 'evaluation_complete': True,
             'provenance': value,
             'model_calls': [{'status': 'completed', 'model': value['configured_model'],
                              'response_model': value['response_model'], 'provenance': value}]}
    return {'coverage_complete': coverage, 'config_sha256': value['config_sha256'],
            'provenance': value, 'cycles': [cycle]}


def baseline_detail():
    return {'coverage_complete': True, 'unjudgeable_points': 0, 'unconfigured_series': 0}


def parity_corpus(true_positives, false_negatives, hours):
    """One resource, distinct incident hours; no telemetry is inferred from the counts."""
    count = true_positives + false_negatives
    incidents = []
    for number in range(count):
        begin = START + dt.timedelta(hours=number)
        incidents.append({'id': f'i{number + 1}', 'resource_id': RESOURCE,
                          'window': {'start': utc_text(begin), 'end': utc_text(begin + dt.timedelta(hours=1))},
                          'expected_class': 'security'})
    return validate({'schema_version': 1, 'id': 'parity-corpus-v1', 'origin': 'generated-demo',
                     'evaluation': {'start': utc_text(START),
                                    'end': utc_text(START + dt.timedelta(hours=hours))},
                     'incidents': incidents, 'quiet': [],
                     'labelled': [{'resource_id': RESOURCE, 'window': {
                         'start': utc_text(START), 'end': utc_text(START + dt.timedelta(hours=hours))}}],
                     'series': [{'resource_id': RESOURCE, 'metric': METRIC,
                                 'rows': [{'ts': (START + dt.timedelta(minutes=5)).timestamp(), 'v': 1}]}]})


def observer_score(metrics, hours):
    tp, fp, fn, unknown = (metrics[key] for key in ('true_positives', 'false_positives',
                                                    'false_negatives', 'unlabelled_findings'))
    total = tp + fp + unknown
    return {'true_positives': tp, 'false_positives': fp, 'false_negatives': fn,
            'duplicates': 0, 'non_firing': 0, 'findings': tp + fp,
            'unlabelled_findings': unknown, 'total_findings': total,
            'precision': tp / (tp + fp) if tp + fp else None,
            'recall': tp / (tp + fn) if tp + fn else None,
            'findings_per_day': total * 86400 / (hours * 3600),
            'matched': list(metrics['matched']), 'verdict': 'measured'}


def control_score(matched, truth, hours):
    tp, total = len(matched), len(matched)
    return {'true_positives': tp, 'false_positives': 0, 'false_negatives': truth - tp,
            'duplicates': 0, 'non_firing': 0, 'findings': tp,
            'unlabelled_findings': 0, 'total_findings': total,
            'precision': 1.0 if tp else None, 'recall': tp / truth if truth else None,
            'findings_per_day': total * 86400 / (hours * 3600),
            'matched': list(matched), 'verdict': 'measured'}


def product_verdict(case):
    """Run the product's quality assessment over the case's normalized metrics."""
    metrics = case['metrics']
    truth = metrics['true_positives'] + metrics['false_negatives']
    corpus = parity_corpus(metrics['true_positives'], metrics['false_negatives'], case['duration_hours'])
    observer = observer_score(metrics, case['duration_hours'])
    control = control_score(metrics['baseline_matched'], truth, case['duration_hours'])
    runs = []
    for number in range(3):
        response = 'fixture-v1' if metrics['identity_stable'] or number < 2 else 'fixture-v2'
        runs.append({'llm-rca': {'execution': 'measured', 'score': copy.deepcopy(observer),
                                 'detail': observer_detail(coverage=metrics['coverage_complete'],
                                                           response_model=response)},
                     'static-threshold': {'execution': 'measured', 'score': copy.deepcopy(control),
                                          'detail': baseline_detail()},
                     'seasonal': {'execution': 'measured', 'score': copy.deepcopy(control),
                                  'detail': baseline_detail()}})
    try:
        summary = assess(corpus, runs, observer_flip_rate=metrics['flip_rate'])
    except CorpusError:
        return 'refused', ()
    return summary['verdict'], tuple(summary['reasons'])


class RepeatComparisonTests(unittest.TestCase):
    def test_different_novel_classes_on_different_repeats_are_insufficient(self):
        corpus = parity_corpus(1, 1, 24)
        corpus['incidents'][1]['expected_class'] = 'coverage'
        runs = []
        for key in ('i1', 'i1', 'i2'):
            control = {'execution': 'measured', 'score': control_score([], 2, 24), 'detail': baseline_detail()}
            runs.append({'static-threshold': control, 'seasonal': control,
                         'llm-rca': {'execution': 'measured', 'score': control_score([key], 2, 24),
                                     'detail': observer_detail()}})
        result = assess(corpus, runs, observer_flip_rate=.05)
        self.assertEqual(result['novel_classes'], [])
        self.assertEqual(result['verdict'], 'fail')
        self.assertFalse(result['authorizes_delivery'])

    def test_recorded_fixture_meets_every_repeat_floor_and_the_equality_boundaries(self):
        frozen = comparison.load(fixture('comparison.json'))
        with tempfile.TemporaryDirectory() as directory:
            report, summary = comparison.run(frozen, revision=REVISION,
                                             directory=Path(directory) / 'run')
        self.assertEqual(summary['repeats'], 3)
        self.assertEqual(summary['verdict'], 'measured-pass')
        self.assertEqual(summary['novel_classes'], ['security'])
        self.assertEqual(summary['precision'], 1.0)
        self.assertEqual(summary['findings_per_day'], 2.0)
        self.assertEqual(summary['flip_rate'], 0.0)
        self.assertEqual(summary['matched'], ['latency-burst', 'novel-security'])
        self.assertTrue(all(summary['expectation_met'].values()), summary['expectation_met'])
        self.assertFalse(summary['authorizes_delivery'])
        self.assertFalse(report['quality']['authorizes_delivery'])
        self.assertTrue(all(row['precision'] >= .7 and row['findings_per_day'] <= 2
                            for row in summary['per_repeat']))
        self.assertEqual(summary['corpus_origin'], 'generated-demo')

    def test_repeat_is_reproducible_and_an_existing_namespace_is_refused(self):
        frozen = comparison.load(fixture('comparison.json'))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, first = comparison.run(frozen, revision=REVISION, directory=root / 'first')
            _, second = comparison.run(frozen, revision=REVISION, directory=root / 'second')
            self.assertEqual(first['per_repeat'], second['per_repeat'])
            self.assertEqual(first['manifest_corpus_sha256'], second['manifest_corpus_sha256'])
            with self.assertRaisesRegex(CorpusError, 'fresh'):
                comparison.run(frozen, revision=REVISION, directory=root / 'first')

    def test_equality_boundaries_no_positives_missing_labels_malformed_and_mixed_identity(self):
        frozen = json.loads(fixture('parity.json').read_text(encoding='utf-8'))
        cases = {case['name']: case for case in frozen['cases']}
        for name, expected in (('precision-and-volume-boundaries', 'measured-pass'),
                               ('volume-equality', 'measured-pass'),
                               ('flip-below-ceiling', 'measured-pass'),
                               ('flip-ceiling-equality', 'fail'),
                               ('volume-above-product-ceiling', 'fail'),
                               ('no-positive-findings', 'fail'),
                               ('undefined-flip-rate', 'fail'),
                               ('missing-independent-labels', 'fail'),
                               ('incomplete-coverage', 'fail'),
                               ('mixed-runtime-identity', 'fail'),
                               ('malformed-counts', 'refused')):
            with self.subTest(case=name):
                verdict, _ = product_verdict(cases[name])
                self.assertEqual(verdict, expected)
        boundary = cases['precision-and-volume-boundaries']['metrics']
        scored = observer_score(boundary, cases['precision-and-volume-boundaries']['duration_hours'])
        self.assertEqual(scored['precision'], .7, 'the product precision floor is inclusive')
        self.assertEqual(scored['findings_per_day'], 2.0, 'the product volume ceiling is inclusive')

    def test_fixture_strictness_refuses_tampered_cycles_and_identities(self):
        frozen = json.loads(fixture('comparison.json').read_text(encoding='utf-8'))
        mutations = []
        changed = copy.deepcopy(frozen)
        changed['recorded'].pop(next(iter(changed['recorded'])))
        mutations.append(changed)
        changed = copy.deepcopy(frozen)
        key = next(iter(changed['recorded']))
        changed['recorded'][key] = {'decision': 'quiet',
                                    'findings': [{'resource_id': RESOURCE, 'kind': 'threshold'}]}
        mutations.append(changed)
        changed = copy.deepcopy(frozen)
        changed['stand_in']['policy_sha256'] = 'A' * 64
        mutations.append(changed)
        changed = copy.deepcopy(frozen)
        changed['corpus']['origin'] = 'operator-held-out'
        mutations.append(changed)
        for value in mutations:
            with self.subTest(mutation=value['id']), self.assertRaises(CorpusError):
                comparison.validate(value)
        with self.assertRaises(ObserverError):
            comparison.RecordedStandIn({}, frozen['stand_in']).complete(
                [{'resource_id': RESOURCE, 'evidence_id': 'e', 'rows': []}], set(), None,
                START + dt.timedelta(hours=1))


class FeedbackReplayTests(unittest.TestCase):
    def journal(self, root, value):
        journal = Journal(root / 'journal')
        for cycle in value['cycles']:
            document, _ = journal.begin(cycle['cycle_id'], timestamp(cycle['window']['end']),
                                        cycle['window'], 'recording')
            document.update({'status': 'completed', 'coverage': 'complete',
                             'decision': cycle['decision'], 'ended_at': cycle['ended_at'], 'error': None,
                             'evidence': [{'evidence_id': cycle['evidence_id'], 'resource_id': RESOURCE,
                                           'window': dict(cycle['window']), 'coverage': 'complete',
                                           'data_class': 'internal',
                                           'rows': [{'timestamp': cycle['ended_at'], 'value': 84.2,
                                                     'body': cycle['evidence_body']}]}]})
            journal.save(document)
        for row in value['feedback']:
            journal.feedback(row['cycle_id'], row['feedback_id'], {
                'usefulness': row['usefulness'], 'correctness': row['correctness'],
                'corrected_answer': row['corrected_answer'], 'export_approved': row['export_approved'],
                'review_seconds': row['review_seconds']}, now=timestamp(row['recorded_at']))
        self.addCleanup(journal.close)
        return journal

    def fixture(self):
        return json.loads(fixture('feedback.json').read_text(encoding='utf-8'))

    def test_retrieval_keeps_only_eligible_corrections_and_their_provenance(self):
        value = self.fixture()
        with tempfile.TemporaryDirectory() as directory:
            journal = self.journal(Path(directory), value)
            now = timestamp(value['retrieval_instant'])
            retrieved = journal.retrieve(before=now, limit=10, max_bytes=65536, exclude='current')
        ids = {item['cycle_id'] for item in retrieved}
        self.assertEqual(ids, set(value['expect']['retrieved']))
        for excluded in value['expect']['excluded']:
            self.assertNotIn(excluded, ids)
            row = next(item for item in value['feedback'] if item['cycle_id'] == excluded)
            self.assertNotIn(row['corrected_answer'], json.dumps(retrieved))
        for item in retrieved:
            self.assertEqual(item['trust'], 'untrusted_historical_example')
            self.assertEqual(item['data_class'], 'internal')
            self.assertEqual(len(item['history_id']), 64)
            self.assertEqual(len(item['sha256']), 64)
            self.assertIn(item['feedback_id'], {row['feedback_id'] for row in value['feedback']})

    def test_query_excludes_an_irrelevant_correction_but_automatic_retrieval_is_not_semantic(self):
        value = self.fixture()
        with tempfile.TemporaryDirectory() as directory:
            journal = self.journal(Path(directory), value)
            queried = journal.examples(query=value['query'], limit=10)
            now = timestamp(value['retrieval_instant'])
            retrieved = journal.retrieve(before=now, limit=10, max_bytes=65536, exclude='current')
        for excluded in value['expect']['query_excludes']:
            self.assertNotIn(excluded, {item['cycle_id'] for item in queried})
        self.assertIn('eligible-quiet-miss', {item['cycle_id'] for item in queried})
        # Retrieval is bounded by approval and time, not by a query; operators filter separately.
        self.assertIn('eligible-unrelated', {item['cycle_id'] for item in retrieved})

    def test_withdrawn_label_supersedes_approval_and_keeps_review_history(self):
        value = self.fixture()
        with tempfile.TemporaryDirectory() as directory:
            journal = self.journal(Path(directory), value)
            replayed = journal.replay('withdrawn')
            examples = journal.examples(query=value['query'], limit=10)
        self.assertEqual(replayed['review'], 'reviewed')
        self.assertEqual([row['feedback_id'] for row in replayed['feedback']],
                         ['feedback-withdrawn-approved', 'feedback-withdrawn-final'])
        self.assertFalse(replayed['feedback'][-1]['export_approved'])
        self.assertNotIn('withdrawn', {item['cycle_id'] for item in examples})

    def test_perfect_synthetic_score_still_cannot_enable_sending(self):
        frozen = comparison.load(fixture('comparison.json'))
        with tempfile.TemporaryDirectory() as directory:
            report, summary = comparison.run(frozen, revision=REVISION, directory=Path(directory) / 'run')
        self.assertEqual(summary['verdict'], 'measured-pass')
        self.assertFalse(summary['authorizes_delivery'])
        self.assertFalse(report['quality']['authorizes_delivery'])
        config = Config.from_dict(frozen['observer_config'])
        observed = report['runs'][0]['llm-rca']['detail']['provenance']
        with self.assertRaises(ObserverError) as caught:
            validate_report(report, config_sha256=digest(asdict(config)),
                            provenance=observed, config=config)
        self.assertEqual(str(caught.exception), 'independent_corpus_required')

    def test_all_shared_verdicts(self):
        for case in json.loads(fixture('parity.json').read_text(encoding='utf-8'))['cases']:
            with self.subTest(case=case['name']):
                self.assertEqual(product_verdict(case)[0], case['expected'])


class ComparisonOperatorTests(unittest.TestCase):
    def test_repeat_command_prints_one_machine_readable_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = comparison.main(['--fixture', str(fixture('comparison.json')),
                                          '--revision', REVISION,
                                          '--directory', str(Path(directory) / 'journal')])
            self.assertEqual(status, 0)
            summary = json.loads(output.getvalue())
            self.assertEqual(summary['fixture'], 'comparison-recording-v1')
            self.assertEqual(summary['repeats'], 3)
            self.assertEqual(summary['verdict'], 'measured-pass')
            self.assertTrue(all(summary['expectation_met'].values()))
            self.assertIn('limitations', summary)
            self.assertEqual(comparison.main(['--fixture', str(fixture('comparison.json')),
                                              '--revision', REVISION,
                                              '--directory', str(Path(directory) / 'journal')]), 2)

    def test_operator_document_names_the_repeat_command_and_its_limits(self):
        document = ROOT / 'docs/units/evaluation-comparison.md'
        text = document.read_text(encoding='utf-8')
        self.assertIn('-m local_observe.evaluation.comparison', text)
        self.assertIn('tests/fixtures/evaluation/comparison.json', text)
        self.assertIn('authorizes_delivery', text)
        self.assertIn('rollback', text.lower())
        self.assertIn('16 GB', text)
        self.assertIn('generated-demo', text)


if __name__ == '__main__':
    unittest.main()
