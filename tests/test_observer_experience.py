"""The joined-up investigation review: outcome, change, coverage, topology and citations.

The synthetic storage case is the published replay fixture: resource A shows write
latency 6.1 to 84.2 ms in one hour with nested device labels, resource B is the caller
with a declared dependency on A, a backup started four minutes before the change, two
ordinary prior runs, three slow callers and no per-disk evidence. Backup contention is
a hypothesis, never a fact. The projection is pure: it opens no journal, writes nothing,
starts no probe and contacts no model. The retry and denial cases at the end drive the
existing authenticated review routes with the same temporary journal.
"""
import json
from pathlib import Path
import unittest

from local_observe.observer.contract import digest
from local_observe.platform import observer_review as projection
import test_observer_review_api as review

FIXTURE = json.loads((Path(__file__).resolve().parent / 'fixtures' / 'observer' / 'storage.json')
                     .read_text(encoding='utf-8'))
A = FIXTURE['config']['sources'][0]['resource_id']
B = FIXTURE['config']['sources'][1]['resource_id']
EVIDENCE_ID = 'e' * 64


def evidence(rows=None, coverage='complete', source='latency', resource=A,
             metric='storage.write_latency_ms'):
    return {'schema_version': 1, 'source': source, 'query_type': 'metric-threshold',
            'resource_id': resource, 'window': {'start': '2026-01-01T11:00:00Z',
                                                'end': '2026-01-01T12:00:00Z'},
            'observed_at': '2026-01-01T12:00:00Z',
            'rows': FIXTURE['observations'][0]['rows'] if rows is None else rows,
            'metric_name': metric, 'data_class': 'internal', 'coverage': coverage,
            'evidence_id': EVIDENCE_ID}


def cycle(outcome='quiet', *, coverage='complete', status='completed', decision='quiet',
          evidence_rows=None, assessment=None):
    answer = {'schema_version': 1, 'decision': decision,
              'rationale': 'Backup contention is a hypothesis: <script>alert(1)</script>',
              'citations': [{'evidence_id': EVIDENCE_ID, 'row_index': 1, 'field': 'value',
                             'value': 84.2}],
              'follow_up': [], 'findings': []}
    if decision == 'tell':
        answer['findings'] = [{'resource_id': A, 'kind': 'threshold',
                               'observed_at': '2026-01-01T11:55:00Z',
                               'evidence_ids': [EVIDENCE_ID]}]
    return {'schema_version': 1, 'cycle_id': 'storage-hour', 'started_at': '2026-01-01T12:00:00Z',
            'ended_at': '2026-01-01T12:05:00Z', 'status': status, 'coverage': coverage,
            'decision': decision, 'error': None, 'mode': 'recording',
            'evidence': [] if outcome == 'missing' else [evidence(evidence_rows, coverage)],
            'activity': [], 'model_calls': ([{'assessment': assessment}] if assessment else []),
            'answer': answer if outcome != 'missing' else None,
            'review': 'unknown', 'delivery': {'status': 'not_attempted'}}


ASSESSMENT = {
    'schema_version': 2,
    'facts': [
        {'fact_id': 'f-first', 'source': 'latency', 'resource_id': A, 'evidence_id': EVIDENCE_ID,
         'row_index': 0, 'field': 'value', 'value': 6.1, 'calculation': 'identity'},
        {'fact_id': 'f-last', 'source': 'latency', 'resource_id': A, 'evidence_id': EVIDENCE_ID,
         'row_index': 1, 'field': 'value', 'value': 84.2, 'calculation': 'identity'},
        {'fact_id': 'f-prior', 'source': 'latency', 'resource_id': A, 'evidence_id': EVIDENCE_ID,
         'row_index': 0, 'field': 'timestamp', 'value': '2026-01-01T11:53:00Z',
         'calculation': 'identity'}],
    'conflicts': ['f-prior'],
    'hypothesis': 'Backup contention is a hypothesis: <script>alert(1)</script>',
}


class OutcomeTests(unittest.TestCase):
    def word(self, **changes):
        return projection.outcome(cycle(**changes))['outcome']

    def test_each_outcome_is_named_separately(self):
        self.assertEqual(self.word(), 'quiet')
        self.assertEqual(self.word(status='partial', coverage='partial', decision=None), 'partial')
        self.assertEqual(self.word(status='failed', coverage='failed', decision=None), 'failed')
        self.assertEqual(self.word(outcome='missing', coverage='unknown', decision=None), 'missing')
        self.assertEqual(self.word(decision='watch'), 'watch')
        self.assertEqual(self.word(decision='tell'), 'finding')
        self.assertEqual(self.word(status='running', coverage='unknown', decision=None), 'running')
        # A partial quiet run is a gap before it is a quiet hour.
        self.assertEqual(self.word(status='partial', coverage='partial', decision='quiet'), 'partial')

    def test_a_quiet_hour_is_never_proof_of_health(self):
        answer = projection.outcome(cycle())
        self.assertIn('not proof', answer['reason'])


class ExperienceTests(unittest.TestCase):
    def projection(self, **changes):
        return projection.experience(cycle(**changes), context=FIXTURE['context'],
                                     feedback=[{'feedback_id': 'review-1',
                                                'recorded_at': '2026-01-02T00:00:00Z'}])

    def test_the_storage_case_keeps_fact_and_hypothesis_apart(self):
        view = self.projection(assessment=ASSESSMENT)
        self.assertEqual(view['cycle_id'], 'storage-hour')
        self.assertEqual(view['link']['web'], '/#investigation=storage-hour')
        self.assertEqual(view['link']['api'], '/v1/observer/cycle?cycle_id=storage-hour')
        self.assertEqual([item['value'] for item in view['cited']], [6.1, 84.2, '2026-01-01T11:53:00Z'])
        self.assertEqual([item['fact_id'] for item in view['contrary']], ['f-prior'])
        self.assertEqual(view['hypothesis']['verified'], False)
        self.assertIn('<script>', view['hypothesis']['text'])

    def test_changes_are_measured_and_never_invented(self):
        view = self.projection(assessment=ASSESSMENT)
        change = view['changes']['changes'][0]
        self.assertEqual((change['first'], change['last'], change['delta']), (6.1, 84.2, 78.1))
        self.assertEqual(view['changes']['basis'], 'within this window')
        self.assertIsNone(view['changes']['since'])
        log = {'schema_version': 1, 'source': 'caller', 'query_type': 'log-records',
               'resource_id': B, 'window': {'start': '2026-01-01T11:00:00Z',
                                            'end': '2026-01-01T12:00:00Z'},
               'observed_at': '2026-01-01T12:00:00Z',
               'rows': [{'timestamp': '2026-01-01T11:57:00Z', 'body': 'Slow write to primary',
                         'severity': 'WARN', 'labels': {'service': 'catalogue'}}],
               'data_class': 'internal', 'coverage': 'complete', 'evidence_id': 'f' * 64}
        logged = cycle()
        logged['evidence'].append(log)
        self.assertIsNone(projection.changes(logged)['changes'][1]['delta'])

    def test_coverage_and_missing_disk_evidence_stay_visible(self):
        view = self.projection(assessment=ASSESSMENT)
        self.assertFalse(view['coverage']['complete'])
        self.assertEqual(view['coverage']['missing_inputs'], ['per_disk_queue'])
        self.assertIn('per_disk_queue', view['next_check']['text'])
        self.assertEqual(view['coverage']['sources'][0]['rows'], 2)

    def test_a_partial_trusted_change_is_missing_only_inside_the_cycle_scope(self):
        unrelated = '00000000-0000-4000-8000-000000000009'
        context = {**FIXTURE['context'], 'missing': [], 'changes': [
            {'resource_id': A, 'source': 'config', 'field': 'write_cache', 'before': 'on',
             'after': 'off', 'observed_at': '2026-01-01T11:30:00Z', 'coverage': 'partial'},
            {'resource_id': unrelated, 'source': 'config', 'field': 'mtu', 'before': 9000,
             'after': 1500, 'observed_at': '2026-01-01T11:30:00Z', 'coverage': 'partial'},
            {'resource_id': A, 'source': 'config', 'field': 'retention_days', 'before': 30,
             'after': 30, 'observed_at': '2026-01-01T11:30:00Z', 'coverage': 'complete'},
            {'resource_id': A, 'source': 'config', 'field': 'api_token', 'before': 'old',
             'after': 'new', 'observed_at': '2026-01-01T11:30:00Z', 'coverage': 'partial'}]}
        view = projection.experience(cycle(), context=context)
        self.assertEqual(view['coverage']['missing_inputs'], ['change:write_cache'])
        self.assertFalse(view['coverage']['complete'])
        self.assertIn('change:write_cache', view['next_check']['text'])
        context['changes'] = context['changes'][1:3]
        unrelated_only = projection.experience(cycle(), context=context)
        self.assertEqual(unrelated_only['coverage']['missing_inputs'], [])
        self.assertTrue(unrelated_only['coverage']['complete'])

    def test_topology_is_declared_and_names_the_affected_callers(self):
        view = self.projection(assessment=ASSESSMENT)
        self.assertTrue(view['topology']['declared_only'])
        self.assertEqual(view['topology']['affected'], A)
        self.assertEqual(view['impact']['resources'], FIXTURE['context']['slow_callers'])
        self.assertIn('Affected callers', view['impact']['text'])
        self.assertEqual(len(view['topology']['edges']), 3)

    def test_native_views_are_validated_and_never_guessed(self):
        native = {A: {'label': 'Store overview', 'url': 'https://native.example.test/store'},
                  B: {'label': 'Bad link', 'url': 'javascript:alert(1)'}}
        with_caller = cycle()
        with_caller['evidence'].append({'schema_version': 1, 'source': 'caller',
            'query_type': 'log-records', 'resource_id': B,
            'window': {'start': '2026-01-01T11:00:00Z', 'end': '2026-01-01T12:00:00Z'},
            'observed_at': '2026-01-01T12:00:00Z',
            'rows': FIXTURE['observations'][1]['rows'], 'data_class': 'internal',
            'coverage': 'complete', 'evidence_id': 'f' * 64})
        view = projection.experience(with_caller, native=native)
        shown = {item['resource_id']: item for item in view['native_views']}
        self.assertEqual(shown[A]['url'], 'https://native.example.test/store')
        self.assertIsNone(shown[B]['url'])
        self.assertEqual(shown[B]['label'], 'Native view not configured')

    def test_a_missing_cycle_has_no_citation_and_no_quiet_claim(self):
        view = self.projection(outcome='missing', coverage='unknown', decision=None)
        self.assertEqual(view['outcome']['outcome'], 'missing')
        self.assertEqual(view['cited'], [])
        self.assertEqual(view['coverage']['sources'], [])
        self.assertIn('per_disk_queue', view['next_check']['text'])

    def test_unresolved_citations_are_named_and_not_displayed_as_facts(self):
        broken = cycle()
        broken['answer']['citations'][0]['evidence_id'] = '0' * 64
        view = projection.experience(broken)
        self.assertEqual(view['cited'], [])
        self.assertEqual(view['unresolved_citations'], ['0' * 64])


class ReviewRouteTests(unittest.TestCase):
    """The existing human review routes: one retry is one append, and a reader is denied."""

    def setUp(self):
        self.case = review.ReviewFixture()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.case.seeded()

    def test_since_review_uses_the_last_reviewed_series_not_the_first_row(self):
        journal = self.case.journal
        prior = evidence()
        prior['rows'] = [dict(prior['rows'][0], timestamp='2025-12-30T11:53:00Z', value=6.2)]
        review.add_cycle(journal, 'prior', minutes=1, evidence=[prior], answer=review.QUIET_ANSWER)
        journal.feedback('prior', 'previous', {'usefulness': 'useful', 'correctness': 'correct'},
                         now=review.START)
        review.add_cycle(journal, 'later', minutes=60, evidence=[evidence()], answer=review.QUIET_ANSWER)
        status, reply = self.case.get(projection.CYCLE_ROUTE, query=b'cycle_id=later&view=review')
        self.assertEqual(status, 200)
        view = reply['experience']
        self.assertEqual(view['last_review']['cycle_id'], 'prior')
        row = view['changes']['changes'][0]
        self.assertEqual((row['since_previous'], row['delta']), (78.0, 78.1))
        split = cycle()
        split['evidence'][0]['rows'] = [dict(prior['rows'][0], labels={'device': 'different'})]
        self.assertIsNone(projection.changes(split, previous=cycle())['changes'][0]['since_previous'])

    def test_a_retry_is_the_same_append_and_a_changed_review_is_stale(self):
        cycle = self.case.journal.get('quiet-1')
        body = review.submission('quiet-1', 'review-retry', digest(cycle))
        first = self.case.post(projection.FEEDBACK_ROUTE, body)
        again = self.case.post(projection.FEEDBACK_ROUTE, dict(body))
        self.assertEqual((first[0], again[0]), (200, 200))
        self.assertEqual(first[1], again[1])
        self.assertEqual(self.case.feedback_count('quiet-1'), 1)
        changed = {**body, 'values': {'usefulness': 'noise', 'correctness': 'incorrect'}}
        third = self.case.post(projection.FEEDBACK_ROUTE, changed)
        self.assertEqual(third[0], 409)
        self.assertEqual(third[1]['detail'], 'feedback_id_reused')
        self.assertEqual(self.case.feedback_count('quiet-1'), 1)
        newest = {**review.submission('quiet-1', 'review-next', digest(cycle), 'review-retry'),
                  'values': {'usefulness': 'noise', 'correctness': 'incorrect'}}
        self.assertEqual(self.case.post(projection.FEEDBACK_ROUTE, newest)[0], 200)
        self.assertEqual(self.case.feedback_count('quiet-1'), 2)

    def test_an_unauthorised_reader_cannot_read_or_append(self):
        for path, query in ((projection.CYCLES_ROUTE, b''),
                            (projection.CYCLE_ROUTE, b'cycle_id=quiet-1')):
            status, body = self.case.get(path, token=review.READER['token'], query=query)
            self.assertEqual((status, body['error']), (403, 'not_authorised'))
        denied = self.case.post(projection.FEEDBACK_ROUTE,
                                review.submission('quiet-1', 'reader-1', '0' * 64),
                                token=review.READER['token'])
        self.assertEqual((denied[0], denied[1]['error']), (403, 'not_authorised'))
        self.assertEqual(self.case.feedback_count(), 0)


if __name__ == '__main__':
    unittest.main()
