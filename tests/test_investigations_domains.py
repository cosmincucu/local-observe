"""Independent edge cases using recorded product inputs and the public replay path."""
import json
import unittest
from copy import deepcopy

from local_observe.observer.model_pool import RoutePool
from local_observe.platform import deadman, detections
from local_observe.observer.contract import instant

from test_investigations_replay import (
    A, B, AT, END, OLD, ROOT, STORAGE, SERVICE, NETWORK, AI, AGENT, SECURITY,
    cases, last, normal, rows, run,
)


class Domains(unittest.TestCase):
    def check(self, package, doc, code):
        result = run(package, doc)
        self.assertIn(code, [f['code'] for f in result['findings']])
        self.assertLessEqual(len(result['guide']['steps']), 3)
        return result

    def uncertain(self, package, doc):
        result = run(package, doc)
        self.assertIn(result['verdict'], ('incomplete', 'unknown'))
        self.assertFalse(result['complete'])
        self.assertFalse(result['findings'])

    def test_storage(self):
        doc = normal()
        last(doc, 'backup-job')['state'] = 'slow'
        rows(doc, 'disk-queue').clear()
        rows(doc, 'restore-verify').clear()
        rows(doc, 'storage-capacity')[-1]['value'] = 95
        result = self.check(STORAGE, doc, 'backup-slow')
        self.check(STORAGE, doc, 'capacity-pressure')
        self.assertFalse(result['complete'])
        self.assertFalse(any(f.get('code') == 'restore-verified' for f in result['facts']))
        self.assertTrue(any('restore' in u for u in result['unknowns']))

    def test_service(self):
        doc = normal()
        sample = detections.gatus_sample({'results': [{'timestamp': AT, 'success': False}]}, before=instant(END))
        last(doc, 'service-http')['ok'] = sample['value']
        report = self.check(SERVICE, doc, 'http-failed')
        self.assertEqual(report['findings'][0]['vantages'], ['outside'])
        self.assertTrue(report['contrary'])
        self.assertEqual(next(f['dependent_callers'] for f in report['facts'] if 'inside_ok' in f), [B])
        doc = normal()
        last(doc, 'service-tls')['expires'] = OLD
        self.check(SERVICE, doc, 'certificate-expired')
        event = deadman.checkin_event(resource_id=A, firing=True, now=instant(AT))
        last(doc, 'service-heartbeat')['ok'] = event['status'] == 'resolved'
        self.check(SERVICE, doc, 'heartbeat-failed')
        doc = normal()
        doc['context']['dependencies'] = []
        self.uncertain(SERVICE, doc)

    def test_network(self):
        for key, value in [('shared_identity', True), ('reachable', False), ('sleeping', True)]:
            doc = normal()
            last(doc, 'network-sleep-controller')[key] = value
            last(doc, 'network-links')['state'] = 'down'
            self.uncertain(NETWORK, doc)
        for key, value in [('agent', False), ('flows', 90)]:
            doc = normal()
            last(doc, 'network-links')[key] = value
            self.uncertain(NETWORK, doc)
        doc = normal()
        rows(doc, 'network-links')[0]['labels']['present'] = False
        self.check(NETWORK, doc, 'appeared')

    def test_ai_measurements(self):
        for key, code in [('ok', 'ai-outage'), ('model_available', 'missing-model')]:
            doc = normal()
            last(doc, 'ai-health')[key] = False
            self.check(AI, doc, code)
        for field in ('weights_digest', 'model_version'):
            doc = normal()
            del doc['context']['ai_route'][field]
            self.uncertain(AI, doc)
        doc = normal()
        pool = RoutePool({'schema_version': 1, 'routes': {
            name: {'provider': 'example', 'model_version': 'v1'} for name in ('first', 'second')}})
        route = doc['context']['ai_route']
        route.update(route_digest=pool.sha256, expected_route_digest=pool.sha256,
                     member_digest=pool.receipt_for('first')['member_sha256'],
                     expected_member_digest=pool.receipt_for('second')['member_sha256'])
        self.check(AI, doc, 'changed-member_digest')
        route['member_digest'] = route['expected_member_digest']
        route['auth_digest'] = 'changed'
        self.check(AI, doc, 'changed-auth_digest')
        doc = normal()
        last(doc, 'ai-capacity')['queued'] = 6
        self.check(AI, doc, 'queue-pressure')
        last(doc, 'ai-capacity').update(queued=0, requested_tokens=9000)
        self.check(AI, doc, 'capacity-exceeded')
        doc = normal()
        for point, rate in zip(rows(doc, 'ai-quality'), (.9, .7, .6), strict=True):
            point['value'] = rate
        self.check(AI, doc, 'quality-regression')
        last(doc, 'ai-quality')['measured'] = False
        self.uncertain(AI, doc)

    def test_agent_attribution(self):
        doc = normal()
        last(doc, 'agent-events')['kind'] = 'stall'
        self.uncertain(AGENT, doc)
        last(doc, 'agent-usage')['tokens'] = 200
        self.check(AGENT, doc, 'corroborated-stall')
        last(doc, 'agent-events')['planned'] = True
        self.uncertain(AGENT, doc)
        last(doc, 'agent-usage')['session'] = 'other'
        self.uncertain(AGENT, doc)
        doc = normal()
        events = rows(doc, 'agent-events')
        events[0]['timestamp'] = '2026-01-01T11:10:00Z'
        events.append({'timestamp': AT, 'labels': {'event_id': 'second', 'kind': 'progress', 'session': 'one'}})
        self.assertEqual(run(AGENT, doc)['verdict'], 'clean')
        events.clear()
        for count in range(3):
            events.append({'timestamp': AT, 'labels': {'session': 'one', 'kind': 'failure',
                                                       'tool': 'read', 'event_id': str(count)}})
        self.check(AGENT, doc, 'corroborated-activity')
        last(doc, 'agent-usage')['tool'] = 'new'
        self.check(AGENT, doc, 'unexpected-capability')

    def test_advisory(self):
        doc = cases(SECURITY)['problem'][0]
        record = last(doc, 'osv-advisories')
        record['kev_id'] = record['id']
        sigma = json.loads((ROOT / 'examples/sigma/fixtures/process-marker/positive.json').read_text(encoding='utf-8'))
        doc['context']['detector_context']['matches'] = sigma['expect']['match_count']
        report = self.check(SECURITY, doc, 'affected-version')
        finding = report['findings'][0]
        self.assertEqual((finding['resource_id'], finding['service'], finding['version']), (A, 'catalogue', '2.0.9'))
        self.assertTrue(finding['known_exploited'] and finding['evidence'] and finding['next'])
        self.assertTrue(any(f.get('actor') == 'example' and f['matches'] == 2 for f in report['facts']))
        doc['context']['detector_context']['matches'] = 0
        record['withdrawn'] = True
        self.assertEqual(run(SECURITY, doc)['verdict'], 'clean')
        # A withdrawal is believed only when the feed that made it is fresh and authoritative.
        # A stale fetch, another source or an unreadable flag leaves the advisory unresolved.
        for key, value in [('fetched', OLD), ('source', 'KEV'), ('withdrawn', 'yes'),
                           ('published', None)]:
            other = deepcopy(doc)
            last(other, 'osv-advisories')[key] = value
            self.uncertain(SECURITY, other)
        record.update(withdrawn=False, id='MAL-2026-1')
        self.check(SECURITY, doc, 'malicious-package')
        for key, value in [('package', 'different'), ('ecosystem', 'PyPI'), ('source', 'KEV'),
                           ('fetched', OLD), ('fixed', 'bad'), ('published', None)]:
            other = deepcopy(doc)
            last(other, 'osv-advisories')[key] = value
            self.uncertain(SECURITY, other)
        del record['introduced'], record['fixed']
        self.uncertain(SECURITY, doc)
        record['exact'] = '2.0.9'
        self.check(SECURITY, doc, 'malicious-package')
        del doc['context']['detector_context']
        self.assertFalse(run(SECURITY, doc)['complete'])

    def test_later_range_and_migration(self):
        doc = normal()
        intervals = rows(doc, 'osv-advisories')
        intervals.append(deepcopy(intervals[0]))
        last(doc, 'osv-advisories').update(introduced='2.1.0', last_affected='2.1.0')
        del last(doc, 'osv-advisories')['fixed']
        runtime = rows(doc, 'software-runtime')
        runtime.insert(0, deepcopy(runtime[0]))
        runtime[0]['timestamp'] = '2026-01-01T11:58:00Z'
        runtime[0]['labels']['service'] = 'old'
        result = self.check(SECURITY, doc, 'affected-version')
        self.assertEqual(result['findings'][0]['service'], 'catalogue')
        last(doc, 'software-runtime')['version'] = '2.1.1'
        self.assertEqual(run(SECURITY, doc)['verdict'], 'clean')
        last(doc, 'software-runtime')['version'] = 'unresolved'
        self.uncertain(SECURITY, doc)
