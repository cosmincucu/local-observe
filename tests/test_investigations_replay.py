"""Synthetic replay controls for all six installed definitions."""
import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from local_observe.investigations import InvestigationError, catalog, load, replay
from local_observe.investigations.detectors import Outcome
from local_observe.investigations.loader import bind
from local_observe.investigations.proof import prove
from local_observe.inventory import index, validation
from local_observe.modules.loader import ModuleLoader
from local_observe.observer.contract import instant
from local_observe.platform import detections
from local_observe.platform.state import Actor, Store

ROOT = Path(__file__).resolve().parents[1]
A = '00000000-0000-4000-8000-000000000001'
B = '00000000-0000-4000-8000-000000000002'
START = '2026-01-01T11:00:00Z'
END = '2026-01-01T12:00:00Z'
AT = '2026-01-01T11:59:00Z'
OLD = '2025-12-30T11:00:00Z'
WINDOW = {'start': START, 'end': END}
STORAGE, SERVICE, NETWORK, AI, AGENT, SECURITY = catalog()
ALL = {'schema_version': 1, 'packages': list(catalog())}
EMPTY = {'schema_version': 1, 'packages': []}


def observations(doc, source):
    return next(o for o in doc['observations'] if o['source'] == source)


def rows(doc, source):
    return observations(doc, source)['rows']


def last(doc, source):
    return rows(doc, source)[-1]['labels']


def normal():
    doc = {'schema_version': 1, 'subject': A, 'window': WINDOW, 'observations': [], 'context': {}}

    def add(source, *samples, subject=A):
        points = [{'timestamp': f'2026-01-01T11:{60-len(samples)+i}:00Z', 'labels': labels, 'value': value}
                  for i, (labels, value) in enumerate(samples)]
        doc['observations'].append({'source': source, 'resource_id': subject, 'window': WINDOW,
                                    'observed_at': END, 'rows': points})

    add('latency', ({}, 6.1), ({}, 6.2))
    add('caller', ({}, 0), subject=B)
    add('restore-verify', ({'ok': True}, 1))
    add('storage-capacity', ({}, 50), ({}, 51))
    add('disk-queue', ({}, 1))
    add('backup-job', ({'expected': True, 'state': 'success'}, 1))
    for probe in ('dns', 'http', 'tls', 'path'):
        add('service-' + probe, ({'vantage': 'inside', 'ok': True}, 1), ({'vantage': 'outside', 'ok': True}, 1))
    add('service-heartbeat', ({'ok': True}, 1))
    add('service-inside', ({'ok': True}, 1))
    add('network-sleep-controller', ({'controller': 'hub', 'managed': 'screen', 'reachable': True}, 1))
    link = {'state': 'up', 'present': True, 'agent': True, 'healthy': True, 'flows': 4}
    add('network-links', (dict(link), 1), (link, 1))
    add('ai-health', ({'ok': True, 'model_available': True}, 1))
    add('ai-tools', ({'order': ['read', 'list'], 'definition': 'pin1'}, 1),
        ({'order': ['read', 'list'], 'definition': 'pin1'}, 1))
    add('ai-capacity', ({'capacity_tokens': 8000, 'requested_tokens': 4000, 'queued': 0}, 1))
    add('ai-quality', ({'measured': True}, .95), ({'measured': True}, .96), ({'measured': True}, .95))
    add('agent-events', ({'session': 'one', 'kind': 'progress', 'event_id': 'first'}, 1))
    add('agent-usage', ({'session': 'one', 'tokens': 30, 'baseline': 28, 'tool': 'read'}, 1))
    package = {'package': 'demo', 'ecosystem': 'npm'}
    add('software-runtime', ({**package, 'version': '2.1.0', 'service': 'catalogue'}, 1))
    add('osv-advisories', ({**package, 'id': 'CVE-2026-0001', 'published': OLD, 'fetched': AT,
                            'source': 'OSV', 'introduced': '0', 'fixed': '2.1.0'}, 1))
    route = dict(provider='example', route_digest='pool', weights_digest='pin', member_digest='first',
                 auth_digest='auth', model_version='v1')
    route.update({'expected_' + k: v for k, v in route.items()})
    doc['context'] = dict(missing=[], backup_started='2026-01-01T11:55:00Z', slow_callers=[],
                          prior_backups=[{'started': OLD, 'write_latency_ms': 6.1}],
                          dependencies=[{'kind': 'declared', 'caller': B, 'uses': A}],
                          vantages=['inside', 'outside'], service_change='none', ai_route=route,
                          ai_capability={'allowed': ['read'], 'session': 'one'},
                          detector_context=dict(approved=True, actor='example', confidence='low',
                                                source_limit='process-only', rule='marker', resource_id=A,
                                                at=AT, matches=0))
    return doc


def run(package, doc):
    return replay({'schema_version': 1, 'packages': [package]}, doc)['packages'][package]


def cases(package):
    problem, ambiguous, overmatch, missing, stale = (normal() for _ in range(5))
    source = catalog()[package]['requires'][0]
    missing['observations'].remove(observations(missing, source))
    observations(stale, source)['observed_at'] = OLD
    if package == STORAGE:
        last(problem, 'backup-job')['state'] = 'missed'
        last(ambiguous, 'restore-verify')['ok'] = None
        rows(overmatch, 'storage-capacity')[-1]['value'] = 89
        code = 'backup-missed'
    elif package == SERVICE:
        last(problem, 'service-http')['ok'] = False
        for name in ('dns', 'tls', 'path', 'http'):
            rows(ambiguous, 'service-' + name).pop()
        ambiguous['context']['vantages'] = ['inside']
        last(overmatch, 'service-tls')['expires'] = '2026-01-02T12:00:00Z'
        code = 'http-failed'
    elif package == NETWORK:
        last(problem, 'network-links')['present'] = False
        last(ambiguous, 'network-sleep-controller')['sleeping'] = True
        last(ambiguous, 'network-links')['state'] = 'down'
        last(overmatch, 'network-links')['flows'] = 3
        code = 'disappeared'
    elif package == AI:
        last(problem, 'ai-tools')['definition'] = 'pin2'
        ambiguous['context']['ai_route'].update(planned=True, model_version='v2')
        last(overmatch, 'ai-tools')['order'].reverse()
        code = 'tool-definition-change'
    elif package == AGENT:
        last(problem, 'agent-events')['kind'] = 'stall'
        last(problem, 'agent-usage')['tokens'] = 200
        last(ambiguous, 'agent-events')['kind'] = 'approval'
        last(overmatch, 'agent-events')['kind'] = 'retry'
        duplicate = deepcopy(rows(overmatch, 'agent-events')[0])
        duplicate['timestamp'] = '2026-01-01T11:58:00Z'
        rows(overmatch, 'agent-events').append(duplicate)
        code = 'corroborated-stall'
    else:
        last(problem, 'software-runtime')['version'] = '2.0.9'
        del last(ambiguous, 'software-runtime')['version']
        last(overmatch, 'software-runtime')['version'] = '2.10.0'
        code = 'affected-version'
    return {'problem': (problem, code), 'normal': (normal(), None), 'ambiguous': (ambiguous, None),
            'missing': (missing, None), 'stale': (stale, None), 'overmatch': (overmatch, None)}


class Controls(unittest.TestCase):
    def test_six_by_six(self):
        for package in catalog():
            with self.subTest(package=package):
                self.assertEqual(len(prove(package, cases(package))), 6)

    def test_false_clean_and_missing_proof(self):
        controls = cases(AI)
        del controls['stale']
        with self.assertRaises(ValueError):
            prove(AI, controls)
        controls['stale'] = controls['normal']
        with self.assertRaises(ValueError):
            prove(AI, controls)
        with patch.dict('local_observe.investigations.detectors.DETECTORS',
                        {'ai.route': lambda ctx: Outcome('observed', 'unproved')}):
            with self.assertRaisesRegex(InvestigationError, 'proof_absent'):
                run(AI, normal())

    def test_shared_replay(self):
        fixture = json.loads((ROOT / 'tests/fixtures/observer/storage.json').read_text(encoding='utf-8'))
        report = run(STORAGE, fixture)
        self.assertEqual(report['findings'][0]['delta'], 78.1)
        self.assertEqual(report['hypotheses'][0]['offset_minutes'], 4)
        self.assertFalse(report['hypotheses'][0]['proven'])
        self.assertTrue(report['contrary'])
        self.assertFalse(report['complete'])
        self.assertEqual(next(f for f in report['facts'] if 'logged_callers' in f)['logged_callers'], [B])
        self.assertTrue(any('per_disk_queue' in u for u in report['unknowns']))
        self.assertEqual({x['resource_id'] for x in report['views']['timeline']}, {A, B})
        del fixture['context']['dependencies']
        self.assertIn('storage.caller-attribution:unverified-caller-dependency', run(STORAGE, fixture)['unknowns'])
        rows(fixture, 'latency')[-1]['value'] = 6.2
        self.assertFalse(run(STORAGE, fixture)['findings'])
        observations(fixture, 'latency')['truncated'] = True
        self.assertEqual(run(STORAGE, fixture)['verdict'], 'incomplete')
        rows(fixture, 'latency')[-1]['labels'] = ['unexpected']
        with self.assertRaises(ValueError):
            run(STORAGE, fixture)

    def test_real_loader_upgrade_and_removal(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            inventory = path / 'inventory.db'
            index.build(validation.read_document(ROOT / 'examples/inventory/declared.yaml'), inventory, 'test')
            custom = path / 'modules'
            custom.mkdir()
            content = (ROOT / 'examples/modules/host-metrics.yaml').read_bytes()
            (custom / 'custom.yaml').write_bytes(content)
            previous = ModuleLoader(custom, index_path=inventory).load()
            selector = {'any_of': [{'id': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1'}]}
            for chosen in (EMPTY, ALL, EMPTY):
                selected, selection = bind(json.dumps(chosen), selector, inventory)
                self.assertEqual(list(selected), chosen['packages'])
                self.assertEqual(selection.resource_ids, ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',))
                self.assertEqual(previous, ModuleLoader(custom, index_path=inventory).load())
                self.assertEqual((custom / 'custom.yaml').read_bytes(), content)
            with self.assertRaises(ValueError):
                bind('schema_version: 1\npackages: [[storage-backup]]', selector, inventory)
            self.assertEqual(load(ALL), catalog())

    def test_all_together_and_recording_intake(self):
        doc = normal()
        for source, key, value in [('backup-job', 'state', 'failed'), ('service-tls', 'expires', OLD),
                                   ('network-links', 'healthy', False), ('ai-health', 'ok', False),
                                   ('agent-usage', 'tool', 'unexpected'), ('software-runtime', 'version', '2.0.0')]:
            last(doc, source)[key] = value
        with tempfile.TemporaryDirectory() as root, patch('socket.socket', side_effect=AssertionError):
            prior = replay(EMPTY, doc)
            store = Store(Path(root) / 'state.db')
            for _ in range(2):
                report = replay(ALL, doc)
                self.assertFalse(report['effects'])
                for package, result in report['packages'].items():
                    self.assertEqual(result['verdict'], 'findings', package)
                    self.assertEqual(result, run(package, doc))
                    for finding in result['findings']:
                        item = detections.event('investigation', A, package, 'anomaly', 'firing', WINDOW,
                                                {'snapshot_id': finding['id']}, query_type='observed-snapshot')
                        store.intake(item, Actor('investigation', 'producer'), now=instant(END))
            self.assertEqual(len(store.records('events')), 6)
            self.assertEqual(store.status()['incidents'], {'open': 6})
            self.assertEqual(prior, replay(EMPTY, doc))

    def test_limits_and_foreign_resources(self):
        doc = normal()
        observations(doc, 'ai-tools')['resource_id'] = B
        with self.assertRaises(ValueError):
            run(AI, doc)
        doc = normal()
        for i in range(70):
            rows(doc, 'service-dns').append(dict(rows(doc, 'service-dns')[0], value=i))
        self.assertEqual(run(SERVICE, doc)['guide']['stop'], 'missing-or-budget')
        self.assertFalse(run(SERVICE, doc)['complete'])
