"""Synthetic catalogue and guided setup over the exact-plan boundary."""
import json
from pathlib import Path
import tempfile
import unittest

from local_observe.deployment import guided, guided_experience as experience
from local_observe.platform.state import Actor, StateError, Store

HOST = '11111111-1111-4111-8111-111111111111'

CATALOG = {
    'storage-backup': {
        'title': 'Storage and backup', 'requires': ['metric', 'log'],
        'limits': 'Covers write latency and caller logs; per-disk queue depth is not read.',
        'cost': 'One metric source and one log source per check.', 'version': 1,
        'steps': ['read-store-window', 'read-caller-log']},
    'service-reliability': {
        'title': 'Service reliability', 'requires': ['metric'],
        'limits': 'Availability only; no traffic attribution.', 'cost': 'One metric source.',
        'version': 1, 'steps': ['read-availability']},
    'network-equipment': {
        'title': 'Network equipment', 'requires': ['metric', 'log'],
        'limits': 'Declared interfaces only.', 'cost': 'Two sources.', 'version': 1,
        'steps': ['read-interface', 'read-path-log']},
    'ai-infrastructure': {
        'title': 'AI infrastructure', 'requires': ['metric'],
        'limits': 'Model serving metrics only; no prompt content.', 'cost': 'One metric source.',
        'version': 1, 'steps': ['read-model-metric']},
    'agent-automation': {
        'title': 'Agent automation', 'requires': ['log'],
        'limits': 'Job outcomes only; no command text.', 'cost': 'One log source.', 'version': 1,
        'steps': ['read-job-log']},
    'software-security': {
        'title': 'Software security', 'requires': ['metric', 'log'],
        'limits': 'Findings stay unverified until a human grades them.',
        'cost': 'Two sources.', 'version': 1, 'steps': ['read-security-event']},
}

MODEL = {'url': 'https://model.example.test', 'token_file': '/run/secrets/model-reader',
         'model': 'observer-model', 'local': True,
         'capability': {'schema_version': 1, 'context_tokens': 8192, 'tools': False,
                        'json_mode': True, 'streaming': False, 'vision': False, 'parallel': 1,
                        'quant': 'unknown', 'measured_tok_per_s': 'unknown'}}


def answers(**changes):
    value = {
        'resources': [HOST],
        'outcomes': ['quiet', 'failure', 'finding'],
        'sources': {'telemetry': {'url': 'https://telemetry.example.test',
                                  'token_file': '/run/secrets/store-reader',
                                  'metric_name': 'storage.write_latency_ms'},
                    'available': ['metric', 'log']},
        'model': dict(MODEL),
        'cadence': 3600,
        'privacy': 'internal',
        'adapters': {'type': 'recording'},
        'packages': ['storage-backup'],
    }
    value.update(changes)
    return value


class CatalogueTests(unittest.TestCase):
    def test_the_six_published_packages_are_shown_with_their_limits_and_costs(self):
        catalog = experience.catalog(CATALOG)
        self.assertEqual(sorted(catalog), sorted(experience.PUBLISHED_PACKAGES))
        for definition in catalog.values():
            self.assertEqual(set(definition), {'title', 'requires', 'limits', 'cost', 'version', 'steps'})
        self.assertEqual(experience.load({'schema_version': 1, 'packages': ['storage-backup']},
                                         CATALOG)['packages']['storage-backup']['title'],
                         'Storage and backup')

    def test_nested_unknown_duplicate_and_empty_selection_are_distinct(self):
        with self.assertRaises(experience.PackageError):
            experience.load({'schema_version': 1, 'packages': [['storage-backup']]}, CATALOG)
        with self.assertRaises(experience.PackageError):
            experience.load({'schema_version': 1, 'packages': ['not-a-package']}, CATALOG)
        with self.assertRaises(experience.PackageError):
            experience.load({'schema_version': 1, 'packages': ['storage-backup', 'storage-backup']},
                            CATALOG)
        with self.assertRaises(experience.PackageError):
            experience.load({'schema_version': True, 'packages': []}, CATALOG)
        empty = experience.load({'schema_version': 1, 'packages': []}, CATALOG)
        self.assertEqual((empty['packages'], empty['monitoring_only']), ({}, True))


class RealCatalogueTests(unittest.TestCase):
    """The installed catalogue, where `requires` mixes readable sources and recorded context."""

    def selected_answers(self, sources):
        catalog = experience.catalog()
        value = answers(packages=sorted(catalog))
        value['sources'] = {**value['sources'], **sources}
        return catalog, value

    def requirements(self, catalog):
        sources, context = set(), set()
        for definition in catalog.values():
            for item in definition['requires']:
                if item.startswith(experience.CONTEXT_PREFIX):
                    context.add(item[len(experience.CONTEXT_PREFIX):])
                else:
                    sources.add(item)
        return sorted(sources), sorted(context)

    def test_all_six_installed_packages_keep_context_out_of_source_permissions(self):
        catalog = experience.catalog()
        self.assertEqual(sorted(catalog), sorted(experience.PUBLISHED_PACKAGES))
        sources, context = self.requirements(catalog)
        self.assertTrue(context)
        self.assertFalse(set(sources) & set(context))
        self.assertTrue(all(not item.startswith(experience.CONTEXT_PREFIX)
                            for item in sources))

    def test_absent_context_is_named_missing_and_never_inferred_from_a_source(self):
        catalog = experience.catalog()
        sources, context = self.requirements(catalog)
        _, selected = self.selected_answers({'available': sources})
        draft = experience.draft(selected)
        self.assertEqual(draft['missing_permissions'], [])
        self.assertEqual(sorted(draft['missing_context']), context)
        self.assertEqual(draft['coverage'], 'incomplete')
        self.assertEqual(draft['ready_packages'], ['network-equipment'])
        row = next(item for item in draft['packages'] if item['id'] == 'software-security')
        self.assertEqual(row['missing'], [])
        self.assertEqual(row['missing_context'], ['detector_context'])

    def test_explicit_context_and_a_legacy_combined_list_are_both_honoured(self):
        catalog = experience.catalog()
        sources, context = self.requirements(catalog)
        _, selected = self.selected_answers({'available': sources})
        explicit = experience.draft({**selected, 'sources': {
            **selected['sources'],
            'context': [experience.CONTEXT_PREFIX + item for item in context]}})
        legacy = experience.draft({**selected, 'sources': {
            **selected['sources'],
            'available': sources + [experience.CONTEXT_PREFIX + item for item in context]}})
        for draft in (explicit, legacy):
            self.assertEqual(draft['missing_permissions'], [])
            self.assertEqual(draft['missing_context'], [])
            self.assertEqual(draft['coverage'], 'complete')
            self.assertEqual(sorted(draft['ready_packages']), sorted(catalog))

    def test_malformed_nested_availability_is_refused(self):
        _, selected = self.selected_answers({'available': ['latency']})
        for key in ('available', 'context'):
            broken = {**selected, 'sources': {**selected['sources'], key: [['latency']]}}
            with self.assertRaises(StateError):
                experience.draft(broken)

    def test_the_real_catalogue_refuses_nested_unknown_and_duplicate_selections(self):
        for production in ({'schema_version': 1, 'packages': [['storage-backup']]},
                           {'schema_version': 1, 'packages': ['not-a-package']},
                           {'schema_version': 1,
                            'packages': ['storage-backup', 'storage-backup']},
                           {'schema_version': True, 'packages': []}):
            with self.assertRaises(experience.PackageError):
                experience.load(production)


class InterviewTests(unittest.TestCase):
    def test_the_assistant_asks_every_topic_before_it_proposes_anything(self):
        asked = experience.questions({})
        self.assertEqual([item['key'] for item in asked],
                         ['resources', 'outcomes', 'sources', 'model', 'cadence', 'privacy', 'adapters'])
        self.assertTrue(all(item['status'] == 'missing' for item in asked))
        draft = experience.draft({}, CATALOG)
        self.assertFalse(draft['complete'])
        self.assertEqual(draft['next_question'], 'resources')
        self.assertIsNone(draft['profile'])
        self.assertIsNone(draft['diff'])
        self.assertEqual(len(draft['packages']), 6)

    def test_answers_are_carried_without_filling_a_missing_one(self):
        partial = answers()
        partial.pop('privacy')
        draft = experience.draft(partial, CATALOG)
        self.assertFalse(draft['complete'])
        self.assertEqual(draft['next_question'], 'privacy')
        shown = {item['key']: item for item in draft['questions']}
        self.assertTrue(shown['resources']['answered'])
        self.assertEqual(shown['privacy']['status'], 'missing')

    def test_monitoring_only_is_the_empty_selection_and_has_no_model_artifacts(self):
        draft = experience.draft(answers(model=None, packages=[]), CATALOG)
        self.assertTrue(draft['complete'])
        self.assertTrue(draft['monitoring_only'])
        self.assertEqual(draft['selected_packages'], [])
        self.assertIsNone(draft['profile']['model'])
        self.assertEqual([item['path'] for item in draft['diff']['operations']],
                         ['channel.json', 'investigations.json', 'observer-environment.json', 'observer.json', 'profile.json'])
        self.assertEqual(draft['demands']['model_calls'], 0)
        self.assertIn('No model is configured', ' '.join(draft['limits']))
        self.assertEqual(len(draft['packages']), 6)
        self.assertFalse(any(item['selected'] for item in draft['packages']))

    def test_with_a_model_the_diff_is_exactly_the_reviewed_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / 'state.db')
            store.path.chmod(0o600)
            configuration = root / 'configuration'
            configuration.mkdir(mode=0o700)
            setup = guided.GuidedSetup(store, configuration, 'trusted-runner')
            draft = experience.draft(answers(packages=['storage-backup', 'software-security']),
                                     CATALOG, setup=setup)
            self.assertTrue(draft['complete'])
            self.assertFalse(draft['monitoring_only'])
            self.assertEqual(draft['selected_packages'], ['software-security', 'storage-backup'])
            self.assertEqual(sorted(item['id'] for item in draft['packages'] if item['selected']),
                             draft['selected_packages'])
            self.assertEqual(len(draft['packages']), 6)
            self.assertEqual(sorted(item['path'] for item in draft['diff']['operations']),
                             ['ai-capability.json', 'ai-policy.json', 'channel.json', 'investigations.json',
                              'observer-environment.json', 'observer.json', 'profile.json'])
            rendered = guided.render(draft['profile'], draft['diff']['destination'])
            self.assertEqual({item['path']: item['sha256'] for item in draft['diff']['operations']},
                             {name: guided.files.sha(data) for name, data in rendered.items()})
            self.assertEqual(json.loads(rendered['observer.json'])['max_model_calls'], 1)
            self.assertEqual(list(configuration.iterdir()), [])

    def test_an_unavailable_source_is_a_named_missing_permission(self):
        selected = answers(packages=['storage-backup'],)
        selected['sources'] = {**selected['sources'], 'available': ['metric']}
        draft = experience.draft(selected, CATALOG)
        self.assertIn('log', draft['missing_permissions'])
        self.assertEqual(draft['coverage'], 'incomplete')
        row = next(item for item in draft['packages'] if item['id'] == 'storage-backup')
        self.assertEqual(row['missing'], ['log'])

    def test_first_check_reports_only_the_subset_it_proved(self):
        selection = experience.load({'schema_version': 1,
                                     'packages': ['storage-backup', 'service-reliability']}, CATALOG)
        report = experience.first_check(selection, {'read-store-window': 'passed',
                                                    'read-caller-log': 'passed',
                                                    'read-availability': 'missing_permission'})
        self.assertEqual(report['verified'], ['storage-backup'])
        self.assertEqual(report['incomplete'], ['service-reliability'])
        self.assertEqual(report['counts']['missing_permission'], 1)
        self.assertEqual(report['counts']['not_checked'], 0)
        unrun = experience.first_check(selection)
        self.assertEqual(unrun['verified'], [])
        self.assertEqual(unrun['counts']['not_checked'], 3)

    def test_a_prepared_plan_is_stable_and_changed_inputs_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / 'state.db')
            store.path.chmod(0o600)
            configuration = root / 'configuration'
            configuration.mkdir(mode=0o700)
            setup = guided.GuidedSetup(store, configuration, 'trusted-runner')
            profile = experience.build_profile(answers())
            self.assertEqual(guided.digest(setup.preview(profile)), setup.prepare(
                profile, Actor('setup-proposer', 'proposer'))['plan_id'])
            preview = setup.preview(profile)
            plan_id = guided.digest(preview)
            prepared = setup.prepare(profile, Actor('setup-proposer', 'proposer'))
            self.assertEqual(setup.review(plan_id, Actor('setup-reader', 'reader'))['status'], 'pending')
            # A stored plan whose inputs no longer recompute to the same bytes is stale. It is
            # refused before any decision or runner request, and nothing is written.
            altered = json.loads(json.dumps(preview))
            altered['profile']['interval_seconds'] = 7200
            with store.transaction() as db:
                db.execute('UPDATE setup_plans SET payload=? WHERE id=?',
                           (guided.canonical(altered), plan_id))
            with self.assertRaisesRegex(StateError, 'Setup inputs changed'):
                setup.review(plan_id, Actor('setup-reader', 'reader'))
            self.assertEqual(prepared['status'], 'pending')
            self.assertEqual(list(configuration.iterdir()), [])

    def test_manual_recovery_and_demands_are_stated_for_the_operator(self):
        draft = experience.draft(answers(packages=['storage-backup']), CATALOG)
        self.assertEqual(draft['demands']['cadence_seconds'], 3600)
        self.assertEqual(draft['demands']['resources'], [HOST])
        self.assertEqual(draft['demands']['packages'][0]['id'], 'storage-backup')
        self.assertIn('Covers write latency', ' '.join(draft['limits']))
        text = ' '.join(draft['manual_recovery'])
        for expected in ('previous configuration', 'lo-guided-setup plan', 'decision', 'verify',
                         'interrupted', 'monitoring-only recovery'):
            self.assertIn(expected, text)
        self.assertNotIn('/run/secrets/model-reader', json.dumps(draft['diff']))


    def test_assistant_and_manual_sandbox_with_and_without_ai(self):
        from unittest.mock import patch
        import test_guided_setup as base
        from local_observe.observer.contract import Config
        from types import SimpleNamespace
        import local_observe

        peer = SimpleNamespace(catalog=lambda: CATALOG,
                               load=lambda doc: experience.load(doc, CATALOG)['packages'])
        case = base.GuidedTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        custom = case.root / 'custom.json'
        custom.write_text('{"custom":true}', encoding='utf-8')
        with patch.object(local_observe, 'investigations', peer, create=True):
            code, start = case.post(case.agent, 'guide', {'answers': {}})
            self.assertEqual(code, 200)
            self.assertEqual(len(start['guide']['packages']), 6)
            for name, model in [('monitor', None), ('analyst', MODEL)]:
                data = answers(name=name, model=model, packages=['storage-backup', 'service-reliability'])
                data['sources']['available'] = ['metric']
                code, response = case.post(case.agent, 'guide', {'answers': data})
                self.assertEqual(code, 200, response)
                draft = response['guide']
                self.assertEqual(draft['missing_permissions'], ['log'])
                self.assertEqual(draft['ready_packages'], ['service-reliability'])
                case.profile = draft['profile']
                plan = case.queue()
                key = plan['plan_id']
                self.assertEqual(key, draft['diff']['plan_id'])
                self.assertEqual(case.post(case.agent, 'apply', {'plan_id': key})[0], 400)
                self.assertEqual(case.post(case.runner, 'apply', {'plan_id': key})[0], 200)
                root = case.root / name
                config = Config.from_dict(json.loads((root / 'observer.json').read_text(encoding='utf-8')))
                self.assertEqual(config.max_model_calls, int(model is not None))
                profile = json.loads((root / 'profile.json').read_text(encoding='utf-8'))
                self.assertEqual(profile, case.profile)
                self.assertEqual(case.post(case.human, 'plan', {'profile': profile})[1]['plan_id'], key)
                self.assertEqual(case.post(case.human, 'verify', {'plan_id': key})[0], 200)
                self.assertEqual(case.post(case.agent, 'checks', {'plan_id': key})[1]['checks']['verified'], [])
                case.setup.check_reader = lambda plan_id: {'read-availability': 'passed'} if plan_id == key else {}
                self.assertEqual(case.post(case.human, 'checks', {'plan_id': key})[1]['checks']['verified'],
                                 ['service-reliability'])
                case.setup.check_reader = None
                self.assertEqual(case.post(case.agent, 'checks', {'plan_id': key, 'passed': True})[0], 400)
                self.assertEqual((root / 'ai-policy.json').exists(), model is not None)
                self.assertEqual(custom.read_text(encoding='utf-8'), '{"custom":true}')


if __name__ == '__main__':
    unittest.main()
