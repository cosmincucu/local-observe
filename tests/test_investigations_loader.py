"""The selection contract: six packages, a reversible load, and no private override.

Every case here is a load-time refusal: :func:`load` either returns detached definitions or raises one
:class:`InvestigationError` naming a payload-free code. The catalogue is asserted by shape as well as by
name — the six keys, every field, approved steps/detectors/views and resolvable proof references — so a
definition that drifts is a failing test rather than an investigation that answered nothing.
"""
from __future__ import annotations

import builtins
import unittest
from unittest import mock

from local_observe.investigations import definitions as catalog, detectors
from local_observe.investigations.loader import load
from local_observe.investigations import library
from local_observe.investigations.errors import InvestigationError
from local_observe.investigations.loader import SELECTION_KEYS

PACKAGES = ('storage-backup', 'service-reliability', 'network-equipment',
            'ai-infrastructure', 'agent-automation', 'software-security')


class CatalogTests(unittest.TestCase):
    def test_six_packages_in_catalogue_order(self):
        definitions = catalog()
        self.assertEqual(tuple(definitions), PACKAGES)
        self.assertEqual(len(definitions), 6)

    def test_every_definition_carries_the_contract_fields(self):
        for name, definition in catalog().items():
            with self.subTest(package=name):
                self.assertEqual(set(definition), library.DEFINITION_KEYS)
                self.assertIsInstance(definition['title'], str)
                self.assertTrue(definition['title'])
                self.assertIsInstance(definition['version'], int)
                self.assertGreaterEqual(definition['version'], 1)
                self.assertTrue(definition['requires'])
                self.assertTrue(definition['limits'])
                self.assertTrue(definition['cost'])
                self.assertTrue(definition['applicability'])
                self.assertTrue(definition['rollback'])
                self.assertTrue(definition['unanswered'])
                for step in definition['steps']:
                    self.assertIn(step, library.APPROVED_CAPABILITIES)
                for detector in definition['detectors']:
                    self.assertIn(detector, library.DETECTOR_IDS)
                for view in definition['views']:
                    self.assertIn(view, library.VIEW_IDS)

    def test_proof_references_resolve_inside_their_own_definition(self):
        for name, definition in catalog().items():
            with self.subTest(package=name):
                declared = {'step': definition['steps'], 'detector': definition['detectors'],
                            'view': definition['views']}
                for reference in definition['proof']:
                    kind, _, identifier = reference.partition(':')
                    self.assertIn(identifier, declared[kind])

    def test_requires_are_readable_by_a_declared_step(self):
        for name, definition in catalog().items():
            readable = {source for step in definition['steps']
                        for source in library.STEP_SOURCES[step]}
            with self.subTest(package=name):
                self.assertLessEqual(set(definition['requires']), readable)

    def test_catalogue_returns_fresh_copies(self):
        first = catalog()
        first['storage-backup']['title'] = 'mutated by a caller'
        first['storage-backup']['steps'].append('store.query-logs')
        self.assertNotEqual(catalog()['storage-backup'], first['storage-backup'])
        self.assertEqual(len(catalog()['storage-backup']['steps']), 6)

    def test_selection_reads_no_environment_or_file(self):
        """Selection is independent of private overrides: env vars and the filesystem are never read."""
        with mock.patch.dict('os.environ', {'LO_INVESTIGATIONS': 'everything',
                                            'LO_PACKAGES': 'storage-backup'}, clear=False):
            with mock.patch.object(builtins, 'open', side_effect=AssertionError('selection opened a file')):
                selected = load({'schema_version': 1, 'packages': ['software-security']})
        self.assertEqual(list(selected), ['software-security'])


class LoadTests(unittest.TestCase):
    def assert_refused(self, document, code):
        with self.assertRaises(InvestigationError) as caught:
            load(document)
        self.assertEqual(caught.exception.code, code)

    def test_one_package_loads(self):
        selected = load({'schema_version': 1, 'packages': ['storage-backup']})
        self.assertEqual(list(selected), ['storage-backup'])
        self.assertEqual(selected['storage-backup']['title'],
                         catalog()['storage-backup']['title'])

    def test_all_packages_load_in_catalogue_order(self):
        document = {'schema_version': 1, 'packages': list(reversed(PACKAGES))}
        self.assertEqual(tuple(load(document)), PACKAGES)

    def test_empty_list_disables_the_library(self):
        self.assertEqual(load({'schema_version': 1, 'packages': []}), {})

    def test_nested_array_is_refused(self):
        self.assert_refused({'schema_version': 1, 'packages': [['storage-backup']]},
                            'invalid_package_reference')

    def test_bare_string_is_not_a_package_list(self):
        self.assert_refused({'schema_version': 1, 'packages': 'storage-backup'}, 'invalid_package_list')

    def test_unknown_package_is_named(self):
        with self.assertRaises(InvestigationError) as caught:
            load({'schema_version': 1, 'packages': ['not-a-package']})
        self.assertEqual(caught.exception.code, 'unknown_package')
        self.assertEqual(caught.exception.detail, 'not-a-package')

    def test_duplicate_package_is_refused(self):
        self.assert_refused({'schema_version': 1, 'packages': ['storage-backup', 'storage-backup']},
                            'duplicate_package')

    def test_number_in_packages_is_refused(self):
        self.assert_refused({'schema_version': 1, 'packages': [1]}, 'invalid_package_reference')

    def test_missing_packages_field_is_named(self):
        self.assert_refused({'schema_version': 1}, 'missing_selection_field')

    def test_missing_version_is_named(self):
        self.assert_refused({'packages': []}, 'missing_selection_field')

    def test_unknown_selection_field_is_refused(self):
        self.assert_refused({'schema_version': 1, 'packages': [], 'environment': 'private'},
                            'unknown_selection_field')

    def test_every_other_version_is_refused(self):
        for version in (0, 2, '1', True, 1.0, None):
            with self.subTest(version=version):
                self.assert_refused({'schema_version': version, 'packages': []},
                                    'unsupported_selection_version')

    def test_non_mapping_document_is_refused(self):
        for document in (None, 'packages', ['storage-backup'], 1):
            with self.subTest(document=document):
                self.assert_refused(document, 'invalid_selection')

    def test_loaded_definition_cannot_be_mutated_into_the_next_load(self):
        selected = load({'schema_version': 1, 'packages': ['storage-backup']})
        selected['storage-backup']['detectors'].clear()
        self.assertEqual(len(load({'schema_version': 1, 'packages': ['storage-backup']})
                             ['storage-backup']['detectors']), 6)


class DefinitionRefusalTests(unittest.TestCase):
    """A definition that drifts is refused by :func:`catalog`, not silently accepted."""

    def assert_catalog_refused(self, definition, code):
        with mock.patch.dict(library.CATALOG, {'extra-package': definition}, clear=False):
            with self.assertRaises(InvestigationError) as caught:
                catalog()
        self.assertEqual(caught.exception.code, code)

    def valid_definition(self):
        return {
            'title': 'A bounded investigation',
            'requires': ['osv-advisories'],
            'limits': 'Only recorded evidence is read.',
            'cost': 'Two local reads.',
            'version': 1,
            'steps': ['osv.advisory'],
            'detectors': ['software.osv'],
            'applicability': 'A synthetic recording.',
            'views': ['decision'],
            'rollback': 'Remove the package from the selection.',
            'proof': ['step:osv.advisory', 'detector:software.osv'],
            'unanswered': ['anything this definition does not measure'],
        }

    def test_a_valid_definition_loads(self):
        with mock.patch.dict(library.CATALOG, {'extra-package': self.valid_definition()}, clear=False):
            self.assertIn('extra-package', catalog())

    def test_missing_field_is_named(self):
        definition = self.valid_definition()
        del definition['cost']
        self.assert_catalog_refused(definition, 'missing_definition_field')

    def test_unknown_field_is_refused(self):
        definition = self.valid_definition()
        definition['host'] = 'private-override'
        self.assert_catalog_refused(definition, 'unknown_definition_field')

    def test_unapproved_capability_is_refused(self):
        definition = self.valid_definition()
        definition['steps'] = ['shell.execute']
        self.assert_catalog_refused(definition, 'unapproved_capability')

    def test_unapproved_detector_is_refused(self):
        definition = self.valid_definition()
        definition['detectors'] = ['storage.guess']
        self.assert_catalog_refused(definition, 'unapproved_detector')

    def test_unapproved_view_is_refused(self):
        definition = self.valid_definition()
        definition['views'] = ['everything']
        self.assert_catalog_refused(definition, 'unapproved_view')

    def test_unreadable_source_is_refused(self):
        definition = self.valid_definition()
        definition['requires'] = ['osv-advisories', 'private-inventory']
        self.assert_catalog_refused(definition, 'unreadable_source')

    def test_proof_reference_outside_the_definition_is_refused(self):
        definition = self.valid_definition()
        definition['proof'] = ['detector:storage.trend-delta']
        self.assert_catalog_refused(definition, 'invalid_proof_reference')

    def test_proof_reference_shape_is_refused(self):
        for reference in ('software.osv', 'command:osv.advisory', 'step:', 'step:osv.advisory:extra'):
            with self.subTest(reference=reference):
                definition = self.valid_definition()
                definition['proof'] = [reference]
                self.assert_catalog_refused(definition, 'invalid_proof_reference')

    def test_fractional_version_is_refused(self):
        definition = self.valid_definition()
        definition['version'] = 1.5
        self.assert_catalog_refused(definition, 'invalid_version')

    def test_duplicate_detector_is_refused(self):
        definition = self.valid_definition()
        definition['detectors'] = ['software.osv', 'software.osv']
        self.assert_catalog_refused(definition, 'duplicate_detector')

    def test_the_approved_vocabularies_are_complete(self):
        self.assertEqual(set(library.STEP_SOURCES), set(library.APPROVED_CAPABILITIES))
        self.assertEqual(set(detectors.DETECTORS), set(library.DETECTOR_IDS))

    def test_selection_keys_are_exactly_version_and_packages(self):
        self.assertEqual(SELECTION_KEYS, {'schema_version', 'packages'})


if __name__ == '__main__':
    unittest.main()
