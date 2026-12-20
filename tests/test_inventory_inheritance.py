import copy
import math
import unittest

from local_observe.inventory.inheritance import resolve
from local_observe.inventory.validation import InvalidInventory, declared

HOST = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1'
PARENT = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2'
CHILD = 'cccccccc-cccc-4ccc-8ccc-ccccccccccc3'
PEER = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd4'
LEFT = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee5'
RIGHT = 'ffffffff-ffff-4fff-8fff-fffffffffff6'
BASE = '11111111-1111-4111-8111-111111111111'
OTHER = '22222222-2222-4222-8222-222222222222'


def host(resource_id=HOST, kind='host'):
    return {'id': resource_id, 'kind': kind, 'name': 'synthetic-host', 'aliases': [],
            'attributes': {}, 'relations': []}


def group(resource_id, name, targets=()):
    return {'id': resource_id, 'kind': 'group', 'name': name, 'aliases': [], 'attributes': {},
            'relations': [{'type': 'aggregates', 'target': target} for target in targets]}


def overlay(name, priority=50, profiles=None, properties=None):
    return {'name': name, 'priority': priority,
            'profiles': list(profiles or ()),
            'properties': copy.deepcopy(properties) if properties is not None else {}}


def profile(properties, kinds=('host',)):
    return {'version': 1, 'eligibility': {'kinds': list(kinds)}, 'properties': properties}


SAMPLE = profile({'probe': {'interval': 300, 'enabled': True}})


def document(records, profiles=None, groups=None, resource_overlays=None):
    return {
        'schema_version': 1,
        'resources': list(records),
        'monitoring': {
            'schema_version': 1,
            'profiles': {'sample': copy.deepcopy(SAMPLE)} if profiles is None else profiles,
            'groups': dict(groups or {}),
            'resources': dict(resource_overlays or {}),
        },
    }


def chain(properties_by_group, profiles_by_group=None):
    """Host aggregated by CHILD, CHILD aggregated by PARENT."""
    records = [host(), group(CHILD, 'child', [HOST]), group(PARENT, 'parent', [CHILD])]
    groups = {
        PARENT: overlay('parent', 50, (profiles_by_group or {}).get(PARENT),
                        properties_by_group.get(PARENT)),
        CHILD: overlay('child', 50, (profiles_by_group or {}).get(CHILD),
                       properties_by_group.get(CHILD)),
    }
    return document(records, groups=groups)


class ResolveTests(unittest.TestCase):
    def resolved(self, doc, resource_id=HOST):
        return resolve(doc, resource_id)

    def test_omitted_fields_and_profile_only_resource(self):
        doc = chain({}, {PARENT: ['sample']})
        del doc['monitoring']['groups'][PARENT]['properties']
        del doc['monitoring']['groups'][CHILD]['profiles']
        self.assertEqual(resolve(doc, HOST), SAMPLE['properties'])
        doc['monitoring']['groups'][PARENT].pop('profiles')
        doc['monitoring']['resources'][HOST] = {'profiles': ['sample']}
        self.assertEqual(resolve(doc, HOST), SAMPLE['properties'])

    def test_profile_default_applies_through_an_ancestor_group(self):
        doc = document([host(), group(PARENT, 'parent', [HOST])],
                       groups={PARENT: overlay('parent', profiles=['sample'])})
        self.assertEqual(self.resolved(doc), {'probe': {'enabled': True, 'interval': 300}})

    def test_explicit_group_field_overrides_profile_default_per_field(self):
        doc = document([host(), group(PARENT, 'parent', [HOST])],
                       groups={PARENT: overlay('parent', profiles=['sample'],
                                               properties={'probe': {'interval': 450}})})
        self.assertEqual(self.resolved(doc), {'probe': {'enabled': True, 'interval': 450}})

    def test_descendant_beats_ancestor_regardless_of_priority(self):
        doc = chain({
            PARENT: {'probe': {'interval': 450}},
            CHILD: {'probe': {'interval': 600}},
        })
        doc['monitoring']['groups'][PARENT]['priority'] = 100
        doc['monitoring']['groups'][CHILD]['priority'] = 10
        self.assertEqual(self.resolved(doc)['probe']['interval'], 600)

    def test_unrelated_higher_priority_peer_wins(self):
        records = [host(), group(CHILD, 'child', [HOST]), group(PARENT, 'parent', [CHILD]),
                   group(PEER, 'peer', [HOST])]
        doc = document(records, groups={
            PARENT: overlay('parent', 50, properties={'probe': {'interval': 450}}),
            CHILD: overlay('child', 10, properties={'probe': {'interval': 600}}),
            PEER: overlay('peer', 90, properties={'probe': {'interval': 900}}),
        })
        self.assertEqual(self.resolved(doc)['probe']['interval'], 900)

    def test_explicit_resource_field_resolves_a_tied_peer_disagreement(self):
        records = [host(), group(CHILD, 'child', [HOST]), group(PEER, 'peer', [HOST])]
        doc = document(records, groups={
            CHILD: overlay('child', 50, properties={'probe': {'interval': 600}}),
            PEER: overlay('peer', 50, properties={'probe': {'interval': 900}}),
        }, resource_overlays={HOST: {'properties': {'probe': {'interval': 1200}}}})
        self.assertEqual(self.resolved(doc)['probe']['interval'], 1200)

    def test_tied_unrelated_groups_disagreeing_are_refused(self):
        records = [host(), group(CHILD, 'child', [HOST]), group(PEER, 'peer', [HOST])]
        doc = document(records, groups={
            CHILD: overlay('child', 50, properties={'probe': {'interval': 600}}),
            PEER: overlay('peer', 50, properties={'probe': {'interval': 900}}),
        })
        with self.assertRaises(InvalidInventory) as caught:
            self.resolved(doc)
        message = str(caught.exception)
        self.assertIn('probe/interval', message)
        self.assertNotIn('600', message)
        self.assertNotIn('900', message)

    def test_tied_unrelated_groups_with_equal_values_merge(self):
        records = [host(), group(CHILD, 'child', [HOST]), group(PEER, 'peer', [HOST])]
        doc = document(records, groups={
            CHILD: overlay('child', 50, properties={'probe': {'interval': 600}}),
            PEER: overlay('peer', 50, properties={'probe': {'interval': 600, 'enabled': False}}),
        })
        self.assertEqual(self.resolved(doc), {'probe': {'enabled': False, 'interval': 600}})

    def test_boolean_and_number_are_not_merged(self):
        records = [host(), group(CHILD, 'child', [HOST]), group(PEER, 'peer', [HOST])]
        doc = document(records, groups={
            CHILD: overlay('child', 50, properties={'probe': {'enabled': True}}),
            PEER: overlay('peer', 50, properties={'probe': {'enabled': 1}}),
        })
        with self.assertRaises(InvalidInventory):
            self.resolved(doc)

    def test_integer_and_float_with_the_same_value_merge(self):
        records = [host(), group(CHILD, 'child', [HOST]), group(PEER, 'peer', [HOST])]
        doc = document(records, groups={
            CHILD: overlay('child', 50, properties={'probe': {'interval': 600}}),
            PEER: overlay('peer', 50, properties={'probe': {'interval': 600.0}}),
        })
        self.assertEqual(self.resolved(doc)['probe']['interval'], 600)

    def test_diamond_is_deterministic_and_a_group_contributes_once(self):
        records = [host(), group(LEFT, 'left', [HOST]), group(RIGHT, 'right', [HOST]),
                   group(BASE, 'base', [LEFT, RIGHT])]
        groups = {
            BASE: overlay('base', 100, ['sample'], {'probe': {'interval': 450}}),
            LEFT: overlay('left', 50, properties={'probe': {'interval': 600}}),
            RIGHT: overlay('right', 50, properties={'probe': {'interval': 600}}),
        }
        doc = document(records, groups=groups)
        expected = {'probe': {'enabled': True, 'interval': 600}}
        self.assertEqual(self.resolved(doc), expected)

        reversed_doc = document(list(reversed(records)), groups=dict(reversed(list(groups.items()))))
        reversed_doc['resources'][-1]['relations'].reverse()
        self.assertEqual(self.resolved(reversed_doc), expected)

    def test_diamond_with_unrelated_disagreement_is_refused(self):
        records = [host(), group(LEFT, 'left', [HOST]), group(RIGHT, 'right', [HOST]),
                   group(BASE, 'base', [LEFT, RIGHT])]
        doc = document(records, groups={
            BASE: overlay('base', 100, ['sample'], {'probe': {'interval': 450}}),
            LEFT: overlay('left', 50, properties={'probe': {'interval': 600}}),
            RIGHT: overlay('right', 50, properties={'probe': {'interval': 500}}),
        })
        with self.assertRaises(InvalidInventory):
            self.resolved(doc)

    def test_rename_and_reorder_do_not_change_the_answer(self):
        records = [host(), group(CHILD, 'child', [HOST]), group(PARENT, 'parent', [CHILD])]
        groups = {
            PARENT: overlay('parent', 50, properties={'probe': {'interval': 450}}),
            CHILD: overlay('child', 50, properties={'probe': {'interval': 600}}),
        }
        before = self.resolved(document(records, groups=groups))
        records[1]['name'] = 'renamed-child'
        records[2]['name'] = 'renamed-parent'
        groups[PARENT]['name'] = 'renamed-parent'
        groups[CHILD]['name'] = 'renamed-child'
        after = self.resolved(document(list(reversed(records)), groups=groups))
        self.assertEqual(before, after)
        self.assertEqual(after['probe']['interval'], 600)

    def test_a_group_target_resolves_from_its_aggregators(self):
        doc = document([host(), group(CHILD, 'child', [HOST]), group(PARENT, 'parent', [CHILD])],
                       groups={PARENT: overlay('parent', profiles=['sample'],
                                               properties={'probe': {'interval': 450}}),
                               CHILD: overlay('child')})
        self.assertEqual(self.resolved(doc, CHILD), {'probe': {'interval': 450}})
        group_profile = profile({'probe': {'enabled': True}}, kinds=('group',))
        doc['monitoring']['profiles']['sample'] = group_profile
        self.assertEqual(self.resolved(doc, CHILD),
                         {'probe': {'enabled': True, 'interval': 450}})

    def test_descendant_profile_default_beats_ancestor_profile_default(self):
        profiles = {
            'sample': profile({'probe': {'interval': 300}}),
            'child': profile({'probe': {'interval': 500}}),
        }
        doc = chain({}, profiles_by_group={PARENT: ['sample'], CHILD: ['child']})
        doc['monitoring']['profiles'] = profiles
        self.assertEqual(self.resolved(doc), {'probe': {'interval': 500}})

    def test_resource_bound_profile_default_overrides_group_profile_default(self):
        profiles = {
            'sample': profile({'probe': {'interval': 300}}),
            'local': profile({'probe': {'interval': 400}}),
        }
        doc = document([host(), group(PARENT, 'parent', [HOST])], profiles=profiles,
                       groups={PARENT: overlay('parent', profiles=['sample'])},
                       resource_overlays={HOST: {'profiles': ['local'], 'properties': {}}})
        self.assertEqual(self.resolved(doc)['probe']['interval'], 400)

    def test_explicit_group_field_beats_a_resource_bound_profile_default(self):
        profiles = {
            'sample': profile({'probe': {'interval': 300}}),
            'local': profile({'probe': {'interval': 400}}),
        }
        doc = document([host(), group(PARENT, 'parent', [HOST])], profiles=profiles,
                       groups={PARENT: overlay('parent', profiles=['sample'],
                                               properties={'probe': {'interval': 450}})},
                       resource_overlays={HOST: {'profiles': ['local'], 'properties': {}}})
        self.assertEqual(self.resolved(doc)['probe']['interval'], 450)

    def test_resource_bound_profile_eligibility_is_checked(self):
        profiles = {
            'sample': profile({'probe': {'interval': 300}}),
            'local': profile({'probe': {'interval': 400}}, kinds=('device',)),
        }
        doc = document([host(), group(PARENT, 'parent', [HOST])], profiles=profiles,
                       groups={PARENT: overlay('parent', profiles=['sample'])},
                       resource_overlays={HOST: {'profiles': ['local'], 'properties': {}}})
        self.assertEqual(self.resolved(doc)['probe']['interval'], 300)

    def test_conflicting_resource_bound_profiles_are_refused(self):
        profiles = {
            'first': profile({'probe': {'interval': 400}}),
            'second': profile({'probe': {'interval': 500}}),
        }
        doc = document([host()], profiles=profiles,
                       resource_overlays={HOST: {'profiles': ['first', 'second'],
                                                 'properties': {}}})
        with self.assertRaises(InvalidInventory):
            self.resolved(doc)
        doc['monitoring']['resources'][HOST]['properties'] = {'probe': {'interval': 1200}}
        self.assertEqual(self.resolved(doc)['probe']['interval'], 1200)

    def test_dangling_resource_profile_reference_is_refused(self):
        doc = document([host()], resource_overlays={HOST: {'profiles': ['missing'],
                                                          'properties': {}}})
        with self.assertRaises(InvalidInventory):
            self.resolved(doc)

    def test_result_is_a_fresh_mapping_and_input_is_unchanged(self):
        doc = chain({PARENT: {'probe': {'interval': 450}}})
        original = copy.deepcopy(doc)
        first = self.resolved(doc)
        first['probe']['interval'] = 0
        self.assertEqual(doc, original)
        self.assertEqual(self.resolved(doc), {'probe': {'interval': 450}})

    def test_declared_api_is_unchanged(self):
        plain = {'schema_version': 1, 'resources': [host()]}
        self.assertIs(declared(plain), plain)


class RefusalTests(unittest.TestCase):
    def refused(self, doc, resource_id=HOST):
        with self.assertRaises(InvalidInventory) as caught:
            resolve(doc, resource_id)
        return str(caught.exception)

    def base_document(self):
        return document([host(), group(PARENT, 'parent', [HOST])],
                        groups={PARENT: overlay('parent', profiles=['sample'])})

    def test_unknown_resource_uuid_is_refused(self):
        self.refused(document([host()]), OTHER)

    def test_duplicate_resource_uuid_is_refused(self):
        self.refused(document([host(), host()]))

    def test_cycle_is_refused(self):
        records = [host(), group(PARENT, 'parent', [CHILD]), group(CHILD, 'child', [PARENT])]
        doc = document(records, groups={PARENT: overlay('parent'), CHILD: overlay('child')})
        self.assertIn('cyclic', self.refused(doc))

    def test_self_cycle_is_refused(self):
        records = [host(), group(PARENT, 'parent', [PARENT])]
        self.refused(document(records, groups={PARENT: overlay('parent')}))

    def test_dangling_relation_target_is_refused(self):
        records = [host(), group(PARENT, 'parent', [OTHER])]
        self.refused(document(records, groups={PARENT: overlay('parent')}))

    def test_dangling_profile_reference_is_refused(self):
        records = [host(), group(PARENT, 'parent', [HOST])]
        self.refused(document(records, groups={PARENT: overlay('parent', profiles=['missing'])}))

    def test_group_without_monitoring_entry_is_refused(self):
        records = [host(), group(PARENT, 'parent', [HOST])]
        self.refused(document(records, groups={}))

    def test_monitoring_group_without_group_resource_is_refused(self):
        self.refused(document([host()], groups={PARENT: overlay('parent')}))

    def test_resource_overlay_naming_a_group_is_refused(self):
        doc = document([host(), group(PARENT, 'parent', [HOST])],
                       groups={PARENT: overlay('parent')},
                       resource_overlays={PARENT: {'properties': {'probe': {'interval': 600}}}})
        self.refused(doc)

    def test_resource_overlay_naming_an_unknown_uuid_is_refused(self):
        self.refused(document([host()], resource_overlays={OTHER: {'properties': {}}}))

    def test_malformed_documents_are_refused(self):
        mutations = {
            'top-level schema version': lambda doc: doc.update(schema_version=2),
            'monitoring schema version': lambda doc: doc['monitoring'].update(schema_version=2),
            'group alias': lambda doc: doc['resources'][1]['aliases'].append(
                {'type': 'hostname', 'value': 'synthetic.example.test'}),
            'group attribute': lambda doc: doc['resources'][1]['attributes'].update(environment='demo'),
            'relation type': lambda doc: doc['resources'][1]['relations'][0].update(type='contains'),
            'missing priority': lambda doc: doc['monitoring']['groups'][PARENT].pop('priority'),
            'extra monitoring key': lambda doc: doc['monitoring'].update(policy={}),
            'missing profiles map': lambda doc: doc['monitoring'].pop('profiles'),
            'missing groups map': lambda doc: doc['monitoring'].pop('groups'),
            'missing resources map': lambda doc: doc['monitoring'].pop('resources'),
            'empty resource overlay': lambda doc: doc['monitoring'][
                'resources'].update({HOST: {}}),
            'extra resource key': lambda doc: doc['resources'][0].update(monitoring='group'),
            'three-level properties': lambda doc: doc['monitoring']['profiles']['sample'].update(
                properties={'probe': {'nested': {'interval': 300}}}),
            'non-scalar field': lambda doc: doc['monitoring']['profiles']['sample'].update(
                properties={'probe': {'interval': [300]}}),
            'missing monitoring': lambda doc: doc.pop('monitoring'),
            'missing eligibility': lambda doc: doc['monitoring']['profiles']['sample'].pop('eligibility'),
            'ordinary relation to a group': lambda doc: doc['resources'][0]['relations'].append(
                {'type': 'member-of', 'target': PARENT}),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                doc = self.base_document()
                mutate(doc)
                self.refused(doc)

    def test_credential_like_property_names_are_refused_without_echoing_values(self):
        documents = {
            'profile property': lambda doc: doc['monitoring']['profiles']['sample'].update(
                properties={'api_token': {'enabled': True}}),
            'group property field': lambda doc: doc['monitoring']['groups'][PARENT].update(
                properties={'probe': {'password': 'example-value'}}),
            'resource property field': lambda doc: doc['monitoring'].update(
                resources={HOST: {'properties': {'probe': {'password': 'example-value'}}}}),
        }
        for label, mutate in documents.items():
            with self.subTest(label=label):
                doc = self.base_document()
                mutate(doc)
                message = self.refused(doc)
                self.assertIn('credential-like', message)
                self.assertNotIn('example-value', message)

    def test_credential_like_attributes_still_go_through_declared(self):
        doc = self.base_document()
        doc['resources'][0]['attributes'] = {'api_key': 'example-value'}
        message = self.refused(doc)
        self.assertNotIn('example-value', message)

    def test_non_finite_property_values_are_refused(self):
        for value in (math.inf, math.nan):
            with self.subTest(value=value):
                doc = document([host()],
                               resource_overlays={HOST: {'properties': {'probe': {'interval': value}}}})
                self.refused(doc)

    def test_eligibility_limits_profile_defaults(self):
        doc = document([host(), group(PARENT, 'parent', [HOST])],
                       profiles={'sample': profile({'probe': {'interval': 300}}, kinds=('device',))},
                       groups={PARENT: overlay('parent', profiles=['sample'])})
        self.assertEqual(resolve(doc, HOST), {})

    def test_conflicting_profiles_in_one_group_are_refused(self):
        profiles = {
            'sample': profile({'probe': {'interval': 300}}),
            'other': profile({'probe': {'interval': 500}}),
        }
        doc = document([host(), group(PARENT, 'parent', [HOST])], profiles=profiles,
                       groups={PARENT: overlay('parent', profiles=['sample', 'other'])})
        self.assertIn('ambiguous', self.refused(doc))

    def test_conflicting_profiles_are_tolerated_when_a_higher_tier_supplies_the_field(self):
        profiles = {
            'sample': profile({'probe': {'interval': 300}}),
            'other': profile({'probe': {'interval': 500}}),
        }
        doc = document([host(), group(PARENT, 'parent', [HOST])], profiles=profiles,
                       groups={PARENT: overlay('parent', profiles=['sample', 'other'])},
                       resource_overlays={HOST: {'properties': {'probe': {'interval': 1200}}}})
        self.assertEqual(resolve(doc, HOST)['probe']['interval'], 1200)


if __name__ == '__main__':
    unittest.main()
