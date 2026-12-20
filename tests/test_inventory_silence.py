import copy
import json
import unittest

from local_observe.inventory.silence import MAX_MISSING_FOR_SECONDS, preview
from local_observe.inventory.validation import InvalidInventory

HOST = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1'
SECOND = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2'
PARENT = 'cccccccc-cccc-4ccc-8ccc-ccccccccccc3'
CHILD = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd4'
PEER = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee5'
OTHER = 'ffffffff-ffff-4fff-8fff-fffffffffff6'
METRIC = 'system.cpu.load_average.1m'
LABEL_VALUE = 'sample.example:9100'


def host(resource_id=HOST, name='sample-host', kind='host', aliases=('sample-host.example',)):
    return {'id': resource_id, 'kind': kind, 'name': name,
            'aliases': [{'type': 'hostname', 'value': value} for value in aliases],
            'attributes': {}, 'relations': []}


def group(resource_id, name, targets=()):
    return {'id': resource_id, 'kind': 'group', 'name': name, 'aliases': [], 'attributes': {},
            'relations': [{'type': 'aggregates', 'target': target} for target in targets]}


def silence(**fields):
    """A synthetic alerting rule, overridable field by field."""
    settings = {'verdict': 'alert', 'rule': 'sample silent', 'identify_by': 'resource_id',
                'metric': 'system.cpu.load_average.1m', 'severity': 'warning', 'lane': 'page',
                'missing_for_seconds': 300}
    settings.update(fields)
    return {'silence_alert': settings}


def overlay(name, priority=50, profiles=None, properties=None):
    return {'name': name, 'priority': priority, 'profiles': list(profiles or ()),
            'properties': copy.deepcopy(properties) if properties is not None else {}}


def document(records, profile_settings=None, groups=None, resource_overlays=None):
    return {
        'schema_version': 1,
        'resources': list(records),
        'monitoring': {
            'schema_version': 1,
            'profiles': {'sample': {
                'version': 1, 'eligibility': {'kinds': ['host']},
                'properties': copy.deepcopy(
                    silence() if profile_settings is None else profile_settings)}},
            'groups': dict(groups or {}),
            'resources': dict(resource_overlays or {}),
        },
    }


def nested(record=None, parent=None, child=None, profile_settings=None):
    """Host aggregated by CHILD, which PARENT aggregates; the profile supplies the deadline."""
    records = [record or host(), group(CHILD, 'child', [HOST]), group(PARENT, 'parent', [CHILD])]
    groups = {PARENT: overlay('parent', 50, ('sample',), parent),
              CHILD: overlay('child', 50, (), child)}
    return document(records, profile_settings, groups)


def alternative(**fields):
    """An alert identified by the synthetic metric label ``instance``."""
    settings = {'identify_by': 'instance', 'value': LABEL_VALUE}
    settings.update(fields)
    return silence(**settings)


def labelled(document, resource_id=HOST, **fields):
    """Declare the alternative label and value in the host's own resource overlay."""
    document['monitoring']['resources'][resource_id] = {'properties': alternative(**fields)}
    return document


def evidence(metric=METRIC, identify_by='instance', value=LABEL_VALUE):
    return {'metric': metric, 'identify_by': identify_by, 'value': value}


def two_hosts(second_overlay=None):
    records = [host(), host(SECOND, name='second-host', aliases=('second-host.example',)),
               group(CHILD, 'child', [HOST, SECOND]), group(PARENT, 'parent', [CHILD])]
    groups = {PARENT: overlay('parent', 50, ('sample',)), CHILD: overlay('child', 50, ())}
    return document(records, groups=groups, resource_overlays=second_overlay)


class PreviewTests(unittest.TestCase):
    def report(self, document, stamps=None):
        return preview(document, {'sample-host.example': HOST} if stamps is None else stamps)

    def test_profile_settings_resolve_to_an_alerting_row(self):
        self.assertEqual(self.report(nested()), {
            'resources': [{
                'id': HOST, 'name': 'sample-host', 'verdict': 'alerting', 'rule': 'sample silent',
                'deadline': {'identify_by': 'resource_id',
                             'metric': 'system.cpu.load_average.1m', 'severity': 'warning',
                             'lane': 'page', 'missing_for_seconds': 300}}],
            'rules': [{
                'rule': 'sample silent',
                'settings': {'identify_by': 'resource_id',
                             'metric': 'system.cpu.load_average.1m', 'severity': 'warning',
                             'lane': 'page', 'missing_for_seconds': 300},
                'resources': [HOST]}],
        })

    def test_nested_child_deadline_beats_the_parent_deadline(self):
        doc = nested(parent=silence(missing_for_seconds=450),
                     child=silence(missing_for_seconds=600))
        self.assertEqual(self.report(doc)['resources'][0]['deadline']['missing_for_seconds'], 600)

    def test_renamed_host_keeps_its_uuid_and_deadline(self):
        doc = nested(parent=silence(missing_for_seconds=450),
                     child=silence(missing_for_seconds=600),
                     record=host(name='renamed-host', aliases=('renamed-host.example',)))
        row = preview(doc, {'renamed-host.example': HOST})['resources'][0]
        self.assertEqual((row['id'], row['name']), (HOST, 'renamed-host'))
        self.assertEqual(row['deadline']['missing_for_seconds'], 600)

    def test_unrelated_higher_priority_peer_wins(self):
        doc = nested(child=silence(missing_for_seconds=600))
        doc['resources'].append(group(PEER, 'peer', [HOST]))
        doc['monitoring']['groups'][PEER] = overlay('peer', 100, (),
                                                    silence(missing_for_seconds=900))
        self.assertEqual(self.report(doc)['resources'][0]['deadline']['missing_for_seconds'], 900)

    def test_explicit_resource_deadline_wins(self):
        doc = nested(child=silence(missing_for_seconds=600))
        doc['monitoring']['resources'][HOST] = {'properties':
                                                silence(missing_for_seconds=1200)}
        self.assertEqual(self.report(doc)['resources'][0]['deadline']['missing_for_seconds'], 1200)

    def test_tied_unrelated_peers_disagreeing_are_refused(self):
        doc = nested(child=silence(missing_for_seconds=600))
        doc['resources'].append(group(PEER, 'peer', [HOST]))
        doc['monitoring']['groups'][PEER] = overlay('peer', 50, (),
                                                    silence(missing_for_seconds=900))
        with self.assertRaises(InvalidInventory):
            self.report(doc)

    def test_off_verdict_is_non_alerting_with_reason_and_no_deadline(self):
        off = {'silence_alert': {'verdict': 'off', 'reason': 'scheduled test outage',
                                 'category': 'owner-choice'}}
        report = self.report(nested(child=off))
        self.assertEqual(report['resources'], [{
            'id': HOST, 'name': 'sample-host', 'verdict': 'not-alerting',
            'reason': 'scheduled test outage',
            'category': 'owner-choice'}])
        self.assertNotIn('deadline', report['resources'][0])
        self.assertEqual(report['rules'], [])

    def test_off_verdict_needs_a_reason_and_a_category(self):
        for name in ('reason', 'category'):
            settings = {'verdict': 'off', 'reason': 'scheduled test outage',
                        'category': 'owner-choice'}
            del settings[name]
            with self.subTest(name=name), self.assertRaises(InvalidInventory):
                self.report(nested(child={'silence_alert': settings}))

    def test_missing_verdict_is_refused(self):
        settings = silence()
        del settings['silence_alert']['verdict']
        with self.assertRaises(InvalidInventory):
            self.report(nested(profile_settings=settings))

    def test_alerting_verdict_must_not_declare_a_reason_or_category(self):
        with self.assertRaises(InvalidInventory):
            self.report(nested(child=silence(reason='scheduled test outage')))

    def test_an_alternative_label_alone_is_insufficient(self):
        with self.assertRaises(InvalidInventory):
            self.report(nested(child=silence(identify_by='hostname')))
        off = {'silence_alert': {'verdict': 'off', 'reason': 'r', 'category': 'c',
                                 'identify_by': 'hostname'}}
        with self.assertRaises(InvalidInventory):
            self.report(nested(child=off))

    def test_blank_texts_are_refused(self):
        for name in ('rule', 'metric', 'severity', 'lane'):
            with self.subTest(name=name), self.assertRaises(InvalidInventory):
                self.report(nested(child=silence(**{name: '   '})))
        off = {'silence_alert': {'verdict': 'off', 'reason': ' ',
                                 'category': 'owner-choice'}}
        with self.assertRaises(InvalidInventory):
            self.report(nested(child=off))

    def test_deadlines_must_be_positive_bounded_integers(self):
        for value in (0, -1, MAX_MISSING_FOR_SECONDS + 1, 300.0, True, '300', None):
            with self.subTest(value=value), self.assertRaises(InvalidInventory):
                self.report(nested(child=silence(missing_for_seconds=value)))
        doc = nested(child=silence(missing_for_seconds=MAX_MISSING_FOR_SECONDS))
        self.assertEqual(self.report(doc)['resources'][0]['deadline']['missing_for_seconds'],
                         MAX_MISSING_FOR_SECONDS)

    def test_unknown_silence_field_is_refused_without_echoing_it(self):
        sentinel = 'synthetic-pager-target'
        settings = {'verdict': 'off', 'reason': 'scheduled test outage',
                    'category': 'owner-choice', 'notify_to': sentinel}
        with self.assertRaises(InvalidInventory) as caught:
            self.report(nested(child={'silence_alert': settings}))
        self.assertNotIn(sentinel, str(caught.exception))
        self.assertNotIn('notify_to', str(caught.exception))

    def test_unsupported_ordinary_kind_is_refused(self):
        with self.assertRaises(InvalidInventory) as caught:
            self.report(nested(record=host(kind='device')))
        self.assertIn('host', str(caught.exception))

    def test_missing_stamp_is_refused(self):
        with self.assertRaises(InvalidInventory):
            preview(nested(), {})

    def test_host_without_a_hostname_alias_is_refused(self):
        with self.assertRaises(InvalidInventory):
            preview(nested(record=host(aliases=())), {})

    def test_stamp_for_another_declared_host_is_refused(self):
        doc = two_hosts()
        with self.assertRaises(InvalidInventory):
            preview(doc, {'sample-host.example': SECOND, 'second-host.example': HOST})

    def test_stamp_for_an_undeclared_resource_is_refused(self):
        with self.assertRaises(InvalidInventory):
            preview(nested(), {'sample-host.example': OTHER})

    def test_stamp_for_an_undeclared_alias_is_refused(self):
        stamps = {'sample-host.example': HOST, 'other-host.example': HOST}
        with self.assertRaises(InvalidInventory):
            preview(nested(), stamps)

    def test_stamps_must_be_a_mapping_of_text_to_text(self):
        for stamps in ([], {'sample-host.example': 7}, {7: HOST}, {'': HOST}):
            with self.subTest(stamps=stamps), self.assertRaises(InvalidInventory):
                preview(nested(), stamps)

    def test_rules_group_by_name_with_sorted_ids(self):
        doc = two_hosts()
        report = preview(doc, {'sample-host.example': HOST,
                               'second-host.example': SECOND})
        self.assertEqual([row['id'] for row in report['resources']], [HOST, SECOND])
        self.assertEqual(len(report['rules']), 1)
        self.assertEqual(report['rules'][0]['resources'], [HOST, SECOND])
        self.assertEqual({row['id']: row['deadline']['missing_for_seconds']
                          for row in report['resources']}, {HOST: 300, SECOND: 300})

    def test_rule_members_need_distinct_names(self):
        doc = two_hosts()
        doc['resources'][1]['name'] = doc['resources'][0]['name']
        with self.assertRaisesRegex(InvalidInventory, 'duplicate host name'):
            preview(doc, {'sample-host.example': HOST, 'second-host.example': SECOND})

    def test_short_opt_out_reason_is_refused(self):
        off = {'silence_alert': {'verdict': 'off', 'category': 'maintenance', 'reason': 'n/a'}}
        with self.assertRaisesRegex(InvalidInventory, 'reason'):
            preview(nested(profile_settings=off), {})

    def test_same_rule_with_two_deadlines_is_refused(self):
        doc = two_hosts({SECOND: {'properties': silence(missing_for_seconds=900)}})
        with self.assertRaisesRegex(InvalidInventory, 'inconsistent'):
            preview(doc, {'sample-host.example': HOST, 'second-host.example': SECOND})

    def test_off_does_not_require_a_rule_or_collector_stamp(self):
        off = {'silence_alert': {'verdict': 'off', 'category': 'maintenance', 'reason': 'planned outage'}}
        result = preview(nested(profile_settings=off), {})
        self.assertEqual(result['resources'][0]['verdict'], 'not-alerting')
        self.assertEqual(result['rules'], [])

    def test_inconsistent_settings_for_one_rule_name_are_refused(self):
        doc = two_hosts({SECOND: {'properties': silence(metric='system.memory.usage')}})
        with self.assertRaises(InvalidInventory):
            preview(doc, {'sample-host.example': HOST, 'second-host.example': SECOND})

    def test_a_non_alerting_host_stays_out_of_the_alerting_rule(self):
        off = {'silence_alert': {'verdict': 'off', 'reason': 'scheduled test outage',
                                 'category': 'owner-choice'}}
        doc = two_hosts({SECOND: {'properties': off}})
        report = preview(doc, {'sample-host.example': HOST,
                               'second-host.example': SECOND})
        self.assertEqual([row['verdict'] for row in report['resources']],
                         ['alerting', 'not-alerting'])
        self.assertEqual(report['rules'][0]['resources'], [HOST])

    def test_preview_is_deterministic_and_leaves_the_document_unchanged(self):
        doc = nested(child=silence(missing_for_seconds=600))
        before = copy.deepcopy(doc)
        first = preview(doc, {'sample-host.example': HOST})
        self.assertEqual(doc, before)
        self.assertEqual(json.loads(json.dumps(first)), first)
        first['resources'][0]['deadline']['missing_for_seconds'] = 1
        self.assertEqual(doc, before)
        shuffled = copy.deepcopy(doc)
        shuffled['resources'].reverse()
        self.assertEqual(preview(shuffled, {'sample-host.example': HOST}),
                         preview(doc, {'sample-host.example': HOST}))

    def test_no_delivery_targets_are_reported(self):
        report = self.report(nested())
        self.assertEqual(set(report), {'resources', 'rules'})
        self.assertEqual(set(report['resources'][0]),
                         {'id', 'name', 'verdict', 'rule', 'deadline'})
        self.assertEqual(set(report['resources'][0]['deadline']),
                         {'identify_by', 'metric', 'severity', 'lane',
                          'missing_for_seconds'})
        self.assertEqual(set(report['rules'][0]), {'rule', 'settings', 'resources'})
        self.assertEqual(set(report['rules'][0]['settings']),
                         {'identify_by', 'metric', 'severity', 'lane', 'missing_for_seconds'})
        for word in ('notify', 'target', 'recipient', 'channel'):
            self.assertNotIn(word, json.dumps(report))


class AlternativeLabelTests(unittest.TestCase):
    """A metric label replaces the UUID identity only against independent evidence."""

    def report(self, document, label_evidence, stamps=None):
        return preview(document,
                       {} if stamps is None else stamps, label_evidence=label_evidence)

    def test_matching_evidence_passes_without_a_stamp(self):
        row = self.report(labelled(nested()), {HOST: evidence()})['resources'][0]
        self.assertEqual((row['id'], row['verdict'], row['value']),
                         (HOST, 'alerting', LABEL_VALUE))
        self.assertEqual(row['deadline']['identify_by'], 'instance')
        self.assertEqual(row['deadline']['metric'], METRIC)

    def test_direct_label_alert_supersedes_a_group_opt_out_only_when_complete(self):
        off = {'silence_alert': {'verdict': 'off', 'reason': 'No standard collector',
                                 'category': 'maintenance'}}
        doc = nested(child=off)
        direct = silence(identify_by='instance', value=LABEL_VALUE)
        doc['monitoring']['resources'][HOST] = {'properties': direct}
        original = copy.deepcopy(doc)
        row, = self.report(doc, {HOST: evidence()})['resources']
        self.assertEqual(row['verdict'], 'alerting')
        self.assertNotIn('reason', row)
        self.assertNotIn('category', row)
        self.assertEqual(doc, original)
        with self.assertRaises(InvalidInventory):
            self.report(doc, {})
        for key in ('reason', 'category'):
            direct['silence_alert'][key] = off['silence_alert'][key]
            with self.assertRaises(InvalidInventory):
                self.report(doc, {HOST: evidence()})
            del direct['silence_alert'][key]
        del direct['silence_alert']['metric']
        with self.assertRaises(InvalidInventory):
            self.report(doc, {HOST: evidence()})

    def test_rule_keeps_uuid_resources_and_alternative_values(self):
        report = self.report(labelled(nested()), {HOST: evidence()})
        self.assertEqual(report['rules'][0]['resources'], [HOST])
        self.assertEqual(report['rules'][0]['values'], {HOST: LABEL_VALUE})
        self.assertEqual(report['rules'][0]['settings']['identify_by'], 'instance')

    def test_a_stamp_is_still_accepted_but_never_substitutes_for_evidence(self):
        stamps = {'sample-host.example': HOST}
        report = preview(labelled(nested()), stamps, label_evidence={HOST: evidence()})
        self.assertEqual(report['resources'][0]['value'], LABEL_VALUE)
        with self.assertRaisesRegex(InvalidInventory, 'evidence'):
            preview(labelled(nested()), stamps)
        with self.assertRaisesRegex(InvalidInventory, 'evidence'):
            preview(labelled(nested()), stamps, label_evidence={})

    def test_mixed_rules_preserve_both_identities_and_require_both_proofs(self):
        doc = labelled(two_hosts(), HOST, rule='alternate')
        stamps = {'second-host.example': SECOND}
        report = preview(doc, stamps, label_evidence={HOST: evidence()})
        alternate, standard = report['rules']
        self.assertEqual(alternate['resources'], [HOST])
        self.assertEqual(alternate['values'], {HOST: LABEL_VALUE})
        self.assertEqual(standard['resources'], [SECOND])
        self.assertNotIn('values', standard)
        with self.assertRaises(InvalidInventory):
            preview(doc, {}, label_evidence={HOST: evidence()})
        with self.assertRaises(InvalidInventory):
            preview(doc, stamps)

    def test_two_alternative_hosts_need_distinct_values(self):
        first, second = 'first.example:9100', 'second.example:9100'
        doc = two_hosts()
        labelled(doc, HOST, value=first)
        labelled(doc, SECOND, value=second)
        report = self.report(doc, {HOST: evidence(value=first),
                                   SECOND: evidence(value=second)})
        self.assertEqual(report['rules'][0]['resources'], [HOST, SECOND])
        self.assertEqual(report['rules'][0]['values'], {HOST: first, SECOND: second})
        self.assertEqual({row['id']: row['value'] for row in report['resources']},
                         {HOST: first, SECOND: second})

    def test_resource_id_alert_refuses_a_value(self):
        doc = nested()
        doc['monitoring']['resources'][HOST] = {'properties': silence(value=LABEL_VALUE)}
        with self.assertRaisesRegex(InvalidInventory, 'value'):
            preview(doc, {'sample-host.example': HOST})

    def test_only_a_direct_resource_overlay_may_declare_a_value(self):
        cases = {'profile': nested(profile_settings=alternative()),
                 'child group': nested(child=alternative())}
        for name, doc in cases.items():
            with self.subTest(name=name), self.assertRaisesRegex(InvalidInventory, 'overlay'):
                preview(doc, {'sample-host.example': HOST})

    def test_evidence_must_match_metric_label_and_value(self):
        for name in ('metric', 'identify_by', 'value'):
            record = evidence()
            record[name] = 'synthetic-mismatch'
            with self.subTest(name=name), self.assertRaisesRegex(InvalidInventory, 'match'):
                self.report(labelled(nested()), {HOST: record})

    def test_malformed_label_evidence_is_refused_without_echoing_it(self):
        sentinel = 'synthetic-evidence-marker'
        cases = [
            [(HOST, evidence())],
            {HOST: []},
            {HOST: dict(evidence(), extra=sentinel)},
            {HOST: {name: value for name, value in evidence().items() if name != 'value'}},
            {HOST: dict(evidence(), value='   ')},
            {HOST: dict(evidence(), metric=7)},
            {HOST: dict(evidence(), value=sentinel)},
        ]
        for record in cases:
            with self.subTest(record=record), self.assertRaises(InvalidInventory) as caught:
                self.report(labelled(nested()), record)
            self.assertNotIn(sentinel, str(caught.exception))

    def test_evidence_for_an_undeclared_or_wrong_host_is_refused(self):
        for key in (SECOND, OTHER, 7):
            with self.subTest(key=key), self.assertRaisesRegex(InvalidInventory,
                                                               'undeclared host'):
                self.report(labelled(nested()), {key: evidence()})

    def test_evidence_for_a_resource_id_host_is_refused(self):
        doc = two_hosts()
        labelled(doc, HOST)
        with self.assertRaisesRegex(InvalidInventory, 'alternative label'):
            preview(doc, {'second-host.example': SECOND},
                    label_evidence={HOST: evidence(), SECOND: evidence()})

    def test_a_non_alerting_host_must_not_declare_or_evidence_a_label(self):
        off = {'silence_alert': {'verdict': 'off', 'reason': 'planned outage',
                                 'category': 'maintenance'}}
        with self.assertRaisesRegex(InvalidInventory, 'non-alerting'):
            self.report(nested(child={'silence_alert': dict(off['silence_alert'],
                                                            value=LABEL_VALUE)}), {})
        with self.assertRaisesRegex(InvalidInventory, 'identify_by'):
            self.report(nested(child={'silence_alert': dict(off['silence_alert'],
                                                            identify_by='instance')}), {})
        doc = two_hosts({SECOND: {'properties': off}})
        with self.assertRaisesRegex(InvalidInventory, 'non-alerting'):
            preview(doc, {'sample-host.example': HOST},
                    label_evidence={SECOND: evidence()})

    def test_a_rule_repeats_an_alternative_label_value(self):
        doc = two_hosts()
        for resource_id in (HOST, SECOND):
            labelled(doc, resource_id)
        with self.assertRaisesRegex(InvalidInventory, 'repeats'):
            self.report(doc, {HOST: evidence(), SECOND: evidence()})

    def test_alternative_values_repeat_a_series_across_rules(self):
        doc = two_hosts()
        for resource_id, rule in ((HOST, 'cpu silent'), (SECOND, 'memory silent')):
            labelled(doc, resource_id, rule=rule)
        with self.assertRaisesRegex(InvalidInventory, 'series'):
            self.report(doc, {HOST: evidence(), SECOND: evidence()})

    def test_mixed_identities_in_one_rule_are_refused_as_ambiguous(self):
        doc = two_hosts()
        labelled(doc, HOST)
        with self.assertRaisesRegex(InvalidInventory, 'inconsistent'):
            preview(doc, {'second-host.example': SECOND}, label_evidence={HOST: evidence()})

    def test_label_evidence_is_keyword_only(self):
        with self.assertRaises(TypeError):
            preview(nested(), {'sample-host.example': HOST}, {})

    def test_alternative_preview_is_deterministic_and_leaves_the_document_unchanged(self):
        doc = labelled(nested())
        before = copy.deepcopy(doc)
        first = self.report(doc, {HOST: evidence()})
        self.assertEqual(doc, before)
        self.assertEqual(json.loads(json.dumps(first)), first)
        self.assertEqual(first, self.report(copy.deepcopy(doc), {HOST: evidence()}))


if __name__ == '__main__':
    unittest.main()
