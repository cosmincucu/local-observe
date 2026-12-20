"""Compare a frozen synthetic day through real detectors and recorded observer responses."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import sys

from local_observe.inventory.validation import timestamp, utc_text
from local_observe.observer import Config, Journal, ObserverError, facts

from .comparison import RecordedStandIn, load
from .decisions import baseline as detector_decisions
from .model import ROOT, CorpusError, validate
from .provenance import digest
from .replay_cost import effort, measure
from .report import evaluate, reserve_namespace

FIXTURES = ROOT / 'tests/fixtures'
DETECTORS = ('static-threshold', 'seasonal', 'shaping')
INVESTIGATORS = ('observer', 'facts', 'with_reference', 'specialist')


def frozen(name):
    return json.loads((FIXTURES / name).read_text(encoding='utf-8'))


def day(panel, resource, metric):
    start = timestamp(panel['start'])

    def at(hour):
        return start + dt.timedelta(hours=hour)

    def window(a, b):
        return {'start': utc_text(at(a)), 'end': utc_text(at(b))}

    truth = panel['truth']
    rows = [{'ts': (at(hour) + dt.timedelta(minutes=55 if hour == 11 else 59)).timestamp(), 'v': value}
            for hour, value in enumerate([v for v in panel['history_ms'] for _ in range(24)] + panel['values_ms'], -72)
            if value is not None]
    # One extra observation supports a same-series delta for the shared storage incident.
    rows.append({'ts': (at(11) + dt.timedelta(minutes=53)).timestamp(), 'v': 6.1})
    rows.sort(key=lambda r: r['ts'])
    return validate({'schema_version': 1, 'id': 'frozen-day', 'origin': 'generated-demo',
                     'evaluation': window(0, 24), 'series': [
                         {'resource_id': resource, 'metric': metric, 'rows': rows}],
                     'incidents': [{'id': key, 'resource_id': resource, 'expected_class': kind,
                                    'window': window(a, b)} for key, a, b, kind in truth['incidents']],
                     'quiet': [window(h, h + 1) for h in truth['benign_hours']],
                     'labelled': [{'resource_id': resource, 'window': window(h, h + 1)}
                                  for h in range(24) if h not in truth['unknown_hours']]})


def eligible(journal, prior, held_out, before, query):
    """Use only approved prior evidence with explicit incident-family and outcome metadata."""
    if not query.strip():
        raise CorpusError('Explicit retrieval topic required')
    matches = {r['feedback']['feedback_id'] for r in journal.examples(query=query, limit=100)}
    result = []
    for item in journal.retrieve(before=before, limit=10, max_bytes=65536, exclude='current'):
        key = item['cycle_id']
        if key not in prior or item['feedback_id'] not in matches:
            continue
        family, outcome, feedback_id = prior[key]
        if item['feedback_id'] != feedback_id:
            continue
        if (not isinstance(family, str) or not family.strip() or family in held_out
                or not outcome or timestamp(outcome) >= before):
            continue
        cycle = journal.replay(key)
        if (not cycle.get('ended_at') or timestamp(cycle['ended_at']) >= before
                or timestamp(cycle['feedback'][-1]['recorded_at']) < timestamp(cycle['ended_at'])
                or cycle['feedback'][-1]['feedback_id'] != item['feedback_id']):
            continue
        result.append(item)
    return result


def history(root, panel, resource, data):
    journal = Journal(root / 'corrections')
    try:
        for cycle in data['cycles']:
            doc, _ = journal.begin(cycle['cycle_id'], timestamp(cycle['ended_at']), cycle['window'], 'recording')
            doc.update(status='completed', coverage='complete', decision=cycle['decision'], ended_at=cycle['ended_at'],
                       evidence=[{'evidence_id': cycle['evidence_id'], 'resource_id': resource,
                                  'window': cycle['window'], 'coverage': 'complete', 'data_class': 'internal',
                                  'rows': [{'timestamp': cycle['window']['start'], 'body': cycle['evidence_body']}]}])
            journal.save(doc)
        for review in data['feedback']:
            values = {k: v for k, v in review.items() if k not in ('cycle_id', 'feedback_id', 'recorded_at')}
            journal.feedback(review['cycle_id'], review['feedback_id'], values, now=timestamp(review['recorded_at']))
        selected = eligible(journal, panel['prior'], {r[0] for r in panel['truth']['incidents']},
                            timestamp(panel['start']), data['query'])
        # Export exactly the eligible synthetic examples, never the unfiltered correction journal.
        target = journal.directory / 'examples.jsonl'
        with os.fdopen(journal.create_file(target), 'w', encoding='utf-8') as stream:
            for item in selected:
                doc = journal.replay(item['cycle_id'])
                record = {'example': item, 'feedback': doc['feedback'][-1], 'decision': doc['decision'],
                          'outcome': dict(family=panel['prior'][item['cycle_id']][0],
                                          confirmed_at=panel['prior'][item['cycle_id']][1])}
                stream.write(json.dumps(record, sort_keys=True) + '\n')
        return selected
    finally:
        journal.close()


class Recording(RecordedStandIn):
    """Only the decision tapes and allowed context cross the investigator boundary."""
    def __init__(self, arm, tapes, identity, references, edges):
        super().__init__(tapes, identity)
        self.arm = arm
        self.references = references
        self.edges = edges
        self.calls = []

    def complete(self, evidence, allowed, config, now):
        hour = str((now.hour - 1) % 24)
        resource = evidence[0]['resource_id']
        enhanced = self.arm in ('with_reference', 'specialist')
        linked = any(e['uses'] == resource and e['kind'] == 'declared' for e in self.edges)
        relevant = any(any(row['resource_id'] == resource for row in ref['evidence']) for ref in self.references)
        tape = 'with_reference' if enhanced and linked and relevant else 'facts'
        if self.arm == 'observer':
            tape = 'observer'
        kind = self.recorded[tape].get(hour, 'quiet')
        self.calls.append('investigator')
        if kind == 'failure':
            raise ObserverError('recorded_failure')
        if self.arm == 'specialist':
            self.calls.append('specialist')
            kind = self.recorded['specialist_changes'].get(hour, kind)
        decision = 'quiet' if kind == 'quiet' else 'tell'
        if self.arm == 'observer':
            entry = {'decision': decision, 'findings': [] if kind == 'quiet' else [
                {'resource_id': resource, 'kind': kind}]}
            return RecordedStandIn({utc_text(now): entry}, self.identity).complete(evidence, allowed, config, now)
        samples, _ = facts.packet(evidence)
        sample = samples[0]
        if not sample['rows']:
            raise ObserverError('recorded_evidence_missing')
        fid = sample['delta'][0] if 'delta' in sample else sample['rows'][-1][0]
        hypothesis = self.recorded['hypotheses'].get(hour)
        answer = {'schema_version': 2, 'decision': decision, 'fact_ids': [fid], 'conflicts': [], 'follow_up': [],
                  'rationale': 'Possible backup contention. Disk evidence absent.' if 'delta' in sample
                  else hypothesis or 'No confirmed cause.',
                  'findings': [] if kind == 'quiet' else [{'fact_id': fid, 'kind': kind}]}
        return {'model': self.identity['configured_model'], 'response_model': self.identity['response_model'],
                'content': json.dumps(answer)}


def link_misses(journal, cycles, incidents):
    """A retrospective label is separate from the original decision and from analyst feedback."""
    links = []
    for row in cycles:
        if (row['decision'] != 'quiet' or not row['evaluation_complete']
                or row['status'] != 'completed' or row['coverage'] != 'complete'):
            continue
        replay = journal.replay(row['cycle_id'])
        for incident in incidents:
            if (timestamp(incident['window']['start']) < timestamp(row['window']['end'])
                    and timestamp(row['window']['start']) < timestamp(incident['window']['end'])
                    and any(e['resource_id'] == incident['resource_id'] for e in replay['evidence'])):
                links.append({'cycle_id': row['cycle_id'], 'incident': incident['id'],
                              'later_outcome': incident, 'feedback': replay['feedback']})
    return links


def metrics(panel, report, name, index, directory, calls):
    arm = name if name in DETECTORS else 'llm-rca'
    result = report['runs'][index][arm]
    score = result['score']
    corpus = report['measurement']['corpus']
    measured = report['measurement']['runs'][index][arm]
    decisions = measured['decisions']
    cycles = result['detail'].get('cycles', [])
    links, hypotheses = [], {}
    if not cycles:
        # The strict gate discards every signature after any hole. Retain per-window diagnostics separately.
        if not result['detail']['unjudgeable_points'] and not result['detail']['unconfigured_series']:
            decisions = detector_decisions(corpus, dict(measured, status='measured'))
    if cycles:
        journal = Journal(directory / f'run-{index + 1}', create=False)
        try:
            links = link_misses(journal, cycles, corpus['incidents'])
            for cycle in cycles:
                for call in journal.replay(cycle['cycle_id'])['model_calls']:
                    if 'assessment' in call:
                        hypotheses[cycle['window']['start']] = call['assessment']['hypothesis']
        finally:
            journal.close()
    quiet = [json.loads(key)['window'] for key, value in decisions.items()
             if value and json.loads(value)['decision'] == 'quiet']
    delays, subjects, duplicates, misses, false_quiet = {}, [], 0, [], []
    causes = {}
    for truth in corpus['incidents']:
        key = truth['id']
        start, end = map(timestamp, (truth['window']['start'], truth['window']['end']))
        matches = []
        for event in measured['findings']:
            instant = timestamp(event['observed_at'])
            if start <= instant < end:
                subjects.append(event['resource_id'] == truth['resource_id'])
                if subjects[-1] and event['kind'] == truth['expected_class']:
                    matches.append(instant)
        if matches:
            delays[key] = (min(matches) - start).total_seconds()
            duplicates += len(matches) - 1
            expected = panel['truth']['confirmed_causes'].get(key)
            hypothesis = hypotheses.get(utc_text(min(matches).replace(minute=0, second=0)))
            if expected and hypothesis and hypothesis != 'No confirmed cause.':
                causes[key] = expected == hypothesis
        else:
            misses.append(key)
        if not matches and any(timestamp(w['start']) < end and start < timestamp(w['end']) for w in quiet):
            false_quiet.append(key)
    useful = len(set(score['matched']) & set(panel['truth']['useful']))
    known = sum(v is not None for v in decisions.values())
    baseline = set().union(*(report['runs'][index][k]['score']['matched'] for k in DETECTORS[:2]))
    classes = {r['id']: r['expected_class'] for r in corpus['incidents']}
    novel = set(map(classes.get, score['matched'])) - set(map(classes.get, baseline))
    return dict(score, execution=result['execution'], missed=misses, false_quiet=false_quiet,
                decision_delays_seconds={k: (int(v // 3600) + 1) * 3600 for k, v in delays.items()}
                if cycles else delays,
                quiet_links=links, delay_seconds=delays, duplicate_interruptions=duplicates,
                subject_accuracy=sum(subjects) / len(subjects) if subjects else None,
                cause_accuracy=sum(causes.values()) / len(causes) if causes else None,
                assessed_causes=causes, novel_classes=sorted(novel),
                windows=len(decisions), completion=sum(c['status'] == 'completed' for c in cycles) if cycles else known,
                coverage=sum(c['evaluation_complete'] for c in cycles) if cycles else known,
                gaps=[json.loads(k)['window'] for k, v in decisions.items() if v is None],
                failures=[{'cycle_id': c['cycle_id'], 'error': c['error']} for c in cycles if c['error']],
                unknown_hours=panel['truth']['unknown_hours'],
                sampled_review=effort(score['total_findings'], len(quiet), panel['review_seconds']),
                inference=measure([dict(panel['sample_call'], model=m) for m in calls], useful, simulated=True),
                flips=report['flip_rate']['measurements'][arm], flip_rate=report['flip_rate']['per_arm'][arm])


def compare(directory, revision, *, specialist=True):
    template = load(FIXTURES / 'evaluation/comparison.json')
    panel = frozen('evaluation/panel.json')
    feedback = frozen('evaluation/feedback.json')
    storage = frozen('observer/storage.json')
    source = storage['config']['sources'][0]
    resource, metric = source['resource_id'], source['metric_name']
    corpus = day(panel, resource, metric)
    baseline = {'schema_version': 1, 'thresholds': [
        {'resource_id': resource, 'metric': metric, 'threshold': panel['threshold_ms']}]}
    root = reserve_namespace(directory)
    refs = history(root, panel, resource, feedback)
    arms, gates, manifests = {}, {}, {}
    for arm in INVESTIGATORS if specialist else INVESTIGATORS[:-1]:
        models = []
        enhanced = arm in ('with_reference', 'specialist')
        config = Config.from_dict(dict(template['observer_config'], sources=[source],
                                       schema_version=1 if arm == 'observer' else 2))

        def factory(name=arm, instances=models, extra=enhanced):
            model = Recording(name, panel['recordings'], template['stand_in'],
                              refs if extra else [], storage['context']['dependencies'] if extra else [])
            instances.append(model)
            return model

        report = evaluate(corpus, revision=revision, observer_directory=root / arm, observer_config=config,
                          baseline_config=baseline, observer_model_factory=factory)
        gates[arm] = report['quality']
        manifests[arm] = report['manifest']
        for name in (*DETECTORS, arm) if arm == 'observer' else (arm,):
            arms[name] = [metrics(panel, report, name, i, root / arm, [] if name in DETECTORS else models[i].calls)
                          for i in range(3)]
    delta = []
    if specialist:
        for first, second in zip(arms['with_reference'], arms['specialist'], strict=True):
            delta.append({'gained': sorted(set(second['matched']) - set(first['matched'])),
                          'additional_calls': sum(m['calls'] for m in second['inference']['members'])
                          - sum(m['calls'] for m in first['inference']['members']),
                          'lost': sorted(set(first['matched']) - set(second['matched'])),
                          'extra_false_positives': second['false_positives'] - first['false_positives'],
                          'extra_review_minutes': second['sampled_review'][0]['minutes']
                          - first['sampled_review'][0]['minutes']})
    return {'schema_version': 1, 'simulation': True, 'authorizes_delivery': False, 'arms': arms,
            'quality': gates, 'manifests': manifests, 'specialist_delta': delta,
            'input_sha256': digest([template, panel, feedback, storage]),
            'profile': panel['sample_call']['deployment'], 'missing_evidence': storage['context']['missing'],
            'unknown_weights': panel['sample_call']['weights_sha256'] is None,
            'unknown_price': panel['sample_call']['usd_per_million'] is None,
            'references': [{k: r[k] for k in ('cycle_id', 'history_id', 'feedback_id', 'sha256')} for r in refs],
            'limitations': ['Synthetic recorded responses and assumed local costs. Hardware and human effort unknown.',
                            'Metric-only comparison. Backup contention remains a hypothesis.',
                            'Missing decisions prevent full quality assessment. No delivery authority.']}


def render(report):
    lines = ['Synthetic replay | delivery disabled | hardware unmeasured',
             'Arm / repeat | precision | recall | findings/day | missed | false quiet | complete | review minutes']
    for arm, runs in report['arms'].items():
        for i, row in enumerate(runs, 1):
            lines.append(f"{arm} / {i} | {row['precision']} | {row['recall']} | {row['findings_per_day']} | "
                         f"{row['missed']} | {row['false_quiet']} | {row['completion']}/{row['windows']} | "
                         f"{row['sampled_review'][0]['minutes']}")
    for arm, gate in report['quality'].items():
        lines.append(f"{arm} quality {gate['verdict']} | " + ', '.join(gate['reasons']))
    if report['specialist_delta']:
        lines.append('Specialist vs single investigator ' + json.dumps(report['specialist_delta']))
    return '\n'.join(lines + report['limitations'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', required=True, type=Path)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--without-specialist', action='store_true')
    args = parser.parse_args()
    try:
        result = compare(args.directory, args.revision, specialist=not args.without_specialist)
        with os.fdopen(os.open(args.directory / 'panel.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600),
                       'w', encoding='utf-8') as stream:
            json.dump(result, stream, allow_nan=False, sort_keys=True, indent=2)
        print(render(result))
    except (OSError, ValueError, ObserverError, CorpusError) as exc:
        print(f'Replay refused: {exc}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    raise SystemExit(main())
