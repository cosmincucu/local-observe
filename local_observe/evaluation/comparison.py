"""Frozen offline comparison fixtures with a recorded stand-in for unavailable hardware.

A comparison fixture binds one synthetic corpus, the exact baseline thresholds, the exact
observer configuration and a recorded decision per configured cycle. The stand-in replays
those decisions over the same telemetry and binds citations to the evidence actually read,
so it never invents a row, a finding time or a provenance label. It is a simulation: a
passing fixture demonstrates the comparison plumbing, never live model or hardware quality.

Nothing here reads a credential, opens a network connection, writes installation state or
authorizes delivery. Retained journals and any report built from a private corpus stay
outside Git.
"""
import argparse
import json
import math
import sys
from pathlib import Path

from local_observe.inventory.validation import timestamp, utc_text
from local_observe.observer.contract import Config, ObserverError
from local_observe.platform.state import EVENT_KINDS

from .baseline_config import prepare, validate_config
from .model import CorpusError, number, validate as validate_corpus
from .observer import cycle_windows, match_sources
from .report import evaluate

SCHEMA_VERSION = 1
MAX_RECORDED_CYCLES = 512
IDENTITY_FIELDS = ('configured_model', 'provider', 'model_version', 'response_model',
                   'policy_sha256', 'capability_sha256', 'budget_sha256')
EXPECT_FIELDS = {'verdict', 'precision', 'findings_per_day', 'novel_classes', 'flip_rate'}
PROFILES = ('recorded-simulation', 'local-16gb')
UNMEASURED = ('inference_latency', 'peak_vram_bytes', 'price_identity', 'weight_identity',
              'pool_member_quality')
LIMITATIONS = (
    'A recorded stand-in replays decisions; it is not a model answer or a hardware measurement.',
    'Generated fixtures demonstrate the comparison plumbing, not production model quality.',
    'Inference latency, tokens, peak VRAM and price identity remain unmeasured.',
    'Recorded identity, policy, capability and budget digests are declared, not measured.',
    'The comparison observer accepts metric corpus series only; a log-record caller source needs a peer interface.',
    'A measured pass never authorizes notification delivery or promotion.',
    'Fixture files are synthetic; reports built from a private corpus remain protected.',
)


def _identity(value):
    if not isinstance(value, dict) or set(value) != set(IDENTITY_FIELDS):
        raise CorpusError('Recorded stand-in identity fields are missing or unknown')
    for key in ('policy_sha256', 'capability_sha256', 'budget_sha256'):
        item = value[key]
        if not isinstance(item, str) or len(item) != 64 or any(c not in '0123456789abcdef' for c in item):
            raise CorpusError('Recorded stand-in digest must be lowercase SHA-256')
    for key in ('configured_model', 'provider', 'model_version', 'response_model'):
        item = value[key]
        if (not isinstance(item, str) or not 1 <= len(item) <= 160 or '://' in item
                or item.casefold() in ('unknown', 'unset', 'unmeasured', 'none', 'null')):
            raise CorpusError('Recorded stand-in identity label is invalid')
    return dict(value)


def validate(value):
    """Refuse a fixture whose cycles, sources or expectations do not line up exactly."""
    required = {'schema_version', 'id', 'profile', 'corpus', 'baseline_config', 'observer_config',
                'recorded', 'stand_in', 'expect'}
    if not isinstance(value, dict) or set(value) != required:
        raise CorpusError('Comparison fixture fields are missing or unknown')
    if type(value['schema_version']) is not int or value['schema_version'] != SCHEMA_VERSION:
        raise CorpusError('Unsupported comparison fixture version')
    if not isinstance(value['id'], str) or not 1 <= len(value['id']) <= 64:
        raise CorpusError('Invalid comparison fixture id')
    if value['profile'] not in PROFILES:
        raise CorpusError('Unknown deployment profile')
    corpus = validate_corpus(value['corpus'])
    if corpus['origin'] != 'generated-demo':
        raise CorpusError('A committed comparison fixture must use generated-demo data')
    baseline_config = validate_config(value['baseline_config'])
    prepare(corpus, baseline_config)
    config = Config.from_dict(value['observer_config'])
    match_sources(corpus['series'], config.sources)
    if config.retrieval_examples or config.schema_version != 1 or config.mode != 'recording':
        raise CorpusError('The control requires version 1 recording without retrieval')
    windows = cycle_windows(corpus['evaluation'], config)
    recorded = value['recorded']
    if not isinstance(recorded, dict) or not 1 <= len(recorded) <= MAX_RECORDED_CYCLES:
        raise CorpusError('Recorded decisions must be a bounded mapping')
    normalized = {}
    for key, entry in recorded.items():
        if not isinstance(key, str):
            raise CorpusError('Recorded cycle keys must be timestamps')
        try:
            canonical_key = utc_text(timestamp(key))
        except (ValueError, TypeError, OverflowError) as exc:
            raise CorpusError('Recorded cycle key is not a timestamp') from exc
        if canonical_key in normalized:
            raise CorpusError('Recorded cycle keys must be distinct instants')
        normalized[canonical_key] = entry
    if list(normalized) != [window['end'] for window in windows]:
        raise CorpusError('Recorded decisions must cover every aligned cycle exactly once, in order')
    resources = {source.resource_id for source in config.sources}
    decisions = {}
    for window in windows:
        entry = normalized[window['end']]
        if not isinstance(entry, dict) or set(entry) != {'decision', 'findings'}:
            raise CorpusError('Recorded decision fields are missing or unknown')
        if entry['decision'] not in ('quiet', 'watch', 'tell'):
            raise CorpusError('Recorded decision is not quiet, watch or tell')
        findings = entry['findings']
        if not isinstance(findings, list) or len(findings) > 20:
            raise CorpusError('Recorded findings must be a bounded list')
        pairs = []
        for finding in findings:
            if not isinstance(finding, dict) or set(finding) != {'resource_id', 'kind'}:
                raise CorpusError('Recorded finding fields are missing or unknown')
            if (not isinstance(finding['resource_id'], str) or not isinstance(finding['kind'], str)
                    or finding['resource_id'] not in resources or finding['kind'] not in EVENT_KINDS):
                raise CorpusError('Recorded finding names an unconfigured resource or unknown class')
            pairs.append((finding['resource_id'], finding['kind']))
        if len(set(pairs)) != len(pairs):
            raise CorpusError('Recorded findings must be distinct')
        if entry['decision'] == 'quiet' and pairs:
            raise CorpusError('A quiet recorded decision cannot carry findings')
        if entry['decision'] == 'tell' and not pairs:
            raise CorpusError('A tell recorded decision requires a finding')
        decisions[window['end']] = {'decision': entry['decision'],
                                    'findings': [{'resource_id': r, 'kind': k} for r, k in pairs]}
    expect = value['expect']
    if not isinstance(expect, dict) or set(expect) != EXPECT_FIELDS:
        raise CorpusError('Comparison expectation fields are missing or unknown')
    if expect['verdict'] not in ('measured-pass', 'fail'):
        raise CorpusError('Comparison expectation verdict is unknown')
    if expect['precision'] is not None:
        expect['precision'] = number(expect['precision'])
        if not 0 <= expect['precision'] <= 1:
            raise CorpusError('Expected precision must be in 0..1')
    expect['findings_per_day'] = number(expect['findings_per_day'])
    if expect['findings_per_day'] < 0:
        raise CorpusError('Expected volume must be non-negative')
    expect['flip_rate'] = number(expect['flip_rate'])
    if not 0 <= expect['flip_rate'] <= 1:
        raise CorpusError('Expected flip rate must be in 0..1')
    novel = expect['novel_classes']
    if (not isinstance(novel, list) or any(not isinstance(k, str) or k not in EVENT_KINDS for k in novel)
            or len(set(novel)) != len(novel)):
        raise CorpusError('Expected novel classes must be distinct canonical classes')
    return {'schema_version': SCHEMA_VERSION, 'id': value['id'], 'profile': value['profile'],
            'corpus': corpus,
            'baseline_config': baseline_config, 'observer_config': value['observer_config'],
            'recorded': decisions, 'stand_in': _identity(value['stand_in']), 'expect': expect}


def load(path):
    try:
        with Path(path).open('rb') as stream:
            raw = stream.read(1_048_577)
    except OSError as exc:
        raise CorpusError('Comparison fixture is unreadable') from exc
    if len(raw) > 1_048_576:
        raise CorpusError('Comparison fixture exceeds one MiB')

    def pairs(items):
        result = {}
        for key, item in items:
            if key in result:
                raise CorpusError('Duplicate JSON key')
            result[key] = item
        return result

    try:
        value = json.loads(raw, object_pairs_hook=pairs)
    except (ValueError, RecursionError) as exc:
        raise CorpusError('Malformed comparison fixture JSON') from exc
    return validate(value)


class RecordedStandIn:
    """Replay one recorded decision per cycle, citing only the evidence just read."""

    def __init__(self, recorded, identity):
        self.recorded = recorded
        self.identity = dict(identity)
        self.secrets = ()

    def provenance(self):
        return dict(self.identity)

    def complete(self, evidence, allowed, config, now):
        key = utc_text(now)
        entry = self.recorded.get(key)
        if entry is None:
            raise ObserverError('recorded_decision_missing')
        rows = {}
        for item in evidence:
            for index, row in enumerate(item['rows']):
                rows.setdefault(item['resource_id'], []).append((item, index, row))
        citations, findings = [], []
        for wanted in entry['findings']:
            available = rows.get(wanted['resource_id'])
            if not available:
                raise ObserverError('recorded_evidence_missing')
            item, index, row = available[-1]
            citations.append({'evidence_id': item['evidence_id'], 'row_index': index,
                              'field': 'value', 'value': row['value']})
            findings.append({'resource_id': item['resource_id'], 'kind': wanted['kind'],
                             'observed_at': row['timestamp'], 'evidence_ids': [item['evidence_id']]})
        if not citations:
            for item in evidence:
                if item['rows']:
                    citations.append({'evidence_id': item['evidence_id'], 'row_index': 0,
                                      'field': 'value', 'value': item['rows'][0]['value']})
                    break
        if not citations:
            raise ObserverError('recorded_evidence_missing')
        answer = {'schema_version': 1, 'decision': entry['decision'],
                  'rationale': 'Recorded offline stand-in; not a live model answer.',
                  'citations': citations, 'follow_up': [], 'findings': findings}
        return {'content': json.dumps(answer, sort_keys=True), 'model': self.identity['configured_model'],
                'response_model': self.identity['response_model'],
                'usage': {'input_tokens': 0, 'output_tokens': 0}}


def summarize(fixture, report):
    """Return the repeat evidence and the declared expectation, without adding a verdict."""
    scores = [run['llm-rca']['score'] for run in report['runs']]
    if any(score is None for score in scores):
        raise CorpusError('Recorded comparison did not measure every repeat')
    first, expect = scores[0], fixture['expect']
    observed = {'verdict': report['quality']['verdict'], 'precision': first['precision'],
                'findings_per_day': first['findings_per_day'],
                'novel_classes': report['quality']['novel_classes'],
                'flip_rate': report['flip_rate']['per_arm']['llm-rca']}
    met = {'verdict': observed['verdict'] == expect['verdict'],
           'precision': (observed['precision'] is None and expect['precision'] is None) or (
               observed['precision'] is not None and expect['precision'] is not None
               and math.isclose(observed['precision'], expect['precision'], rel_tol=1e-12, abs_tol=1e-12)),
           'findings_per_day': math.isclose(observed['findings_per_day'], expect['findings_per_day'],
                                            rel_tol=1e-12, abs_tol=1e-12),
           'novel_classes': observed['novel_classes'] == expect['novel_classes'],
           'flip_rate': observed['flip_rate'] is not None and math.isclose(
               observed['flip_rate'], expect['flip_rate'], rel_tol=1e-12, abs_tol=1e-12)}
    return {'schema_version': SCHEMA_VERSION, 'fixture': fixture['id'], 'simulation': True,
            'deployment_profile': fixture['profile'], 'measured_hardware': False,
            'unmeasured': list(UNMEASURED),
            'corpus_origin': report['manifest']['origin'], 'repeats': len(report['runs']),
            'verdict': observed['verdict'], 'precision': observed['precision'],
            'findings_per_day': observed['findings_per_day'],
            'novel_classes': observed['novel_classes'], 'flip_rate': observed['flip_rate'],
            'matched': first['matched'], 'unlabelled_findings': first['unlabelled_findings'],
            'per_repeat': [{'verdict': score['verdict'], 'precision': score['precision'],
                            'recall': score['recall'],
                            'findings_per_day': score['findings_per_day'],
                            'matched': score['matched'],
                            'unlabelled_findings': score['unlabelled_findings']}
                           for score in scores],
            'reasons': report['quality']['reasons'], 'expectation_met': met,
            'authorizes_delivery': report['quality']['authorizes_delivery'],
            'manifest_corpus_sha256': report['manifest']['corpus_sha256'],
            'limitations': list(LIMITATIONS)}


def run(fixture, *, revision, directory):
    """Run the frozen comparison three times in a fresh protected directory."""
    fixture = validate(fixture)
    config = Config.from_dict(fixture['observer_config'])
    report = evaluate(fixture['corpus'], revision=revision, observer_directory=Path(directory),
                      observer_model_factory=lambda: RecordedStandIn(fixture['recorded'],
                                                                      fixture['stand_in']),
                      observer_config=config, baseline_config=fixture['baseline_config'])
    return report, summarize(fixture, report)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--directory', type=Path, required=True,
                        help='Fresh absolute protected directory outside Git for the three journals')
    args = parser.parse_args(argv)
    try:
        _, summary = run(load(args.fixture), revision=args.revision, directory=args.directory)
        print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
        return 0 if all(summary['expectation_met'].values()) else 2
    except (CorpusError, ObserverError, OSError, ValueError) as exc:
        print(f'Comparison refused: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    raise SystemExit(main())
