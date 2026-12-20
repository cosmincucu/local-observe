"""Read only approved recorded observations and keep gaps separate from findings."""
from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .errors import InvestigationError
from .evidence import Evidence, canonical_identifier, instant

OBSERVED = 'observed'
FINDING = 'finding'
ABSENT = 'absent'
PARTIAL = 'partial'
UNKNOWN = 'unknown'
STOPPED = 'stopped'

STATUSES = (OBSERVED, FINDING, ABSENT, PARTIAL, UNKNOWN, STOPPED)
VERSION = re.compile(r'[0-9]+(?:\.[0-9]+){0,3}')
HEARTBEAT_MAX_AGE_SECONDS = 120
#: The lowest prior-backup latency that still counts as an ordinary window. A recording that shows
#: ordinary prior backups is contrary evidence against "the backup explains this rise".
ORDINARY_LATENCY_MS = 10


@dataclass(frozen=True)
class Outcome:
    status: str
    reason: str
    detector: str = ''
    evidence: tuple[str, ...] = ()
    findings: tuple[dict[str, Any], ...] = ()
    hypotheses: tuple[dict[str, Any], ...] = ()
    facts: tuple[dict[str, Any], ...] = ()
    unknowns: tuple[str, ...] = ()
    contrary: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise InvestigationError('invalid_detector_status', self.status)


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _version_key(value: Any) -> tuple[int, int, int, int] | None:
    if not isinstance(value, str) or VERSION.fullmatch(value) is None:
        return None
    parts = [int(part) for part in value.split('.')]
    return tuple(parts + [0] * (4 - len(parts)))  # type: ignore[return-value]


def _probe(label: str, source: str):
    """Build one probe detector: absent source, failed probe, unreadable flag, or observed."""

    def detector(ctx: Evidence) -> Outcome:
        rows = ctx.rows(source)
        if not rows:
            return Outcome(ABSENT, f'{label}-source-absent', unknowns=(f'{label}-not-recorded',))
        flags = [row['labels'].get('ok') for row in rows]
        if any(not valid_id(row['labels'].get('vantage')) for row in rows):
            return Outcome(UNKNOWN, 'vantage-unknown', unknowns=('vantage-unknown',))
        failed = [r['labels']['vantage'] for r in rows if r['labels'].get('ok') is False]
        if label == 'tls':
            expired = [r['labels']['vantage'] for r in rows if 'expires' in r['labels']
                       and instant(r['labels']['expires']) <= ctx.recording.end]
            if expired:
                return Outcome(FINDING, 'certificate-expired',
                               findings=({'code': 'certificate-expired', 'vantages': expired},))
        if failed:
            return Outcome(FINDING, f'{label}-failed',
                           findings=({'code': f'{label}-failed', 'vantages': failed},),
                           facts=({'code': f'{label}-failed', 'samples': len(rows)},))
        if any(not isinstance(flag, bool) for flag in flags):
            return Outcome(UNKNOWN, f'{label}-unreadable',
                           unknowns=(f'{label}-verdict-unreadable',))
        return Outcome(OBSERVED, f'{label}-ok', facts=({'code': f'{label}-ok', 'samples': len(rows)},))

    return detector


def storage_trend(ctx: Evidence) -> Outcome:
    rows = ctx.rows('latency')
    if len(rows) < 2:
        return Outcome(ABSENT, 'trend-needs-two-samples',
                       unknowns=('write-trend-needs-two-recorded-samples',))
    if not all(_number(row.get('value')) for row in rows):
        return Outcome(UNKNOWN, 'trend-unreadable', unknowns=('write-trend-value-unreadable',))
    first, last = rows[0], rows[-1]
    delta = round(float(last['value']) - float(first['value']), 1)
    fact = {'delta': delta, 'from': first['value'], 'to': last['value'],
            'first_at': first['timestamp'], 'last_at': last['timestamp']}
    if first['labels'] != last['labels'] or first['timestamp'] == last['timestamp']:
        return gap('incomparable-series')
    if delta >= 10:
        return Outcome(FINDING, 'two-sample-rise', findings=({'code': 'trend-rise', **fact},))
    return Outcome(OBSERVED, 'two-sample-trend', facts=({'code': 'trend-flat-or-falling', **fact},))


def storage_backup_hypothesis(ctx: Evidence) -> Outcome:
    started = ctx.metadata('backup_started')
    if not isinstance(started, str):
        return Outcome(ABSENT, 'backup-catalog-unrecorded',
                       unknowns=('backup-start-not-recorded',))
    rows = ctx.rows('latency')
    if not rows:
        return Outcome(ABSENT, 'latency-unrecorded', unknowns=('write-latency-not-recorded',))
    offset = round((instant(rows[-1]['timestamp']) - instant(started)).total_seconds() / 60, 1)
    if len(rows) < 2 or not all(_number(r.get('value')) for r in rows):
        return gap('latency-unreadable')
    if rows[0]['labels'] != rows[-1]['labels'] or rows[0]['timestamp'] == rows[-1]['timestamp']:
        return gap('incomparable-latency')
    if offset > 60 or rows[-1]['value'] - rows[0]['value'] < 10:
        return Outcome(OBSERVED, 'no-slow-overlap')
    if offset < 0:
        return Outcome(OBSERVED, 'backup-starts-after-samples',
                       facts=({'code': 'backup-after-samples', 'offset_minutes': offset},))
    priors = ctx.metadata('prior_backups')
    contrary: list[str] = []
    if isinstance(priors, list):
        measured = [prior.get('write_latency_ms') for prior in priors
                    if isinstance(prior, Mapping) and _number(prior.get('write_latency_ms'))
                    and 'started' in prior and instant(prior['started']) < instant(started)
                    and instant(prior['started']).hour == instant(started).hour]
        if len(measured) >= 2 and max(measured) <= ORDINARY_LATENCY_MS:
            contrary.append('prior-backups-at-comparable-start-were-ordinary')
    hypothesis = {'code': 'backup-overlap-only', 'offset_minutes': offset,
                  'last_sample_at': rows[-1]['timestamp'], 'proven': False}
    return Outcome(UNKNOWN, 'temporal-overlap-only', hypotheses=(hypothesis,),
                   unknowns=('backup-causation-not-proven',), contrary=tuple(contrary))


def storage_restore(ctx: Evidence) -> Outcome:
    rows = ctx.rows('restore-verify')
    if not rows:
        return Outcome(ABSENT, 'restore-unrecorded',
                       unknowns=('restore-verification-not-recorded',))
    flags = [row['labels'].get('ok') for row in rows]
    if any(flag is False for flag in flags):
        return Outcome(FINDING, 'restore-failed',
                       findings=({'code': 'restore-failed', 'samples': len(rows)},))
    if any(not isinstance(flag, bool) for flag in flags):
        return Outcome(UNKNOWN, 'restore-unreadable',
                       unknowns=('restore-verdict-unreadable',))
    return Outcome(OBSERVED, 'restore-verified', facts=({'code': 'restore-verified', 'samples': len(rows)},))


def storage_coverage(ctx: Evidence) -> Outcome:
    missing = ctx.metadata('missing')
    disk = ctx.rows('disk-queue')
    if not disk or not _number(disk[-1].get('value')):
        return gap('coverage-missing:per_disk_queue')
    if missing is None:
        return Outcome(ABSENT, 'coverage-unrecorded',
                       unknowns=('coverage-gaps-not-recorded',))
    if not isinstance(missing, list) or not all(isinstance(name, str) for name in missing):
        return Outcome(UNKNOWN, 'coverage-unreadable', unknowns=('coverage-gaps-unreadable',))
    if missing:
        return Outcome(PARTIAL, 'coverage-missing',
                       unknowns=tuple(f'coverage-missing:{name}' for name in missing))
    return Outcome(OBSERVED, 'coverage-complete', facts=({'code': 'coverage-complete'},))


def storage_caller_attribution(ctx: Evidence) -> Outcome:
    callers = ctx.metadata('slow_callers')
    if callers == []:
        return Outcome(OBSERVED, 'no-slow-callers')
    if not isinstance(callers, list):
        return Outcome(ABSENT, 'callers-unrecorded',
                       unknowns=('slow-callers-not-recorded',))
    attributed = [canonical_identifier(caller) for caller in callers]
    if len(set(attributed)) != len(attributed):
        return Outcome(UNKNOWN, 'duplicate-caller-identity',
                       unknowns=('slow-caller-identities-repeat',))
    sources = {row['_resource_id'] for row in ctx.rows('latency') if row.get('_resource_id')}
    shared = [caller for caller in attributed if caller in sources]
    if shared:
        return Outcome(UNKNOWN, 'shared-identity',
                       unknowns=('slow-caller-shares-storage-resource-identity',),
                       contrary=('caller-and-storage-are-one-identity',))
    links = dependencies(ctx)
    logs = {r['_resource_id'] for r in ctx.rows('caller') if r.get('body')}
    if not set(attributed) <= links or not logs.intersection(attributed):
        return gap('unverified-caller-dependency')
    return Outcome(OBSERVED, 'callers-distinct',
                   facts=({'code': 'callers-distinct', 'callers': len(attributed),
                           'logged_callers': sorted(logs.intersection(attributed)),
                           'uses': ctx.recording.subject},))


def service_heartbeat(ctx: Evidence) -> Outcome:
    rows = ctx.rows('service-heartbeat')
    if not rows:
        return Outcome(ABSENT, 'heartbeat-source-absent', unknowns=('heartbeat-not-recorded',))
    last = rows[-1]
    window = last.get('_window') or {}
    end = instant(window['end']) if window.get('end') else instant(last['timestamp'])
    age = (end - instant(last['timestamp'])).total_seconds()
    if last['labels'].get('ok') is False:
        return Outcome(FINDING, 'heartbeat-failed',
                       findings=({'code': 'heartbeat-failed', 'age_seconds': age},))
    if last['labels'].get('ok') is not True:
        return gap('heartbeat-unreadable')
    if age > HEARTBEAT_MAX_AGE_SECONDS:
        return Outcome(UNKNOWN, 'heartbeat-stale',
                       unknowns=(f'heartbeat-stale:{int(age)}s',))
    return Outcome(OBSERVED, 'heartbeat-fresh',
                   facts=({'code': 'heartbeat-fresh', 'age_seconds': age},))


def service_vantage_identity(ctx: Evidence) -> Outcome:
    rows = [row for source in ('service-dns', 'service-tls', 'service-http', 'service-path')
            for row in ctx.rows(source)]
    if not rows:
        return Outcome(ABSENT, 'vantage-unrecorded', unknowns=('vantages-not-recorded',))
    by_vantage: dict[str, set[str]] = {}
    for row in rows:
        vantage = row['labels'].get('vantage')
        if not isinstance(vantage, str):
            continue
        identity = row['labels'].get('identity') or vantage
        by_vantage.setdefault(vantage, set()).add(str(identity))
    expected = ctx.metadata('vantages')
    if not isinstance(expected, list) or not all(valid_id(v) for v in expected) or set(expected) != set(by_vantage):
        return gap('vantages-not-confirmed')
    for probe in ('service-dns', 'service-tls', 'service-http', 'service-path'):
        seen = {r['labels']['vantage'] for r in ctx.rows(probe) if valid_id(r['labels'].get('vantage'))}
        if seen != set(expected):
            return gap('incomplete-vantage-coverage')
    if not by_vantage:
        return Outcome(UNKNOWN, 'vantage-unlabeled', unknowns=('probe-vantage-unlabeled',))
    if len(by_vantage) < 2:
        return Outcome(UNKNOWN, 'vantage-single',
                       unknowns=('only-one-vantage-corroborated',))
    shared = any(len(identities) > 1 for identities in by_vantage.values())
    if shared or len({next(iter(value)) for value in by_vantage.values()}) < len(by_vantage):
        return Outcome(UNKNOWN, 'shared-identity',
                       unknowns=('vantages-share-one-identity',),
                       contrary=('vantage-corroboration-is-not-independent',))
    return Outcome(OBSERVED, 'vantage-independent',
                   facts=({'code': 'vantage-independent', 'vantages': len(by_vantage)},))


def network_sleep_controller(ctx: Evidence) -> Outcome:
    rows = ctx.rows('network-sleep-controller')
    if not rows:
        return Outcome(ABSENT, 'sleep-controller-unrecorded',
                       unknowns=('sleep-controller-not-recorded',))
    for row in rows:
        labels = row['labels']
        controller = labels.get('controller')
        managed = labels.get('managed')
        if labels.get('shared_identity') is True or (controller is not None and controller == managed):
            return Outcome(UNKNOWN, 'shared-identity',
                           unknowns=('controller-reports-managed-identity',),
                           contrary=('power-state-evidence-cannot-be-attributed',))
        if not valid_id(controller) or not valid_id(managed):
            return Outcome(UNKNOWN, 'controller-unattributed',
                           unknowns=('sleep-controller-identity-unlabeled',))
    return Outcome(OBSERVED, 'controller-distinct',
                   facts=({'code': 'controller-distinct', 'samples': len(rows)},))


def network_link_state(ctx: Evidence) -> Outcome:
    rows = ctx.rows('network-links')
    if not rows:
        return Outcome(ABSENT, 'link-source-absent', unknowns=('link-state-not-recorded',))
    controller = ctx.rows('network-sleep-controller')
    if not controller or network_sleep_controller(ctx).status != OBSERVED:
        return gap('unattributable-device')
    state = controller[-1]['labels']
    if state.get('reachable') is not True:
        return gap('controller-unreachable')
    if state.get('sleeping') is True:
        return Outcome(UNKNOWN, 'sleeping', contrary=('scheduled-sleep',), unknowns=('device-unobserved',))
    latest = rows[-1]['labels']
    if latest.get('agent') is not True:
        return Outcome(PARTIAL, 'controller-only', unknowns=('no-agent-only-controller-visibility',),
                       facts=({'controller_reachable': True, 'reported_present': latest.get('present') is True},))
    if latest.get('state') not in ('up', 'down') or type(latest.get('healthy')) is not bool:
        return gap('equipment-health-unknown')
    if not latest['healthy']:
        return alert('equipment-unhealthy')
    if len(rows) >= 2 and latest.get('present') != rows[-2]['labels'].get('present'):
        if all(type(r['labels'].get('present')) is bool for r in rows[-2:]):
            return alert('appeared' if latest['present'] else 'disappeared')
    if latest.get('present') is not True:
        return gap('presence-unknown')
    if len(rows) > 1 and all(_number(r['labels'].get('flows')) for r in rows[-2:]):
        delta = latest['flows'] - rows[-2]['labels']['flows']
        if delta > 0:
            return Outcome(UNKNOWN, 'flow-change', facts=({'aggregate_increase': delta},),
                           unknowns=('aggregate-cannot-identify-actor',))
    down = [row for row in rows
            if row['labels'].get('state') == 'down' or row['labels'].get('ok') is False]
    if down:
        return Outcome(FINDING, 'link-down',
                       findings=({'code': 'link-down', 'links': len(down)},))
    if all(row['labels'].get('state') is None and row['labels'].get('ok') is None for row in rows):
        return Outcome(UNKNOWN, 'link-unreadable', unknowns=('link-state-unlabeled',))
    return Outcome(OBSERVED, 'link-state-observed',
                   facts=({'code': 'link-state-observed', 'links': len(rows)},))


def ai_outage(ctx: Evidence) -> Outcome:
    rows = ctx.rows('ai-health')
    if not rows:
        return Outcome(ABSENT, 'health-source-absent', unknowns=('inference-health-not-recorded',))
    flags = [row['labels'].get('ok') for row in rows]
    if any(flag is False for flag in flags):
        return Outcome(FINDING, 'ai-outage',
                       findings=({'code': 'ai-outage', 'samples': len(rows)},))
    if any(not isinstance(flag, bool) for flag in flags):
        return Outcome(UNKNOWN, 'health-unreadable', unknowns=('inference-health-unreadable',))
    if rows[-1]['labels'].get('model_available') is False:
        return alert('missing-model')
    if rows[-1]['labels'].get('model_available') is not True:
        return gap('unknown-model')
    return Outcome(OBSERVED, 'inference-healthy',
                   facts=({'code': 'inference-healthy', 'samples': len(rows)},))


def ai_route(ctx: Evidence) -> Outcome:
    route = ctx.metadata('ai_route')
    if not isinstance(route, Mapping):
        return Outcome(ABSENT, 'route-unrecorded', unknowns=('model-route-not-recorded',))
    required = ('provider', 'model_version', 'route_digest', 'weights_digest')
    missing = [key for key in required if not route.get(key)]
    if missing:
        return Outcome(UNKNOWN, 'route-unproven',
                       unknowns=tuple(f'route-field-missing:{key}' for key in missing))
    if not all(valid_id(route[key]) for key in required):
        return Outcome(UNKNOWN, 'route-unreadable', unknowns=('model-route-unreadable',))
    for field in ('member_digest', 'route_digest', 'auth_digest', 'model_version', 'weights_digest'):
        if not valid_id(route.get(field)) or not valid_id(route.get('expected_' + field)):
            return gap('unverified-' + field)
        if route[field] != route['expected_' + field]:
            if field in ('weights_digest', 'model_version') and route.get('planned') is True:
                return Outcome(UNKNOWN, 'planned-swap', contrary=('planned-model-swap',))
            return alert('changed-' + field)
    return Outcome(OBSERVED, 'route-recorded',
                   facts=({'code': 'route-recorded', 'provider': route['provider'],
                           'model_version': route['model_version'],
                           'route_present': True, 'weights_operator_metadata': True},))


def ai_tools(ctx: Evidence) -> Outcome:
    rows = ctx.rows('ai-tools')
    if len(rows) < 2:
        return Outcome(ABSENT, 'tools-needs-two-samples',
                       unknowns=('tool-order-needs-two-recorded-samples',))
    orders = [row['labels'].get('order') for row in rows]
    definitions = [row['labels'].get('definition') for row in rows]
    if any(not isinstance(order, list) for order in orders):
        return Outcome(UNKNOWN, 'tools-unreadable', unknowns=('tool-order-unreadable',))
    if (not all(valid_id(d) for d in definitions)
            or any(not all(valid_id(tool) for tool in order) or len(order) != len(set(order)) for order in orders)):
        return gap('definition-unverified')
    if set(orders[-1]) != set(orders[-2]):
        return alert('tool-set-change')
    changed = orders[-1] != orders[-2]
    redefined = definitions[-1] != definitions[-2]
    if redefined:
        return Outcome(FINDING, 'tool-definition-change',
                       findings=({'code': 'tool-definition-change', 'order_changed': changed},))
    if changed:
        return Outcome(OBSERVED, 'tool-reorder-only',
                       facts=({'code': 'tool-reorder-only', 'order_changed': True,
                               'definition_changed': False},))
    return Outcome(OBSERVED, 'tool-order-stable', facts=({'code': 'tool-order-stable'},))


def ai_capacity(ctx: Evidence) -> Outcome:
    rows = ctx.rows('ai-capacity')
    if not rows:
        return Outcome(ABSENT, 'capacity-source-absent', unknowns=('inference-capacity-not-recorded',))
    overshoot = 0
    seen = 0
    for row in rows:
        requested = row['labels'].get('requested_tokens')
        capacity = row['labels'].get('capacity_tokens')
        if not (_number(requested) and _number(capacity)) or capacity <= 0:
            return Outcome(UNKNOWN, 'capacity-unreadable', unknowns=('inference-capacity-unreadable',))
        seen += 1
        overshoot = max(overshoot, requested - capacity)
    queue = rows[-1]['labels'].get('queued')
    if not _number(queue) or queue < 0:
        return gap('queue-unknown')
    if queue > 0:
        return alert('queue-pressure', queued=queue)
    if overshoot > 0:
        return Outcome(FINDING, 'capacity-exceeded',
                       findings=({'code': 'capacity-exceeded', 'overshoot_tokens': overshoot},))
    return Outcome(OBSERVED, 'capacity-respected',
                   facts=({'code': 'capacity-respected', 'samples': seen},))


def ai_regression(ctx: Evidence) -> Outcome:
    rows = ctx.rows('ai-quality')
    if len(rows) < 3:
        return Outcome(ABSENT, 'regression-needs-three-windows',
                       unknowns=('quality-regression-needs-three-recorded-windows',))
    rates = [row.get('value') for row in rows[-3:]]
    scope = rows[-1]['labels']
    if any(r['labels'].get(k) != scope.get(k) for r in rows[-3:] for k in ('corpus', 'simulation')):
        return gap('quality-comparison-scope-changed')
    if (not all(_number(rate) and 0 <= rate <= 1 for rate in rates)
            or not all(r['labels'].get('measured') is True for r in rows[-3:])
            or len({r['timestamp'] for r in rows[-3:]}) != 3):
        return Outcome(UNKNOWN, 'quality-unreadable', unknowns=('quality-rate-unreadable',))
    if rates[2] < rates[1] < rates[0]:
        return Outcome(FINDING, 'quality-regression',
                       findings=({'code': 'quality-regression', 'rates': rates,
                                  'simulation': scope.get('simulation')},))
    return Outcome(OBSERVED, 'quality-stable',
                   facts=({'code': 'quality-stable', 'first': rates[0], 'last': rates[2],
                           'simulation': scope.get('simulation')},))


def valid_id(value):
    return isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,127}', value) is not None


def gap(reason):
    return Outcome(PARTIAL, reason, unknowns=(reason,))


def alert(code, **facts):
    return Outcome(FINDING, code, findings=({'code': code, **facts},))


def dependencies(ctx):
    edges = ctx.metadata('dependencies')
    if edges is None:
        return set()
    if not isinstance(edges, list) or not all(isinstance(e, dict) for e in edges):
        raise InvestigationError('invalid_edges')
    return {canonical_identifier(e.get('caller')) for e in edges
            if e.get('kind') == 'declared' and e.get('uses') == ctx.recording.subject}


def storage_protection(ctx):
    jobs = ctx.rows('backup-job')
    usage = ctx.rows('storage-capacity')
    facts, problems, gaps = [], [], []
    if not jobs or jobs[-1]['labels'].get('expected') is not True:
        gaps.append('schedule-unknown')
    else:
        state = jobs[-1]['labels'].get('state')
        if state in ('missed', 'failed', 'slow'):
            problems.append({'code': 'backup-' + state})
        elif state == 'success':
            facts.append({'code': 'job-completed'})
        else:
            gaps.append('completion-unknown')
    if (len(usage) < 2 or usage[0]['timestamp'] == usage[-1]['timestamp']
            or usage[0]['labels'] != usage[-1]['labels']
            or not all(_number(r.get('value')) and 0 <= r['value'] <= 100 for r in usage)):
        gaps.append('capacity-trend-unknown')
    else:
        growth = usage[-1]['value'] - usage[0]['value']
        facts.append({'used_percent_change': growth})
        if growth > 0 and usage[-1]['value'] >= 90:
            problems.append({'code': 'capacity-pressure'})
    return Outcome(FINDING if problems else PARTIAL if gaps else OBSERVED, 'protection-and-usage',
                   facts=tuple(facts), findings=tuple(problems), unknowns=tuple(gaps))


def service_impact(ctx):
    inside = ctx.rows('service-inside')
    if not inside or type(inside[-1]['labels'].get('ok')) is not bool:
        return gap('internal-health-unknown')
    callers = dependencies(ctx)
    change = ctx.metadata('service_change')
    facts = {'inside_ok': inside[-1]['labels']['ok'], 'dependent_callers': sorted(callers),
             'change': change if valid_id(change) else None}
    if not facts['inside_ok']:
        return alert('inside-failure', **facts)
    failures = [r for s in ('dns', 'tls', 'http', 'path') for r in ctx.rows('service-' + s)
                if r['labels'].get('ok') is False]
    return Outcome(OBSERVED if callers and facts['change'] else PARTIAL, 'impact', facts=(facts,),
                   unknowns=() if callers and facts['change'] else ('change-or-dependencies-unknown',),
                   contrary=('internal-check-passed',) if failures else ())


def agent_retry_approval(ctx):
    events = ctx.rows('agent-events')
    usage = ctx.rows('agent-usage')
    if not events or not usage:
        return gap('agent-activity-unmeasured')
    if any(not valid_id(r['labels'].get('session')) for r in events + usage):
        return gap('agent-session-unknown')
    sessions = {r['labels']['session'] for r in events + usage}
    if len(sessions) != 1:
        return gap('mixed-agent-sessions')
    calls = {}
    for row in events:
        data = row['labels']
        key = data.get('event_id')
        if not valid_id(key) or data.get('kind') not in ('call', 'failure', 'retry', 'progress', 'approval', 'stall'):
            return gap('agent-events-unreadable')
        if key in calls and calls[key] != data:
            return gap('conflicting-retry')
        calls.setdefault(key, data)
    kinds = [data['kind'] for data in calls.values()]
    if kinds[-1] == 'approval' or events[-1]['labels'].get('planned') is True:
        return Outcome(UNKNOWN, 'expected-wait', contrary=('approval-or-planned-work',))
    signals = []
    tools = [d.get('tool') for d in calls.values() if d['kind'] in ('call', 'retry', 'failure')]
    if any(tools.count(t) >= 3 for t in set(t for t in tools if valid_id(t))):
        signals.append('repeated-calls')
    if kinds.count('failure') >= 2:
        signals.append('repeated-failures')
    if kinds[-1] == 'stall' or (kinds[-1] != 'progress'
                               and (instant(events[-1]['timestamp']) - instant(events[0]['timestamp'])
                                    ).total_seconds() >= 600 and 'progress' not in kinds):
        signals.append('stalled')
    last = usage[-1]['labels']
    if (not all(_number(last.get(k)) for k in ('tokens', 'baseline'))
            or last['baseline'] <= 0 or last['tokens'] < 0):
        return gap('usage-baseline-unmeasured')
    if last['tokens'] >= 3 * last['baseline']:
        signals.append('usage-shift')
    facts = {'signals': signals, 'agent_session': next(iter(sessions)), 'unique_events': len(calls)}
    if len(signals) >= 2:
        return alert('corroborated-stall' if 'stalled' in signals else 'corroborated-activity', **facts)
    return Outcome(UNKNOWN if signals else OBSERVED, 'agent-activity', facts=(facts,),
                   unknowns=('single-signal',) if signals else ())


def agent_usage_capability(ctx):
    capability = ctx.metadata('ai_capability')
    usage = ctx.rows('agent-usage')
    events = ctx.rows('agent-events')
    if not isinstance(capability, dict) or not usage or not events:
        return gap('capability-unmeasured')
    allowed = capability.get('allowed')
    if not isinstance(allowed, list) or not all(valid_id(t) for t in allowed):
        return gap('capability-unknown')
    if any(r['labels'].get('session') != capability.get('session') for r in usage + events):
        return gap('capability-session-mismatch')
    if not valid_id(capability.get('session')):
        return gap('capability-session-unknown')
    if any(r['labels'].get('tool') not in allowed for r in usage + events if valid_id(r['labels'].get('tool'))):
        return alert('unexpected-capability', agent_session=capability['session'])
    return Outcome(OBSERVED, 'declared-capabilities')


def software_running_version(ctx: Evidence) -> Outcome:
    rows = ctx.rows('software-runtime')
    if not rows:
        return Outcome(ABSENT, 'runtime-unrecorded', unknowns=('running-version-not-recorded',))
    labels = rows[-1]['labels']
    package, version = labels.get('package'), labels.get('version')
    if not all(valid_id(labels.get(k)) for k in ('package', 'ecosystem', 'service')):
        return Outcome(UNKNOWN, 'package-unrecorded', unknowns=('running-package-not-recorded',))
    if version is None:
        return Outcome(UNKNOWN, 'version-name-only', unknowns=('running-version-name-only',))
    if _version_key(version) is None:
        return Outcome(UNKNOWN, 'version-unreadable', unknowns=('running-version-unreadable',))
    return Outcome(OBSERVED, 'version-recorded',
                   facts=({'code': 'version-recorded', 'package': package, 'version': version,
                           'at': rows[-1]['timestamp']},))


def software_osv(ctx):
    runtime = ctx.rows('software-runtime')
    advisories = ctx.rows('osv-advisories')
    if not runtime or not advisories or software_running_version(ctx).status != OBSERVED:
        return gap('running-version-or-advisory-unknown')
    running = runtime[-1]['labels']
    if any(r['timestamp'] == runtime[-1]['timestamp'] and r['labels'] != running for r in runtime):
        return gap('ambiguous-running-version')
    version = _version_key(running['version'])
    findings, facts, gaps = [], [], []
    if len(runtime) > 1 and runtime[-2]['labels'].get('service') != running['service']:
        facts.append({'code': 'service-migration', 'current': running['service']})
    compared = False
    for row in advisories:
        record = row['labels']
        identifier = record.get('id')
        if not all(valid_id(record.get(k)) for k in ('package', 'ecosystem', 'id')):
            gaps.append('name-only-or-unidentified')
            continue
        if any(record[k] != running[k] for k in ('package', 'ecosystem')):
            continue
        # A withdrawal is a claim by the authoritative feed, so freshness and provenance are
        # read before it is believed. A stale fetch or a record from another source cannot clear
        # an advisory: the gap stays visible and the package is not called clean.
        withdrawn = record.get('withdrawn', False)
        if not record.get('published') or not record.get('fetched'):
            gaps.append('advisory-undated')
            continue
        fetched = instant(record['fetched'])
        if (not 0 <= (ctx.recording.end - fetched).total_seconds() <= 86400
                or instant(record['published']) > fetched):
            gaps.append('feed-stale-or-inconsistent')
            continue
        if (record.get('source') != 'OSV' or type(withdrawn) is not bool
                or record['ecosystem'] not in ('npm', 'PyPI')):
            gaps.append('unverified-advisory')
            continue
        if withdrawn:
            compared = True
            facts.append({'advisory': identifier, 'verdict': 'withdrawn'})
            continue
        # Each row is one interval or one exact version. Never collapse to the first fix.
        lower = _version_key(record.get('introduced'))
        upper = _version_key(record.get('fixed', record.get('last_affected')))
        if 'exact' in record and any(k in record for k in ('introduced', 'fixed', 'last_affected')):
            gaps.append('ambiguous-range')
            continue
        if 'exact' in record and _version_key(record['exact']) is not None:
            hit = version == _version_key(record['exact'])
        elif (lower is None or ('fixed' in record and 'last_affected' in record)
              or (('fixed' in record or 'last_affected' in record) and (upper is None or upper < lower))):
            gaps.append('unverified-range')
            continue
        else:
            hit = lower <= version and (upper is None or version < upper
                                        or ('last_affected' in record and version == upper))
        compared = True
        if hit:
            findings.append({'code': 'malicious-package' if identifier.startswith('MAL-') else 'affected-version',
                             'service': running['service'], 'package': running['package'],
                             'version': running['version'], 'known_exploited': record.get('kev_id') == identifier
                             and identifier.startswith('CVE-'), 'advisory': identifier,
                             'observed': runtime[-1]['timestamp'], 'published': record['published'],
                             'next': 'Review the advisory and verify the running build against the fixed release.'})
        else:
            facts.append({'advisory': identifier, 'verdict': 'outside-interval'})
    if not compared:
        gaps.append('no-applicable-range')
    return Outcome(FINDING if findings else PARTIAL if gaps else OBSERVED, 'version-check',
                   findings=tuple(findings), facts=tuple(facts), unknowns=tuple(gaps))


def software_detector_context(ctx):
    data = ctx.metadata('detector_context')
    if not isinstance(data, dict) or data.get('approved') is not True:
        return gap('no-approved-detector-evidence')
    if set(data) != {'approved', 'actor', 'confidence', 'source_limit', 'rule', 'resource_id', 'at', 'matches'}:
        raise InvestigationError('invalid_detector_context')
    if (data['resource_id'] != ctx.recording.subject
            or not ctx.recording.start <= instant(data['at']) < ctx.recording.end
            or not all(valid_id(data[k]) for k in ('actor', 'confidence', 'source_limit', 'rule'))
            or type(data['matches']) is not int or data['matches'] < 0):
        return gap('detector-unattributed')
    if data['matches']:
        return Outcome(UNKNOWN, 'review-detector', facts=(dict(data),),
                       unknowns=('detector-match-does-not-establish-exploitation',))
    return Outcome(OBSERVED, 'recorded-detector', facts=(dict(data),))


#: One function per approved detector identity. The runner refuses a package naming an identity this
#: table does not implement, and a table entry the library does not name is unreachable rather than
#: silently available.
DETECTORS = {
    'storage.trend-delta': storage_trend,
    'storage.backup-hypothesis': storage_backup_hypothesis,
    'storage.protection': storage_protection,
    'storage.restore': storage_restore,
    'storage.coverage': storage_coverage,
    'storage.caller-attribution': storage_caller_attribution,
    'service.dns': _probe('dns', 'service-dns'),
    'service.tls': _probe('tls', 'service-tls'),
    'service.http': _probe('http', 'service-http'),
    'service.path': _probe('path', 'service-path'),
    'service.impact': service_impact,
    'service.heartbeat': service_heartbeat,
    'service.vantage-identity': service_vantage_identity,
    'network.sleep-controller': network_sleep_controller,
    'network.link-state': network_link_state,
    'ai.outage': ai_outage,
    'ai.route': ai_route,
    'ai.tools': ai_tools,
    'ai.capacity': ai_capacity,
    'ai.regression': ai_regression,
    'agent.retry-approval': agent_retry_approval,
    'agent.usage-capability': agent_usage_capability,
    'software.running-version': software_running_version,
    'software.osv': software_osv,
    'software.detector-context': software_detector_context,
}
