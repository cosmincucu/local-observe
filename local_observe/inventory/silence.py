"""Decide each declared host's silence outcome from the inheritance preview, offline.

Every field is read from :func:`local_observe.inventory.inheritance.resolve`, so this module
never repeats the precedence order. Nothing is discovered, written or delivered: the result is a
deterministic, JSON-compatible decision report that an operator can review before adoption.

An alert identifies its series by ``resource_id`` by default. An alternative label requires
a directly declared value and independent evidence for that host and metric.
"""
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from .inheritance import _Context, _resolve, _validated
from .validation import InvalidInventory, alias_key

HOST_KIND = 'host'
GROUP_KIND = 'group'
ALERT_VERDICT = 'alert'
OFF_VERDICT = 'off'
IDENTIFY_BY = 'resource_id'

# Preserve exact integer seconds across JSON consumers.
MAX_MISSING_FOR_SECONDS = 2**53 - 1

#: The only names ``silence_alert`` may carry. Anything else is refused instead of ignored.
_SILENCE_FIELDS = frozenset({
    'verdict', 'rule', 'identify_by', 'metric', 'severity', 'lane', 'missing_for_seconds',
    'reason', 'category', 'value',
})

#: The only fields one label evidence record may carry, all nonblank text.
_EVIDENCE_FIELDS = frozenset({'metric', 'identify_by', 'value'})


def _text(settings: dict[str, Any], name: str) -> str:
    value = settings.get(name)
    if not isinstance(value, str) or not value.strip():
        raise InvalidInventory(f'Silence preview: {name} must be nonblank text')
    return value


def _identity(settings: dict[str, Any]) -> None:
    if settings.get('identify_by') != IDENTIFY_BY:
        raise InvalidInventory('Silence preview: identify_by must be resource_id')


def _deadline(settings: dict[str, Any]) -> int:
    value = settings.get('missing_for_seconds')
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= MAX_MISSING_FOR_SECONDS:
        raise InvalidInventory(
            'Silence preview: missing_for_seconds must be a positive integer deadline of at most '
            f'{MAX_MISSING_FOR_SECONDS} seconds')
    return value


def _declared_hosts(document: dict[str, Any]) -> list[dict[str, Any]]:
    """The ordinary host records, refusing a document this preview cannot decide completely."""
    hosts: list[dict[str, Any]] = []
    for resource in document['resources']:
        if resource['kind'] == GROUP_KIND:
            continue
        if resource['kind'] != HOST_KIND:
            raise InvalidInventory('Silence preview: only declared host resources are supported')
        hosts.append(resource)
    if not hosts:
        raise InvalidInventory('Silence preview: the document declares no host resource')
    return hosts


def _direct_value(context: _Context, host_id: str, value: str) -> None:
    """Refuse an alternative label value that the host's own overlay does not declare."""
    overlay = context.resource_overlays.get(host_id, {})
    properties = overlay.get('properties', {}) if isinstance(overlay, Mapping) else {}
    alert = properties.get('silence_alert')
    if not isinstance(alert, Mapping) or alert.get('value') != value:
        raise InvalidInventory(
            'Silence preview: only a direct resource overlay may declare an alternative label value')


def _replaces_opt_out(context: _Context, by_id: dict, host_id: str) -> bool:
    """Only a complete, direct alternative alert can supersede an inherited opt-out."""
    overlay = context.resource_overlays.get(host_id, {})
    direct = overlay.get('properties', {}).get('silence_alert', {})
    if (set(direct) != _SILENCE_FIELDS - {'reason', 'category'}
            or direct['verdict'] != ALERT_VERDICT or direct['identify_by'] == IDENTIFY_BY):
        return False
    # Resolve without the direct declaration to distinguish an actual opt-out
    # from a conflicting alert. Keep the host's own profile defaults.
    inherited = dict(context.resource_overlays)
    inherited[host_id] = {**overlay, 'properties': {}}
    lower = _resolve(replace(context, resource_overlays=inherited), by_id, host_id)
    previous = lower.get('silence_alert', {})
    return (previous.get('verdict') == OFF_VERDICT
            and len(_text(previous, 'reason').strip()) >= 12
            and bool(_text(previous, 'category')))


def _stamp_alias(value: Any) -> str:
    """The normalized hostname an alias stamp is keyed by, using the declaration's own rules."""
    if not isinstance(value, str):
        raise InvalidInventory('Silence preview: stamps must map hostname aliases to resource UUIDs')
    try:
        _, _, normalized = alias_key({'type': 'hostname', 'value': value})
    except InvalidInventory as exc:
        raise InvalidInventory('Silence preview: a stamp key is not a hostname alias') from exc
    return normalized


def _host_stamps(stamps: Mapping[Any, Any], hosts: list[dict[str, Any]], required: set[str]) -> None:
    """Check the caller's alias stamps agree with the declared hostname aliases and UUIDs."""
    hosts_by_id = {host['id']: host for host in hosts}
    owners: dict[str, str] = {}
    for alias, resource_id in stamps.items():
        key = _stamp_alias(alias)
        if key in owners:
            raise InvalidInventory('Silence preview: stamps repeat a hostname alias')
        if not isinstance(resource_id, str) or resource_id not in hosts_by_id:
            raise InvalidInventory('Silence preview: a stamp does not name a declared host resource')
        owners[key] = resource_id

    declared: set[str] = set()
    for host in hosts:
        aliases = [_stamp_alias(alias['value']) for alias in host['aliases']
                   if alias['type'] == 'hostname']
        if not aliases and host['id'] in required:
            raise InvalidInventory('Silence preview: a declared host has no hostname alias')
        declared.update(aliases)
        if host['id'] in required and not any(key in owners for key in aliases):
            raise InvalidInventory('Silence preview: alerting host has no stamp')
        for key in aliases:
            if key in owners and owners[key] != host['id']:
                raise InvalidInventory('Silence preview: a stamp names a different resource')
    if set(owners) - declared:
        raise InvalidInventory('Silence preview: a stamp names an undeclared hostname alias')


def _check_label(record: Any, settings: dict[str, Any]) -> None:
    """Match caller-supplied evidence without including its contents in errors."""
    if not isinstance(record, Mapping) or set(record) != _EVIDENCE_FIELDS:
        raise InvalidInventory('Silence preview: expected label evidence with metric, identify_by and value')
    for name in _EVIDENCE_FIELDS:
        if not isinstance(record[name], str) or record[name] != settings[name]:
            raise InvalidInventory('Silence preview: label evidence does not match the declared series')


def preview(document: dict[str, Any], stamps: Mapping[str, str], *,
            label_evidence: Mapping[str, Mapping[str, str]] | None = None
            ) -> dict[str, list[dict[str, Any]]]:
    """Report each declared host's silence decision and the neutral rule membership.

    *stamps* maps a declared hostname alias to the UUID it identifies. The declaration itself is
    never modified. ``verdict: alert`` yields an alerting row with a bounded deadline, and
    ``verdict: off`` a non-alerting row with its reason and category. Rules are grouped by name
    with their neutral settings and sorted resource IDs; nothing carries a delivery target.

    An alert whose effective ``identify_by`` is an alternative metric label must declare its value
    in the host's own ``monitoring.resources`` overlay, and *label_evidence* must independently
    record that host UUID with the effective metric, label and value. A stamp is still checked as
    evidence of the host itself but never substitutes for label evidence; a ``resource_id`` alert
    keeps a required stamp and may not declare a value.
    """
    if not isinstance(stamps, Mapping):
        raise InvalidInventory('Silence preview: stamps must map hostname aliases to resource UUIDs')
    if label_evidence is not None and not isinstance(label_evidence, Mapping):
        raise InvalidInventory('Silence preview: label evidence must map host UUIDs to a record')
    context, by_id = _validated(document)
    hosts = _declared_hosts(document)
    evidence = {} if label_evidence is None else label_evidence
    if set(evidence) - {host['id'] for host in hosts}:
        raise InvalidInventory('Silence preview: label evidence names an undeclared host')
    required: set[str] = set()
    rows: list[dict[str, Any]] = []
    rules: dict[str, dict[str, Any]] = {}
    subjects: set[tuple[str, str]] = set()
    series: set[tuple[str, str, str]] = set()
    for host in hosts:
        host_id = host['id']
        settings = _resolve(context, by_id, host_id).get('silence_alert')
        if not isinstance(settings, dict):
            raise InvalidInventory('Silence preview: silence_alert is not declared for a host')
        if set(settings) - _SILENCE_FIELDS:
            raise InvalidInventory('Silence preview: silence_alert has an unknown field')
        verdict = settings.get('verdict')
        if verdict == OFF_VERDICT:
            if host_id in evidence:
                raise InvalidInventory('Silence preview: non-alerting host has label evidence')
            reason = _text(settings, 'reason').strip()
            if len(reason) < 12:
                raise InvalidInventory('Silence preview: reason needs at least 12 characters')
            category = _text(settings, 'category')
            if 'value' in settings:
                raise InvalidInventory(
                    'Silence preview: a non-alerting verdict must not declare a label value')
            if 'missing_for_seconds' in settings:
                _deadline(settings)
            for name in ('metric', 'severity', 'lane'):
                if name in settings:
                    _text(settings, name)
            if 'identify_by' in settings:
                _identity(settings)
            rows.append({'id': host_id, 'name': host['name'], 'verdict': 'not-alerting',
                         'reason': reason, 'category': category})
            continue
        if verdict != ALERT_VERDICT:
            raise InvalidInventory('Silence preview: silence_alert verdict is missing or unsupported')
        if ('reason' in settings or 'category' in settings) and not _replaces_opt_out(
                context, by_id, host_id):
            raise InvalidInventory(
                'Silence preview: an alerting verdict must not declare a reason or category')
        rule = _text(settings, 'rule')
        label = _text(settings, 'identify_by')
        metric = _text(settings, 'metric')
        neutral = {'identify_by': label, 'metric': metric, 'severity': _text(settings, 'severity'),
                   'lane': _text(settings, 'lane'), 'missing_for_seconds': _deadline(settings)}
        value = None
        if label == IDENTIFY_BY:
            if 'value' in settings:
                raise InvalidInventory('Silence preview: a resource_id alert must not declare a value')
            if host_id in evidence:
                raise InvalidInventory('Silence preview: evidence requires an alternative label')
            required.add(host_id)
        else:
            value = _text(settings, 'value')
            _direct_value(context, host_id, value)
            _check_label(evidence.get(host_id), settings)

        entry = rules.setdefault(rule, {'settings': neutral, 'resources': [], 'values': {}})
        if entry['settings'] != neutral:
            raise InvalidInventory('Silence preview: a rule name has inconsistent neutral settings')
        subject = (rule, host['name'])
        if subject in subjects:
            raise InvalidInventory('Silence preview: duplicate host name within a rule')
        subjects.add(subject)
        row = {'id': host['id'], 'name': host['name'], 'verdict': 'alerting', 'rule': rule,
               'deadline': neutral.copy()}
        if value is not None:
            key = (metric, label, value)
            if key in series:
                raise InvalidInventory('Silence preview: alternative label repeats a series')
            series.add(key)
            entry['values'][host_id] = value
            row['value'] = value
        entry['resources'].append(host_id)
        rows.append(row)

    _host_stamps(stamps, hosts, required)
    report_rules: list[dict[str, Any]] = []
    for name, entry in sorted(rules.items()):
        item: dict[str, Any] = {'rule': name, 'settings': entry['settings'],
                                'resources': sorted(entry['resources'])}
        if entry['values']:
            item['values'] = {key: entry['values'][key] for key in sorted(entry['values'])}
        report_rules.append(item)

    return {
        'resources': sorted(rows, key=lambda row: row['id']),
        'rules': report_rules,
    }
