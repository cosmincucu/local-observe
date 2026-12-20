"""Six selectable investigations, and the bounded vocabulary they are allowed to use.

An investigation here is a **definition**, not a script. It names the recorded sources it needs, the
read-only contextual steps it may take, the detectors that judge those steps, the views an operator
reads, the proof an answer must carry, and the questions it deliberately never answers. Nothing in a
definition names a host, a credential, a path or a command, so a definition travels with the product
and selection stays independent of any private override.

The vocabulary is closed on purpose. A step is one approved capability in :data:`APPROVED_CAPABILITIES`
and every one of them reads already-recorded evidence: no network, no filesystem, no credential, no
write. A detector is one approved identity in :data:`DETECTOR_IDS`, implemented in
:mod:`.detectors`. A view is one of :data:`VIEW_IDS`. A proof reference is ``step:<id>``,
``detector:<id>`` or ``view:<id>`` and must name something the same definition declares. A definition
that names anything else is refused when :func:`catalog` is read, so a typo is a load error rather than
an investigation that silently answered nothing.

"""
from __future__ import annotations

import copy
import re
from typing import Any

from .errors import InvestigationError

#: Every capability a step may name. Each one reads recorded evidence only (see :mod:`.evidence`).
APPROVED_CAPABILITIES: tuple[str, ...] = (
    'store.query-metric',
    'store.query-logs',
    'store.coverage',
    'inventory.resolve',
    'backup.catalog',
    'backup.restore-verify',
    'service.probe-dns',
    'service.probe-tls',
    'service.probe-http',
    'service.probe-path',
    'service.heartbeat',
    'network.sleep-controller',
    'network.link-state',
    'ai.health',
    'ai.route',
    'ai.tools',
    'ai.capacity',
    'ai.quality',
    'ai.capability',
    'ai.usage',
    'agent.events',
    'software.version',
    'osv.advisory',
    'detector.context',
)

#: Every detector a package may name. :mod:`.detectors` holds one function per identity.
DETECTOR_IDS: tuple[str, ...] = (
    'storage.trend-delta',
    'storage.backup-hypothesis',
    'storage.protection', 'storage.restore',
    'storage.coverage',
    'storage.caller-attribution',
    'service.dns',
    'service.tls',
    'service.http',
    'service.path',
    'service.heartbeat',
    'service.impact', 'service.vantage-identity',
    'network.sleep-controller',
    'network.link-state',
    'ai.outage',
    'ai.route',
    'ai.tools',
    'ai.capacity',
    'ai.regression',
    'agent.retry-approval',
    'agent.usage-capability',
    'software.running-version',
    'software.osv',
    'software.detector-context',
)

#: The four views every package may render. ``unknowns`` is where a hypothesis and a gap are listed,
#  never where a clean verdict is inferred from silence.
VIEW_IDS: tuple[str, ...] = ('timeline', 'evidence', 'unknowns', 'decision')

#: The recorded source each approved step may read. A context-only step reads no observation and is
#  listed with an empty tuple. :func:`_validate_definition` still requires every ``requires`` entry to
#  be readable by a declared step, so a detector cannot consume a source the package did not declare.
STEP_SOURCES: dict[str, tuple[str, ...]] = {
    'store.query-metric': ('latency', 'storage-capacity', 'disk-queue'),
    'store.query-logs': ('caller',),
    'store.coverage': (),
    'inventory.resolve': (),
    'backup.catalog': ('backup-job',),
    'backup.restore-verify': ('restore-verify',),
    'service.probe-dns': ('service-dns',),
    'service.probe-tls': ('service-tls',),
    'service.probe-http': ('service-http',),
    'service.probe-path': ('service-path',),
    'service.heartbeat': ('service-heartbeat', 'service-inside'),
    'network.sleep-controller': ('network-sleep-controller',),
    'network.link-state': ('network-links',),
    'ai.health': ('ai-health',),
    'ai.route': (),
    'ai.tools': ('ai-tools',),
    'ai.capacity': ('ai-capacity',),
    'ai.quality': ('ai-quality',),
    'ai.capability': (),
    'ai.usage': ('agent-usage',),
    'agent.events': ('agent-events',),
    'software.version': ('software-runtime',),
    'osv.advisory': ('osv-advisories',),
    'detector.context': (),
}

#: The context keys an approved step may read from the recording. Context is not a source: it is the
#  metadata a recording already carries (a backup catalogue, a route receipt, a migration note).
STEP_CONTEXT: dict[str, tuple[str, ...]] = {
    'store.coverage': ('missing',),
    'inventory.resolve': ('dependencies', 'slow_callers'),
    'backup.catalog': ('backup_started', 'prior_backups'),
    'ai.route': ('ai_route',),
    'service.heartbeat': ('service_change', 'dependencies', 'vantages'),
    'ai.capability': ('ai_capability',),
    'detector.context': ('detector_context',),
}

#: Fields every definition must carry, and no other field may appear. A missing field is named. An
#  extra field is refused rather than ignored, because an ignored field is a claim nobody validated.
DEFINITION_KEYS: frozenset[str] = frozenset({
    'title', 'requires', 'limits', 'cost', 'version', 'steps', 'detectors', 'applicability',
    'views', 'rollback', 'proof', 'unanswered',
})

MAX_REQUIRES = 16
MAX_STEPS = 8
MAX_DETECTORS = 8
MAX_PROOF = 12
MAX_UNANSWERED = 8
#: Bounded prose fields. A definition is read by an operator, not generated, so a paragraph is enough.
MAX_TEXT = 400
#: Bounded identifier shape for a package, source, step, detector or view name.
LABEL = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}')


def _label(value: Any) -> str:
    if not isinstance(value, str) or LABEL.fullmatch(value) is None:
        raise InvestigationError('invalid_label')
    return value


def _text(value: Any) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_TEXT:
        raise InvestigationError('invalid_text')
    return value


def _sequence(value: Any, code: str) -> list:
    if not isinstance(value, list):
        raise InvestigationError(code)
    return list(value)


def _validate_definition(name: str, definition: Any) -> dict[str, Any]:
    """Return one validated, detached definition, refusing every defect by its field name."""
    _label(name)
    if not isinstance(definition, dict):
        raise InvestigationError('invalid_definition', name)
    missing = DEFINITION_KEYS - set(definition)
    if missing:
        raise InvestigationError('missing_definition_field', sorted(missing)[0])
    extra = set(definition) - DEFINITION_KEYS
    if extra:
        raise InvestigationError('unknown_definition_field', sorted(extra, key=str)[0])

    result: dict[str, Any] = {'title': _text(definition['title']),
                              'limits': _text(definition['limits']),
                              'cost': _text(definition['cost']),
                              'applicability': _text(definition['applicability']),
                              'rollback': _text(definition['rollback'])}

    requires = _sequence(definition['requires'], 'invalid_requires')
    if not 1 <= len(requires) <= MAX_REQUIRES:
        raise InvestigationError('invalid_requires', len(requires))
    result['requires'] = [_label(source) for source in requires]
    if len(set(result['requires'])) != len(result['requires']):
        raise InvestigationError('duplicate_source')

    version = definition['version']
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise InvestigationError('invalid_version')
    result['version'] = version

    steps = _sequence(definition['steps'], 'invalid_steps')
    if not 1 <= len(steps) <= MAX_STEPS:
        raise InvestigationError('invalid_steps', len(steps))
    result['steps'] = [_label(step) for step in steps]
    if len(set(result['steps'])) != len(result['steps']):
        raise InvestigationError('duplicate_step')
    for step in result['steps']:
        if step not in APPROVED_CAPABILITIES:
            raise InvestigationError('unapproved_capability', step)
    readable = {source for step in result['steps'] for source in STEP_SOURCES[step]}
    for source in result['requires']:
        if source not in readable:
            raise InvestigationError('unreadable_source', source)

    detectors = _sequence(definition['detectors'], 'invalid_detectors')
    if not 1 <= len(detectors) <= MAX_DETECTORS:
        raise InvestigationError('invalid_detectors', len(detectors))
    result['detectors'] = [_label(detector) for detector in detectors]
    if len(set(result['detectors'])) != len(result['detectors']):
        raise InvestigationError('duplicate_detector')
    for detector in result['detectors']:
        if detector not in DETECTOR_IDS:
            raise InvestigationError('unapproved_detector', detector)

    views = _sequence(definition['views'], 'invalid_views')
    if not 1 <= len(views) <= len(VIEW_IDS):
        raise InvestigationError('invalid_views', len(views))
    result['views'] = [_label(view) for view in views]
    if len(set(result['views'])) != len(result['views']):
        raise InvestigationError('duplicate_view')
    for view in result['views']:
        if view not in VIEW_IDS:
            raise InvestigationError('unapproved_view', view)

    proof = _sequence(definition['proof'], 'invalid_proof')
    if not 1 <= len(proof) <= MAX_PROOF:
        raise InvestigationError('invalid_proof', len(proof))
    result['proof'] = []
    for reference in proof:
        if not isinstance(reference, str):
            raise InvestigationError('invalid_proof_reference')
        if reference.count(':') != 1:
            raise InvestigationError('invalid_proof_reference', reference)
        kind, identifier = reference.split(':')
        if kind not in ('step', 'detector', 'view'):
            raise InvestigationError('invalid_proof_reference', reference)
        declared = {'step': result['steps'], 'detector': result['detectors'], 'view': result['views']}[kind]
        try:
            _label(identifier)
        except InvestigationError as exc:
            raise InvestigationError('invalid_proof_reference', reference) from exc
        if identifier not in declared:
            raise InvestigationError('invalid_proof_reference', reference)
        result['proof'].append(reference)
    if len(set(result['proof'])) != len(result['proof']):
        raise InvestigationError('duplicate_proof_reference')

    unanswered = _sequence(definition['unanswered'], 'invalid_unanswered')
    if not 1 <= len(unanswered) <= MAX_UNANSWERED:
        raise InvestigationError('invalid_unanswered', len(unanswered))
    result['unanswered'] = [_text(text) for text in unanswered]
    if len(set(result['unanswered'])) != len(result['unanswered']):
        raise InvestigationError('duplicate_unanswered')
    if set(result['requires']) != readable or not any(p.startswith('detector:') for p in proof):
        raise InvestigationError('incomplete_proof')
    return result


#: The library. Order is the order an operator reads and the order replay renders, and it is fixed here
#  rather than derived from a directory listing so two installs answer the same selection identically.
CATALOG: dict[str, dict[str, Any]] = {
    'storage-backup': {
        'title': 'Storage write trend, backup overlap and restore proof',
        'requires': ['latency', 'caller', 'restore-verify', 'storage-capacity', 'disk-queue', 'backup-job'],
        'limits': ('A trend needs two recorded latency samples. A backup start near a slow sample is a '
                   'hypothesis, never causation. Per-disk queue depth is partial when the recording omits it.'),
        'cost': 'Six bounded local reads, no network and no writes.',
        'version': 1,
        'steps': ['store.query-metric', 'store.query-logs', 'store.coverage', 'inventory.resolve',
                  'backup.catalog', 'backup.restore-verify'],
        'detectors': ['storage.trend-delta', 'storage.backup-hypothesis', 'storage.protection', 'storage.restore',
                      'storage.coverage', 'storage.caller-attribution'],
        'applicability': 'A declared storage service with a latency series and an optional backup catalogue.',
        'views': ['timeline', 'evidence', 'unknowns', 'decision'],
        'rollback': 'Remove the package from the selection. Replay writes nothing, so no state is to restore.',
        'proof': ['step:store.query-metric', 'step:backup.catalog', 'detector:storage.trend-delta',
                  'detector:storage.caller-attribution', 'view:decision'],
        'unanswered': ['whether the backup caused the write latency',
                       'per-disk queue depth when the recording omits it',
                       'whether a restore was ever rehearsed before this recording'],
    },
    'service-reliability': {
        'title': 'Service reachability from independent vantages',
        'requires': ['service-dns', 'service-tls', 'service-http', 'service-path', 'service-heartbeat',
                     'service-inside'],
        'limits': ('Each probe answers for the vantage that recorded it. One vantage is an unanswered '
                   'check, and two vantages sharing one identity cannot corroborate each other.'),
        'cost': 'Five bounded local reads, no network and no writes.',
        'version': 1,
        'steps': ['service.probe-dns', 'service.probe-tls', 'service.probe-http', 'service.probe-path',
                  'service.heartbeat'],
        'detectors': ['service.dns', 'service.tls', 'service.http', 'service.path', 'service.heartbeat',
                      'service.impact', 'service.vantage-identity'],
        'applicability': 'A declared service with recorded probe results and a heartbeat series.',
        'views': ['timeline', 'evidence', 'unknowns', 'decision'],
        'rollback': 'Remove the package from the selection. No probe is re-run and nothing is written.',
        'proof': ['step:service.probe-dns', 'step:service.heartbeat', 'detector:service.dns',
                  'detector:service.heartbeat', 'view:decision'],
        'unanswered': ['whether a failed probe is local to its vantage or true of the service',
                       'the serving path when only one vantage recorded it'],
    },
    'network-equipment': {
        'title': 'Network link state without a borrowed identity',
        'requires': ['network-sleep-controller', 'network-links'],
        'limits': ('The sleep controller must report its own identity. When it reports the managed '
                   'device identity, power-state evidence cannot be attributed and stays unknown.'),
        'cost': 'Two bounded local reads, no network and no writes.',
        'version': 1,
        'steps': ['network.sleep-controller', 'network.link-state'],
        'detectors': ['network.sleep-controller', 'network.link-state'],
        'applicability': 'Recorded sleep-controller and link-state observations for network equipment.',
        'views': ['timeline', 'evidence', 'unknowns', 'decision'],
        'rollback': 'Remove the package from the selection. No device is contacted and nothing is written.',
        'proof': ['step:network.sleep-controller', 'detector:network.sleep-controller', 'view:evidence'],
        'unanswered': ['power state when the sleep controller borrows the managed identity',
                       'link state between two recorded probes'],
    },
    'ai-infrastructure': {
        'title': 'Local inference outage, route provenance, tools and capacity',
        'requires': ['ai-health', 'ai-tools', 'ai-capacity', 'ai-quality'],
        'limits': ('A route header identifies the destination. Provider, version and '
                   'digest are operator metadata. A tool order change is separated from a definition change.'),
        'cost': 'Five bounded local reads, no inference request and no writes.',
        'version': 1,
        'steps': ['ai.health', 'ai.route', 'ai.tools', 'ai.capacity', 'ai.quality'],
        'detectors': ['ai.outage', 'ai.route', 'ai.tools', 'ai.capacity', 'ai.regression'],
        'applicability': 'A declared local inference endpoint with recorded health, route and usage evidence.',
        'views': ['timeline', 'evidence', 'unknowns', 'decision'],
        'rollback': 'Remove the package from the selection. No endpoint is called and nothing is written.',
        'proof': ['step:ai.route', 'detector:ai.route', 'detector:ai.tools', 'view:decision'],
        'unanswered': ['which weights were loaded when only a route header was recorded',
                       'quality of a model that produced no sample',
                       'whether a capacity refusal changed the answer'],
    },
    'agent-automation': {
        'title': 'Agent retries, approvals and capability corroboration',
        'requires': ['agent-events', 'agent-usage'],
        'limits': ('A single signal needs corroboration. An approval recorded elsewhere is an '
                   'unknown, and a capability marked true is not proof that a tool was used.'),
        'cost': 'Three bounded local reads, no agent is started and nothing is written.',
        'version': 1,
        'steps': ['agent.events', 'ai.usage', 'ai.capability'],
        'detectors': ['agent.retry-approval', 'agent.usage-capability'],
        'applicability': 'Recorded agent events and tool usage beside the declared capability manifest.',
        'views': ['timeline', 'evidence', 'unknowns', 'decision'],
        'rollback': 'Remove the package from the selection. No agent is retried and nothing is written.',
        'proof': ['step:agent.events', 'detector:agent.retry-approval',
                  'detector:agent.usage-capability', 'view:unknowns'],
        'unanswered': ['whether an approval happened outside the recorded events',
                       'the intent behind a retry',
                       'whether usage recorded a tool the manifest forbids'],
    },
    'software-security': {
        'title': 'Running version against dated advisories',
        'requires': ['software-runtime', 'osv-advisories'],
        'limits': ('Only the running version and an advisory range are compared. A withdrawn, fixed, stale, '
                   'name-only or migrated advisory gets its own verdict. Intent and exploitability are unstated.'),
        'cost': 'Three bounded local reads, no advisory fetch and no writes.',
        'version': 1,
        'steps': ['software.version', 'osv.advisory', 'detector.context'],
        'detectors': ['software.running-version', 'software.osv', 'software.detector-context'],
        'applicability': 'A recorded running version and a locally recorded advisory set.',
        'views': ['timeline', 'evidence', 'unknowns', 'decision'],
        'rollback': 'Remove the package from the selection. No advisory is fetched and nothing is written.',
        'proof': ['step:software.version', 'step:osv.advisory', 'detector:software.osv',
                  'detector:software.detector-context', 'view:decision'],
        'unanswered': ['whether an advisory is exploitable or malicious',
                       'what a name-only advisory affects',
                       'a running version recorded without a build date'],
    },
}


def catalog() -> dict[str, dict[str, Any]]:
    """Return every investigation definition, validated and detached from :data:`CATALOG`.

    The copy is the point: a caller that edits a returned definition cannot change what the next
    selection loads, so replay stays stable and selection stays independent of caller state.
    """
    return {name: _validate_definition(name, copy.deepcopy(definition))
            for name, definition in CATALOG.items()}
