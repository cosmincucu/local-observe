"""The guided/manual setup journey: questions, package choice, diff and recovery.

This module is deliberately a *view* over the existing setup boundary. It calls the
same :mod:`local_observe.deployment.guided` profile validator and renderer, and it
never writes a file, starts a probe, reads a credential or grants an approval. A plan
is still prepared, decided, queued and applied through `GuidedSetup`; this module only
turns the operator's answers into an exact profile, explains the package selection and
describes what a first check did and did not prove.

Package definitions come from the optional investigations catalogue.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from local_observe.platform.state import StateError
from . import guided

SCHEMA_VERSION = 1
PACKAGE_ID = re.compile(r'[a-z][a-z0-9-]{0,63}\Z')
FIELD = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\Z')
#: Catalogue requirements with this prefix name recorded context, not a readable source. They are
#: granted only by an explicit context declaration, never inferred from a source permission.
CONTEXT_PREFIX = 'context.'

PUBLISHED_PACKAGES = ('storage-backup', 'service-reliability', 'network-equipment',
                      'ai-infrastructure', 'agent-automation', 'software-security')

#: The seven things the assistant asks before it can propose a diff. Each question names
#: the answer key it needs, so "what is still missing?" is a lookup rather than a guess.
QUESTIONS = (
    {'key': 'resources', 'ask': 'Which declared resource should this profile watch?',
     'why': 'A profile binds one metric source to one inventory resource; other resources '
            'are selected separately in inventory.'},
    {'key': 'outcomes', 'ask': 'Which outcomes matter: a quiet hour, a failure, or a finding?',
     'why': 'The plan retains these priorities. They never enable delivery.'},
    {'key': 'sources', 'ask': 'Which read-only telemetry source may the observer query?',
     'why': 'Supply the existing store origin, mounted read credential and declared metric.'},
    {'key': 'model', 'ask': 'Is a local model available, and what measured capacity does it have?',
     'why': 'Use the measured capability object, or none for monitoring only. No capacity is inferred.'},
    {'key': 'cadence', 'ask': 'How often should it check, in seconds?',
     'why': 'Cadence and the observation window are separate; the profile uses one interval for both.'},
    {'key': 'privacy', 'ask': 'Which data class applies (public, internal or restricted)?',
     'why': 'Secret fields are masked. Restricted data requires monitoring without a model.'},
    {'key': 'adapters', 'ask': 'Which adapters are wanted: recording, or a Telegram reference?',
     'why': 'Recording is the default. A model cannot make a channel send anything.'},
)

#: Package selection is shown beside the questions and is optional. An omitted or empty
#: selection is the explicit monitoring-only choice; it is never inferred from answers.
PACKAGES_QUESTION = {'key': 'packages', 'ask': 'Which investigation packages should be selected?',
                     'why': 'Selection is optional and separate from custom modules. '
                            'Empty means monitoring only.'}

#: First-check outcomes a caller may report. These are claims about a *check*, not a
#: package's quality, and an unreported step stays `not_checked` rather than passing.
CHECK_STATES = ('passed', 'failed', 'not_checked', 'missing_permission')


class PackageError(ValueError):
    """A payload-free package or selection refusal."""


def _catalog_value(source: Any) -> dict[str, dict[str, Any]]:
    if source is None:
        try:
            from local_observe import investigations
            source = investigations.catalog()
        except (ImportError, AttributeError):
            raise PackageError('catalog_unavailable') from None
    if not isinstance(source, Mapping) or not source:
        raise PackageError('invalid_catalog')
    result: dict[str, dict[str, Any]] = {}
    for key, definition in source.items():
        if not isinstance(key, str) or PACKAGE_ID.fullmatch(key) is None:
            raise PackageError('invalid_catalog')
        if not isinstance(definition, Mapping) or set(definition) != {
                'title', 'requires', 'limits', 'cost', 'version', 'steps'}:
            raise PackageError('invalid_catalog')
        if not isinstance(definition['title'], str) or not 1 <= len(definition['title']) <= 160:
            raise PackageError('invalid_catalog')
        for field in ('requires', 'steps'):
            if (not isinstance(definition[field], list) or len(definition[field]) > 64
                    or not all(isinstance(item, str) and FIELD.fullmatch(item)
                               for item in definition[field])):
                raise PackageError('invalid_catalog')
        for field in ('limits', 'cost'):
            if not isinstance(definition[field], str) or len(definition[field]) > 512:
                raise PackageError('invalid_catalog')
        if type(definition['version']) is not int or definition['version'] < 1:
            raise PackageError('invalid_catalog')
        result[key] = {field: (list(definition[field]) if field in ('requires', 'steps')
                              else definition[field])
                       for field in ('title', 'requires', 'limits', 'cost', 'version', 'steps')}
    return result


def catalog(source: Any = None) -> dict[str, dict[str, Any]]:
    """Return a validated package catalogue, injected or supplied by the peer module."""
    return _catalog_value(source)


def load(document: Any, source: Any = None) -> dict[str, Any]:
    """Validate one selection document and return the selected definitions keyed by ID.

    The accepted document has exactly `schema_version` and `packages`; the version is
    the integer 1 and every package is a string naming a catalogue entry. A nested
    list is refused rather than flattened, and an empty list is the explicit
    monitoring-only selection.
    """
    if source is None:
        try:
            from local_observe import investigations
        except ImportError:
            if document != {'schema_version': 1, 'packages': []}:
                raise PackageError('catalog_unavailable') from None
        else:
            error = getattr(investigations, 'InvestigationError', ())
            try:
                chosen = investigations.load(document)
            except error:
                raise PackageError('invalid_selection') from None
            return {'schema_version': 1, 'packages': chosen, 'monitoring_only': not chosen}
    definitions = {} if source is None else catalog(source)
    if not isinstance(document, Mapping) or set(document) != {'schema_version', 'packages'}:
        raise PackageError('invalid_selection')
    if type(document['schema_version']) is not int or document['schema_version'] != SCHEMA_VERSION:
        raise PackageError('invalid_selection')
    packages = document['packages']
    if (not isinstance(packages, list) or len(packages) > 64
            or not all(isinstance(item, str) for item in packages)):
        raise PackageError('invalid_packages')
    if len(set(packages)) != len(packages):
        raise PackageError('duplicate_package')
    chosen: dict[str, dict[str, Any]] = {}
    for package_id in packages:
        if package_id not in definitions:
            raise PackageError('unknown_package')
        chosen[package_id] = definitions[package_id]
    return {'schema_version': SCHEMA_VERSION, 'packages': chosen,
            'monitoring_only': not chosen}


def questions(answers: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """Return every question with what the operator has answered and what is missing."""
    answers = answers if isinstance(answers, Mapping) else {}
    result = []
    for question in QUESTIONS:
        value = answers.get(question['key'])
        # `model: null` is an answered question: monitoring only is a choice, not a gap.
        answered = (question['key'] in answers and value not in ([], {})
                    and (value is not None or question['key'] == 'model'))
        result.append({**question, 'answered': answered,
                       'status': 'answered' if answered else 'missing', 'value': value})
    return result


def missing(answers: Mapping[str, Any] | None) -> list[str]:
    """The answer keys still needed before a profile can be proposed, in question order."""
    return [item['key'] for item in questions(answers) if not item['answered']]


def _resources(value: Any) -> list[str]:
    if not isinstance(value, list) or len(value) != 1:
        raise StateError('Invalid guided resources')
    for item in value:
        guided.identifier(item)
    return value


def _cadence(value: Any) -> int:
    if type(value) is not int or not 60 <= value <= 86400:
        raise StateError('Invalid guided cadence')
    return value


def _privacy(value: Any) -> str:
    if value not in ('public', 'internal', 'restricted'):
        raise StateError('Invalid guided privacy class')
    return value


def validate_selection(value):
    selection = value['selection']
    guided._object(selection, ('schema_version', 'packages'))
    packages = selection['packages']
    outcomes = value['outcomes']
    if (type(selection['schema_version']) is not int or selection['schema_version'] != 1
            or not isinstance(packages, list) or len(packages) > 64
            or any(item not in PUBLISHED_PACKAGES for item in packages)
            or len(set(packages)) != len(packages)
            or not isinstance(outcomes, list) or not 1 <= len(outcomes) <= 3
            or any(item not in ('quiet', 'failure', 'finding') for item in outcomes)
            or (_privacy(value['privacy']) == 'restricted' and value['model'] is not None)):
        raise StateError('Invalid selection or privacy incompatible with model use')


def build_profile(answers: Mapping[str, Any]) -> dict[str, Any]:
    """Turn complete answers into the versioned profile `GuidedSetup` already accepts.

    A missing model is written as JSON `null`, not omitted and not replaced by a
    default endpoint. The existing profile validator then renders a monitoring-only
    observer with `max_model_calls: 0`.
    """
    missing_keys = missing(answers)
    if missing_keys:
        raise StateError('Guided answers incomplete')
    resources = _resources(answers['resources'])
    sources = answers['sources']
    if (not isinstance(sources, Mapping) or set(sources) - {'telemetry', 'available', 'context'}
            or not {'telemetry', 'available'} <= set(sources)):
        raise StateError('Invalid guided source')
    guided._object(sources['telemetry'], ('url', 'token_file', 'metric_name'))
    source = sources['telemetry']
    model = answers['model']
    adapters = answers['adapters']
    profile = {'schema_version': 2,
               'selection': {'schema_version': 1, 'packages': answers.get('packages', [])},
               'privacy': answers['privacy'], 'outcomes': answers['outcomes'],
               'name': answers.get('name', 'guided-profile'),
               'interval_seconds': _cadence(answers['cadence']),
               'telemetry': {'url': source['url'], 'token_file': source['token_file'],
                             'resource_id': resources[0], 'metric_name': source['metric_name']},
               'model': model,
               'channel': adapters}
    return guided.profile(profile)


def _diff(profile: Mapping[str, Any], setup: Any = None) -> dict[str, Any]:
    """The files a plan would create, with exact sizes and hashes, and no write."""
    if setup is not None:
        plan = setup.preview(profile)
        return {'plan_id': guided.digest(plan), 'destination': plan['destination'],
                'source_sha256': plan['source']['product_sha256'],
                'operations': plan['operations'], 'directory_mode': plan['directory_mode']}
    destination = '/configured/' + profile['name']
    artifacts = guided.render(profile, destination)
    operations = [{'operation': 'create-file', 'path': name, 'bytes': len(data),
                   'sha256': guided.files.sha(data), 'mode': '0600'}
                  for name, data in sorted(artifacts.items())]
    return {'plan_id': None,
            'destination': destination, 'source_sha256': None,
            'operations': operations, 'directory_mode': '0700'}


def _context_granted(payload: Any, available: list[str]) -> set[str]:
    """Context keys the operator explicitly declared, bare or `context.`-prefixed.

    `sources.context` is the explicit form. A legacy combined `sources.available` list may still
    carry `context.*` entries; those are honoured as declarations, and no entry without the prefix
    becomes context. Absent context grants nothing.
    """
    entries: list[str] = []
    if payload is not None:
        if (not isinstance(payload, list) or len(payload) > 128
                or not all(isinstance(item, str) and FIELD.fullmatch(item) for item in payload)):
            raise StateError('Invalid guided context')
        entries.extend(payload)
    entries.extend(item for item in available
                   if item.startswith(CONTEXT_PREFIX))
    return {item[len(CONTEXT_PREFIX):] if item.startswith(CONTEXT_PREFIX) else item
            for item in entries}


def _availability(selection: Mapping[str, Any], available: list[str],
                  context: Any = None) -> dict[str, Any]:
    """Which selection requirements the supplied sources and declared context do and do not cover.

    Source permissions and recorded context are separate. A source permission never stands in for
    context, and a context declaration never stands in for a source it does not name.
    """
    if (not isinstance(available, list) or len(available) > 128
            or not all(isinstance(item, str) and FIELD.fullmatch(item) for item in available)):
        raise StateError('Invalid guided sources')
    granted_context = _context_granted(context, available)
    sources_available = {item for item in available if not item.startswith(CONTEXT_PREFIX)}
    rows, missing_sources, missing_context = [], [], []
    for package_id, definition in selection['packages'].items():
        source_requirements = [item for item in definition['requires']
                               if not item.startswith(CONTEXT_PREFIX)]
        context_requirements = [item[len(CONTEXT_PREFIX):] for item in definition['requires']
                                if item.startswith(CONTEXT_PREFIX)]
        source_gaps = [item for item in source_requirements if item not in sources_available]
        context_gaps = [item for item in context_requirements if item not in granted_context]
        rows.append({'id': package_id, 'requires': definition['requires'],
                     'source_requirements': source_requirements,
                     'context_requirements': context_requirements,
                     'missing': source_gaps, 'missing_context': context_gaps,
                     'coverage': 'incomplete' if source_gaps or context_gaps else 'complete'})
        missing_sources.extend(source_gaps)
        missing_context.extend(context_gaps)
    return {'packages': rows,
            'missing': list(dict.fromkeys(missing_sources)),
            'missing_context': list(dict.fromkeys(missing_context)),
            'coverage': 'incomplete' if missing_sources or missing_context else 'complete'}


def first_check(selection: Mapping[str, Any], checks: Mapping[str, Any] | None = None
                ) -> dict[str, Any]:
    """Report which selected steps a first check actually passed, and which did not run.

    *checks* maps a step ID to `passed`, `failed`, `missing_permission` or
    `not_checked`. An unreported step is `not_checked`; there is no default pass and
    a package with any unverified step is not presented as verified.
    """
    checks = checks if isinstance(checks, Mapping) else {}
    rows, counts = [], {state: 0 for state in CHECK_STATES}
    for package_id, definition in selection['packages'].items():
        steps = []
        for step in definition['steps']:
            status = checks.get(step, 'not_checked')
            if status not in CHECK_STATES:
                raise StateError('Invalid first-check result')
            counts[status] += 1
            steps.append({'id': step, 'status': status})
        verified = bool(steps) and all(item['status'] == 'passed' for item in steps)
        rows.append({'id': package_id, 'steps': steps, 'verified': verified,
                     'coverage': 'verified' if verified else 'incomplete'})
    return {'packages': rows, 'counts': counts,
            'verified': sorted(row['id'] for row in rows if row['verified']),
            'incomplete': sorted(row['id'] for row in rows if not row['verified'])}


def _manual_recovery() -> list[str]:
    return [
        'Keep the previous configuration directory and its profile until the new one is verified.',
        'Run `lo-guided-setup plan --profile profile.json`; compare its plan ID and file hashes '
        'with the prepared plan before asking a human to decide it.',
        'A human decides the exact plan ID with `lo-guided-setup decision PLAN_ID --decision approved '
        '--expires-at TIMESTAMP`; a proposer queues it, and only the configured runner applies it.',
        'Run `lo-guided-setup verify PLAN_ID` after application. Any drift is reported; never edit '
        'the destination by hand.',
        'After an interrupted apply, resume only a matching plan with current approval. '
        'Keep conflicting content and plan under a new name.',
        'Manual monitoring-only recovery: use the existing store and independent alerts. '
        'Set model to null in a fresh profile before requesting another review.',
    ]


def draft(answers: Mapping[str, Any], source: Any = None, *, setup: Any = None,
          checks: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Return the setup page for the answers so far, or the next question to ask.

    A caller with incomplete answers gets `complete: false`, the full question list and
    the first missing key. Nothing is invented for a missing answer and no profile,
    diff or plan is produced. With complete answers the result carries the package
    definitions, their limits and costs, the exact file diff, the demands, the first
    check's verified subset and the manual recovery steps. Source permissions and
    declared context are reported separately, and a missing one keeps its package
    incomplete. No probe is started and no model is contacted.
    """
    if not isinstance(answers, Mapping) or set(answers) - {
            'name', 'resources', 'outcomes', 'sources', 'model', 'cadence', 'privacy', 'adapters', 'packages'}:
        raise StateError('Invalid guided answers')
    asked = questions(answers)
    for question in asked:
        question.pop('value', None)  # Never echo unvalidated partial answers.
    try:
        options = catalog(source)
    except PackageError as exc:
        if str(exc) != 'catalog_unavailable':
            raise
        options = {}
    missing_keys = [item['key'] for item in asked if not item['answered']]
    result = {'schema_version': SCHEMA_VERSION, 'complete': not missing_keys,
              'questions': asked, 'next_question': missing_keys[0] if missing_keys else None,
              'packages': [{'id': key, **item} for key, item in options.items()],
              'profile': None, 'diff': None, 'demands': None, 'limits': [],
              'verification': None, 'manual_recovery': [], 'monitoring_only': None, 'model': None,
              'packages_question': PACKAGES_QUESTION}
    if missing_keys:
        return result
    if not isinstance(answers['sources'], Mapping):
        raise StateError('Invalid guided source')
    selection = load({'schema_version': 1, 'packages': answers.get('packages', [])}, source)
    definitions = selection['packages']
    availability = _availability(selection, answers['sources'].get('available', []),
                                 answers['sources'].get('context'))
    ready = [item['id'] for item in availability['packages']
             if not item['missing'] and not item['missing_context']]
    profile = build_profile({**answers, 'packages': ready})
    check = first_check(selection, checks)
    for row in check['packages']:
        if row['id'] not in ready and row['verified']:
            row.update(verified=False, coverage='incomplete')
            check['verified'].remove(row['id'])
            check['incomplete'].append(row['id'])
    result.update({
        'monitoring_only': profile['model'] is None,
        'model': ('local model declared' if profile['model'] is not None
                  else 'none: monitoring-only, no model access'),
        'packages': [{'id': package_id, **definition,
                      'selected': package_id in definitions,
                      'missing': next((row['missing'] for row in availability['packages']
                                       if row['id'] == package_id), []),
                      'missing_context': next((row['missing_context']
                                               for row in availability['packages']
                                               if row['id'] == package_id), [])}
                     for package_id, definition in options.items()],
        'selected_packages': sorted(definitions),
        'package_count': len(options),
        'published_package_count': len(PUBLISHED_PACKAGES),
        'missing_permissions': availability['missing'],
        'missing_context': availability['missing_context'],
        'coverage': availability['coverage'],
        'diff': _diff(profile, setup),
        'profile': profile,
        'demands': {'cadence_seconds': profile['interval_seconds'],
                    'model_calls': 1 if profile['model'] is not None else 0,
                    'resources': answers['resources'],
                    'packages': [{'id': key, 'cost': value['cost']}
                                 for key, value in definitions.items()],
                    'privacy': answers['privacy']},
        'limits': [value['limits'] for value in definitions.values()]
                  + ([] if profile['model'] is not None else
                     ['No model is configured. Use the telemetry store directly. '
                      'Do not start the model observer.']),
        'verification': check,
        'verified_subset': check['verified'],
        'manual_recovery': _manual_recovery(),
    })
    result['ready_packages'] = ready
    return result
