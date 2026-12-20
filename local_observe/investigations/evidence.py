"""Read one synthetic recording and expose only the evidence an approved step collected.

A recording is a **synthetic, replayable document**: observations with timestamps, labels and rows, plus
a context mapping for metadata a recording already carries (a backup catalogue, a route receipt, a
migration note). This module never opens a path, calls a service or reads a clock. A caller supplies the
document, :class:`Recording` validates it, and the only way a detector sees it is through an approved
step in :data:`local_observe.investigations.library.STEP_SOURCES`.

Three rules make the evidence reusable instead of merely present:

* **Labels are nested mappings, never lists.** The shipped recording fixture carries
  ``labels: {device: {pool: primary, tiers: [data, cache]}}`` and that is valid: a mapping may nest, and
  a mapping value may be a list of scalars. ``labels: [unexpected]`` is refused at the read, so a
  recording that cannot attribute a row never reaches a detector as if it could.
* **Zero rows is absence, not a clean observation.** A step with no items carries ``status: 'absent'``;
  only a detector that saw at least one item can claim it observed anything, and the runner refuses an
  observed detector with no evidence (see :mod:`.replay`).
* **Bounded and deduplicated.** A step stops at :data:`MAX_ITEMS_PER_STEP` items and reports
  ``stopped``; identical rows are collapsed to one, so repeating a recording cannot duplicate a finding.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .errors import InvestigationError
from .library import STEP_CONTEXT, STEP_SOURCES

#: The recording shape this reader admits. ``config`` and ``variants`` are the shipped fixture's own
#  sections; they are tolerated and never read, so a fixture can be handed over unedited.
RECORDING_KEYS = frozenset({'schema_version', 'config', 'observations', 'context', 'variants', 'subject', 'window'})
OBSERVATION_KEYS = frozenset({'schema_version', 'source', 'query_type', 'resource_id', 'window',
                              'observed_at', 'rows', 'truncated'})
ROW_KEYS = frozenset({'timestamp', 'labels', 'value', 'body', 'severity'})
WINDOW_KEYS = frozenset({'start', 'end'})

SUPPORTED_RECORDING_VERSION = 1
MAX_OBSERVATIONS = 64
MAX_ROWS = 512
MAX_LABELS_DEPTH = 4
MAX_LABEL_ITEMS = 32
MAX_TEXT = 256
MAX_CONTEXT_DEPTH = 10
#: One step's ceiling. Sixteen detectors over one unbounded source would be an unread investigation.
MAX_ITEMS_PER_STEP = 64

LABEL = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}')


def instant(value: Any) -> dt.datetime:
    """Parse one recorded timestamp, refusing a naive or unparseable value.

    Synthetic time only: this reads the text a recording carries and never asks the host what time it
    is, so replaying the same document answers the same window on any day.
    """
    if not isinstance(value, str) or not 1 <= len(value) <= 64:
        raise InvestigationError('invalid_timestamp')
    try:
        parsed = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as exc:
        raise InvestigationError('invalid_timestamp') from exc
    if parsed.tzinfo is None:
        raise InvestigationError('invalid_timestamp')
    return parsed.astimezone(dt.timezone.utc)


def canonical_identifier(value: Any) -> str:
    """Return *value* as a canonical lowercase UUID, or refuse it.

    Attribution is a UUID comparison in this product, so a caller name that is not one is refused
    instead of compared as text: two spellings of one identity must not read as two callers.
    """
    if not isinstance(value, str):
        raise InvestigationError('invalid_identifier')
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as exc:
        raise InvestigationError('invalid_identifier') from exc
    if str(parsed) != value:
        raise InvestigationError('invalid_identifier')
    return value


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)


def _bounded(value: Any, depth: int = 0) -> None:
    if depth > MAX_CONTEXT_DEPTH:
        raise InvestigationError('context_too_deep')
    if isinstance(value, Mapping):
        if len(value) > 128 or not all(isinstance(key, str) and len(key) <= MAX_TEXT for key in value):
            raise InvestigationError('invalid_context')
        for child in value.values():
            _bounded(child, depth + 1)
    elif isinstance(value, list):
        if len(value) > MAX_LABEL_ITEMS:
            raise InvestigationError('invalid_context')
        for child in value:
            _bounded(child, depth + 1)
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise InvestigationError('invalid_context')
    elif not isinstance(value, (str, int, bool, type(None))):
        raise InvestigationError('invalid_context')


def _scalar(value: Any) -> Any:
    if isinstance(value, str):
        if len(value) > MAX_TEXT:
            raise InvestigationError('invalid_label_value')
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise InvestigationError('invalid_label_value')
        return value
    if isinstance(value, (int, bool)) or value is None:
        return value
    raise InvestigationError('invalid_label_value')


def _label_value(value: Any, depth: int) -> Any:
    if isinstance(value, Mapping):
        if depth >= MAX_LABELS_DEPTH:
            raise InvestigationError('labels_too_deep')
        result = {}
        for key, child in value.items():
            if not isinstance(key, str) or not 1 <= len(key) <= 64:
                raise InvestigationError('invalid_label_key')
            result[key] = _label_value(child, depth + 1)
        return result
    if isinstance(value, list):
        if depth >= MAX_LABELS_DEPTH or len(value) > MAX_LABEL_ITEMS:
            raise InvestigationError('invalid_label_value')
        return [_scalar(child) for child in value]
    return _scalar(value)


def labels(value: Any) -> dict[str, Any]:
    """Return one row's labels as a nested mapping, refusing a list at the top or a mapping in a list."""
    if not isinstance(value, Mapping):
        raise InvestigationError('invalid_labels')
    return _label_value(value, 0)


@dataclass(frozen=True)
class Observation:
    source: str
    query_type: str
    resource_id: str | None
    window: dict[str, str] | None
    rows: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class StepResult:
    """One approved contextual step: bounded items, an honest status, and why it stopped."""

    step: str
    status: str
    items: tuple[dict[str, Any], ...]
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {'step': self.step, 'status': self.status, 'reason': self.reason,
                'items': len(self.items)}


class Recording:
    """One validated synthetic recording.

    A recording with no observations is valid and answers every step as absent: that is how a caller
    proves the library refuses to call silence clean, without authoring a second fixture.
    """

    def __init__(self, document: Any) -> None:
        if not isinstance(document, Mapping) or isinstance(document, (str, bytes)):
            raise InvestigationError('invalid_recording')
        extra = set(document) - RECORDING_KEYS
        if extra:
            raise InvestigationError('unknown_recording_field', sorted(extra, key=str)[0])
        version = document.get('schema_version')
        if isinstance(version, bool) or not isinstance(version, int) or version != SUPPORTED_RECORDING_VERSION:
            raise InvestigationError('unsupported_recording_version')
        observations = document.get('observations')
        if not isinstance(observations, list) or len(observations) > MAX_OBSERVATIONS:
            raise InvestigationError('invalid_observations')
        context = document.get('context')
        if context is None:
            context = {}
        if not isinstance(context, Mapping):
            raise InvestigationError('invalid_context')
        _bounded(context)

        from local_observe.observer.contract import Config, snapshot

        if len(_canonical(document).encode()) > 1048576:
            raise InvestigationError('recording_too_large')
        config = Config.from_dict(document['config']) if 'config' in document else None
        declared = {s.id: s for s in config.sources} if config else {}
        if config and not declared:
            raise InvestigationError('no_sources')
        self.subject = canonical_identifier(document.get('subject', config.sources[0].resource_id if config else None))
        window = document.get('window')
        if window is None and config and observations:
            window = observations[0].get('window') if isinstance(observations[0], dict) else None
        if not isinstance(window, dict) or set(window) != WINDOW_KEYS:
            raise InvestigationError('window_required')
        self.start, self.end = instant(window['start']), instant(window['end'])
        if self.end - self.start != dt.timedelta(hours=1):
            raise InvestigationError('hour_required')
        self.gaps = set()
        parsed: list[Observation] = []
        for index, observation in enumerate(observations):
            item = self._observation(observation, index)
            if (not item.window or not item.resource_id or observation.get('schema_version', 1) != 1
                    or type(observation.get('schema_version', 1)) is not int):
                raise InvestigationError('attribution_required')
            if item.source != 'caller' and item.resource_id != self.subject:
                raise InvestigationError('mixed_subjects')
            if observation['window'] != window:
                raise InvestigationError('mixed_windows')
            if type(observation.get('truncated', False)) is not bool:
                raise InvestigationError('invalid_truncation')
            for row in item.rows:
                if not self.start <= instant(row['timestamp']) < self.end:
                    raise InvestigationError('outside_window')
                for key in ('resource_id', 'resource.id'):
                    if row['labels'].get(key, item.resource_id) != item.resource_id:
                        raise InvestigationError('mixed_labels')
            if 'observed_at' not in observation:
                self.gaps.add(item.source)
                continue
            observed = instant(observation['observed_at'])
            if (not 0 <= (self.end - observed).total_seconds() <= 900
                    or observation.get('truncated') or not item.rows
                    or max(instant(r['timestamp']) for r in item.rows) < self.end - dt.timedelta(minutes=15)):
                self.gaps.add(item.source)
                continue
            if item.source in declared:
                snapshot(declared[item.source], observation, window, config, self.end)
            if any(instant(row['timestamp']) > observed for row in item.rows):
                raise InvestigationError('future_sample')
            parsed.append(item)
        self.observations = tuple(parsed)
        self.context: dict[str, Any] = dict(context)
        self._digest = hashlib.sha256(_canonical({
            'schema_version': SUPPORTED_RECORDING_VERSION,
            'subject': self.subject, 'window': window, 'gaps': sorted(self.gaps),
            'observations': [self._observation_document(item) for item in self.observations],
            'context': self.context,
        }).encode()).hexdigest()

    @staticmethod
    def _observation_document(observation: Observation) -> dict[str, Any]:
        return {'source': observation.source, 'query_type': observation.query_type,
                'resource_id': observation.resource_id, 'window': observation.window,
                'rows': list(observation.rows)}

    @staticmethod
    def _observation(value: Any, index: int) -> Observation:
        if not isinstance(value, Mapping):
            raise InvestigationError('invalid_observation', index)
        extra = set(value) - OBSERVATION_KEYS
        if extra:
            raise InvestigationError('unknown_observation_field', sorted(extra, key=str)[0])
        source = value.get('source')
        if not isinstance(source, str) or LABEL.fullmatch(source) is None:
            raise InvestigationError('invalid_source')
        query_type = value.get('query_type')
        if query_type is not None and (not isinstance(query_type, str) or LABEL.fullmatch(query_type) is None):
            raise InvestigationError('invalid_query_type')
        resource_id = value.get('resource_id')
        if resource_id is not None:
            resource_id = canonical_identifier(resource_id)
        window = value.get('window')
        if window is not None:
            if not isinstance(window, Mapping) or set(window) != WINDOW_KEYS:
                raise InvestigationError('invalid_window', index)
            start, end = instant(window['start']), instant(window['end'])
            if end < start:
                raise InvestigationError('invalid_window', index)
            window = {'start': start.isoformat(), 'end': end.isoformat()}
        if value.get('observed_at') is not None:
            instant(value['observed_at'])
        rows = value.get('rows')
        if not isinstance(rows, list) or len(rows) > MAX_ROWS:
            raise InvestigationError('invalid_rows', index)
        parsed_rows = []
        for row in rows:
            if not isinstance(row, Mapping) or set(row) - ROW_KEYS:
                raise InvestigationError('invalid_row', index)
            if 'timestamp' not in row:
                raise InvestigationError('invalid_row', index)
            at = instant(row['timestamp'])
            item: dict[str, Any] = {'timestamp': at.isoformat()}
            if 'labels' in row:
                item['labels'] = labels(row['labels'])
            else:
                item['labels'] = {}
            if 'value' in row:
                number = row['value']
                if isinstance(number, bool) or not isinstance(number, (int, float)) or not math.isfinite(number):
                    raise InvestigationError('invalid_value', index)
                item['value'] = number
            for field in ('body', 'severity'):
                if field in row:
                    text = row[field]
                    if not isinstance(text, str) or len(text) > MAX_TEXT:
                        raise InvestigationError('invalid_row', index)
                    item[field] = text
            parsed_rows.append(item)
        return Observation(source=source, query_type=query_type or '', resource_id=resource_id,
                           window=window, rows=tuple(parsed_rows))

    def digest(self) -> str:
        """Stable content digest: two identical recordings replay to the same session by default."""
        return self._digest

    def resource_ids(self) -> set[str]:
        """Every resource identifier the recording attributes evidence to."""
        return {item.resource_id for item in self.observations if item.resource_id is not None}

    def observed_at(self) -> str | None:
        """The latest recorded row time, or None when the recording holds no rows."""
        times = [row['timestamp'] for item in self.observations for row in item.rows]
        return max(times) if times else None

    def items_for(self, sources: tuple[str, ...]) -> list[dict[str, Any]]:
        """Every row of the named sources, wrapped with its observation's attribution."""
        return [{'source': observation.source, 'resource_id': observation.resource_id,
                 'window': observation.window, 'row': dict(row)}
                for observation in self.observations if observation.source in sources
                for row in observation.rows]


def _reader(sources: tuple[str, ...], keys: tuple[str, ...]):
    """One step reads its declared sources and the context keys the library approved for it."""

    def read(recording: Recording) -> list[dict[str, Any]]:
        items = recording.items_for(sources) if sources else []
        items.extend({'key': key, 'value': recording.context[key]}
                     for key in keys if key in recording.context)
        return items

    return read


#: One reader per approved capability. A capability absent from this table cannot be collected, which
#  is why :class:`Evidence` refuses a step this module does not know. A step may read recorded sources
#  and its approved context keys together (``software.version`` needs both a version and a migration).
READERS = {
    step: _reader(sources, STEP_CONTEXT.get(step, ()))
    for step, sources in STEP_SOURCES.items()
}


class Evidence:
    """The bounded result of one package's declared steps, and the only door detectors read through.

    ``rows`` refuses a source the definition did not declare, deduplicates identical rows and records
    which step supplied each one, so a detector's answer carries the step ids that prove it. ``begin``
    marks the start of one detector so the runner can attach exactly the evidence that detector read.
    """

    def __init__(self, recording: Recording, definition: Mapping[str, Any], *,
                 max_items: int = MAX_ITEMS_PER_STEP) -> None:
        self.recording = recording
        self.definition = definition
        self.gaps = set(definition['requires']).intersection(recording.gaps)
        self.steps: dict[str, StepResult] = {}
        self._by_source: dict[str, list[dict[str, Any]]] = {}
        self._context: dict[str, tuple[Any, str]] = {}
        self._touched: list[str] = []
        for step in definition['steps']:
            reader = READERS.get(step)
            if reader is None:
                raise InvestigationError('unapproved_capability', step)
            items = reader(recording)
            unique: list[dict[str, Any]] = []
            seen_items: set[str] = set()
            for item in items:
                identity = _canonical(item)
                if identity in seen_items:
                    continue
                seen_items.add(identity)
                unique.append(item)
            items = unique
            status, reason = ('observed', 'collected') if items else ('absent', 'no-evidence')
            if len(items) > max_items:
                items = items[:max_items]
                status, reason = 'stopped', 'item-budget'
            result = StepResult(step=step, status=status, items=tuple(items), reason=reason)
            self.steps[step] = result
            for item in result.items:
                if 'source' in item:
                    self._by_source.setdefault(item['source'], []).append(dict(item, _step=step))
                elif 'key' in item:
                    self._context.setdefault(item['key'], (item['value'], step))

        self.gaps.update(set(definition['requires']) - set(self._by_source))
        self.gaps.update('context.' + key for step in definition['steps']
                         for key in STEP_CONTEXT.get(step, ()) if key not in self._context)

    def begin(self) -> None:
        """Start one detector's evidence window."""
        self._touched = []

    def touched(self) -> tuple[str, ...]:
        """The steps one detector read since :meth:`begin`, in first-read order."""
        return tuple(self._touched)

    def _touch(self, step: str) -> None:
        if step not in self._touched:
            self._touched.append(step)

    def rows(self, source: str) -> list[dict[str, Any]]:
        """Rows of one declared source, sorted by recorded time and deduplicated exactly."""
        if source not in self.definition['requires']:
            raise InvestigationError('undeclared_source', source)
        seen: set[str] = set()
        result: list[dict[str, Any]] = []
        for item in self._by_source.get(source, ()):
            row = dict(item['row'], _source=item['source'], _resource_id=item['resource_id'],
                       _window=item['window'])
            identity = _canonical(row)
            if identity in seen:
                continue
            seen.add(identity)
            result.append(row)
            self._touch(item['_step'])
        result.sort(key=lambda row: instant(row['timestamp']))
        return result

    def metadata(self, key: str) -> Any:
        """One recorded context value, or None when no declared step read that key."""
        entry = self._context.get(key)
        if entry is None:
            return None
        value, step = entry
        self._touch(step)
        return value
