"""Selectable, recorded investigations over evidence an operator already holds.

An investigation is a bounded, read-only answer to one operator question: a definition names recorded
sources, approved contextual steps, detectors, views, proof and the questions it never answers. The
library is selected by a document (``{"schema_version": 1, "packages": [...]}``); an empty list disables
it. Replay reads the document plus one synthetic recording and returns a report whose effects list is
always empty.

The three entry points are :func:`catalog`, :func:`load` and :func:`replay`. Nothing here starts,
contacts, installs, notifies or writes; a selection that did not load returns an exception instead of a
partial report, and a package with missing evidence reports ``incomplete`` rather than ``clean``.
"""
from __future__ import annotations

from .detectors import Outcome
from .errors import InvestigationError
from .evidence import Evidence, Recording, StepResult
from .library import APPROVED_CAPABILITIES, DETECTOR_IDS, STEP_CONTEXT, VIEW_IDS, catalog as definitions
from .loader import load as select_definitions
from .replay import READ_ONLY, VERDICTS, replay

__all__ = ['APPROVED_CAPABILITIES', 'DETECTOR_IDS', 'READ_ONLY', 'VERDICTS', 'VIEW_IDS', 'Evidence',
           'InvestigationError', 'Outcome', 'Recording', 'StepResult', 'catalog', 'definitions', 'load', 'replay']


def _preview(packages):
    fields = ('title', 'requires', 'limits', 'cost', 'version', 'steps')
    preview = {key: {field: package[field] for field in fields} for key, package in packages.items()}
    for item in preview.values():
        item['requires'] = item['requires'] + [
            'context.' + key for step in item['steps'] for key in STEP_CONTEXT.get(step, ())]
    return preview


def catalog():
    """Exact setup projection. Full detector and proof references stay in definitions()."""
    return _preview(definitions())


def load(document):
    return _preview(select_definitions(document))
