"""Turn one selection document into the packages it enables, or refuse it.

The document is the whole installation surface::

    {"schema_version": 1, "packages": ["storage-backup", "software-security"]}

* ``schema_version`` is the contract. Only integer ``1`` is admitted; a boolean, a string or a future
  version is refused rather than reinterpreted, and there is no migration in place.
* ``packages`` is a list of package identifiers from :func:`local_observe.investigations.catalog`.
  An empty list is a valid selection and disables the library — absence of work is a choice, not a
  defect. A nested list (``[["storage-backup"]]``), a bare string, a duplicate, an unknown name or a
  non-string entry is refused, because a selection that quietly became something else is how an
  operator believes an investigation ran when it did not.
* No other field is admitted. The loader reads no environment variable, no private override and no
  file: the same document selects the same packages on every host, which is what makes selection
  reproducible and keeps an operator's local preferences out of a shared answer.

The return value is keyed by package identifier in catalogue order, with each definition detached from
the library, so callers cannot mutate what the next load returns.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .errors import InvestigationError
from .library import CATALOG, catalog

SELECTION_KEYS = frozenset({'schema_version', 'packages'})
SELECTION_REQUIRED = ('schema_version', 'packages')
SUPPORTED_SELECTION_VERSION = 1
MAX_PACKAGES = len(CATALOG)


def load(document: Any) -> dict[str, dict[str, Any]]:
    """Return the selected package definitions, or raise :class:`InvestigationError`.

    The result is in catalogue order regardless of the order the document named the packages, so two
    selections with the same members replay to the same report.
    """
    if not isinstance(document, Mapping) or isinstance(document, (str, bytes)):
        raise InvestigationError('invalid_selection')
    missing = [field for field in SELECTION_REQUIRED if field not in document]
    if missing:
        raise InvestigationError('missing_selection_field', missing[0])
    extra = set(document) - SELECTION_KEYS
    if extra:
        raise InvestigationError('unknown_selection_field', sorted(extra, key=str)[0])

    version = document['schema_version']
    if isinstance(version, bool) or not isinstance(version, int) or version != SUPPORTED_SELECTION_VERSION:
        raise InvestigationError('unsupported_selection_version')

    packages = document['packages']
    if not isinstance(packages, list):
        raise InvestigationError('invalid_package_list')
    if len(packages) > MAX_PACKAGES:
        raise InvestigationError('invalid_package_list', len(packages))
    selected: set[str] = set()
    for index, name in enumerate(packages):
        if not isinstance(name, str):
            raise InvestigationError('invalid_package_reference', index)
        if name not in CATALOG:
            raise InvestigationError('unknown_package', name)
        if name in selected:
            raise InvestigationError('duplicate_package', name)
        selected.add(name)

    definitions = catalog()
    return {name: definitions[name] for name in definitions if name in selected}

def bind(text, applies_to, index_path):
    """Resolve inventory once, retaining the exact declaration revision for review."""
    from local_observe.modules import select
    from local_observe.modules.loader import ModuleLoadError, parse_yaml

    try:
        packages = load(parse_yaml(text))
    except ModuleLoadError as exc:
        raise InvestigationError('invalid_selection') from exc
    return packages, select.resolve(select.parse(applies_to), index_path)
