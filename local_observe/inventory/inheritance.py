"""Preview group and profile settings per resource, without changing the inventory index."""
from collections.abc import Iterable
from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
import math
from typing import Any

from .validation import InvalidInventory, declared, is_secret_key, validate_schema

GROUP_KIND = 'group'

#: A field two eligible profiles of one group disagree on. It is refused only if that group
#: determines the field and no higher tier already supplied it.
_CONFLICT = object()


@dataclass
class _Context:
    parents: dict[str, list[str]]
    overlays: dict[str, dict[str, Any]]
    profiles: dict[str, dict[str, Any]]
    resource_overlays: dict[str, dict[str, Any]]

    def priority(self, group: str) -> int:
        return self.overlays[group]['priority']


def _check_properties(properties: dict[str, Any], section: str) -> None:
    """Refuse credential-like names and non-finite numbers in a two-level property map."""
    for name, fields in properties.items():
        if is_secret_key(name):
            raise InvalidInventory(f'Inheritance: credential-like property name in {section}')
        for field_name, value in fields.items():
            if is_secret_key(field_name):
                raise InvalidInventory(f'Inheritance: credential-like property field in {section}')
            if isinstance(value, float) and not math.isfinite(value):
                raise InvalidInventory(f'Inheritance: non-finite property value in {section}')


def _validated(document: dict[str, Any]) -> tuple[_Context, dict[str, dict[str, Any]]]:
    validate_schema(document, 'inheritance')
    by_id: dict[str, dict[str, Any]] = {}
    for resource in document['resources']:
        if resource['id'] in by_id:
            raise InvalidInventory('Inheritance: duplicate resource UUID')
        by_id[resource['id']] = resource

    ordinary = [item for item in by_id.values() if item['kind'] != GROUP_KIND]
    groups = [item for item in by_id.values() if item['kind'] == GROUP_KIND]
    declared({'schema_version': 1, 'resources': ordinary})

    parents: dict[str, list[str]] = {}
    for group in groups:
        for relation in group['relations']:
            target = relation['target']
            if target not in by_id:
                raise InvalidInventory('Inheritance: relation target is not declared')
            parents.setdefault(target, []).append(group['id'])
    try:
        TopologicalSorter(parents).prepare()
    except CycleError:
        raise InvalidInventory('Inheritance: cyclic group aggregation') from None

    monitoring = document['monitoring']
    profiles = monitoring.get('profiles', {})
    overlays = monitoring.get('groups', {})
    resource_overlays = monitoring.get('resources', {})
    group_ids = {group['id'] for group in groups}
    ordinary_ids = {item['id'] for item in ordinary}

    if set(overlays) != group_ids:
        raise InvalidInventory('Inheritance: every group resource needs a monitoring group entry')
    for resource_id in resource_overlays:
        if resource_id not in ordinary_ids:
            raise InvalidInventory('Inheritance: monitoring resource is not an ordinary resource')

    for profile in profiles.values():
        _check_properties(profile['properties'], 'monitoring.profiles')
    for section, entries in (('groups', overlays), ('resources', resource_overlays)):
        for overlay in entries.values():
            if any(name not in profiles for name in overlay.get('profiles', ())):
                raise InvalidInventory('Inheritance: profile reference is not declared')
            _check_properties(overlay.get('properties', {}), 'monitoring.' + section)

    return _Context(parents, overlays, profiles, resource_overlays), by_id


def _ancestors(context: _Context, nodes: Iterable[str]) -> set[str]:
    """Walk all contributing paths once, including shared ancestors in a diamond."""
    seen: set[str] = set()
    stack = list(nodes)
    while stack:
        for parent in context.parents.get(stack.pop(), ()):
            if parent not in seen:
                seen.add(parent)
                stack.append(parent)
    return seen


def _same_scalar(left: Any, right: Any) -> bool:
    """JSON-scalar equality that keeps booleans distinct from numbers."""
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left is right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    return type(left) is type(right) and left == right


def _choose(context: _Context, contributions: dict[str, dict[str, Any]], name: str,
            field_name: str, source: str) -> Any:
    values = {group: properties[name][field_name]
              for group, properties in contributions.items()
              if name in properties and field_name in properties[name]}
    # A descendant beats its ancestor even if the ancestor has higher priority.
    survivors = sorted(values.keys() - _ancestors(context, values))
    top_priority = max(context.priority(group) for group in survivors)
    winners = [group for group in survivors if context.priority(group) == top_priority]
    first = values[winners[0]]
    if first is _CONFLICT:
        raise InvalidInventory(
            f'Inheritance: ambiguous {source} for property field {name}/{field_name}')
    for group in winners[1:]:
        value = values[group]
        if value is _CONFLICT:
            raise InvalidInventory(
                f'Inheritance: ambiguous {source} for property field {name}/{field_name}')
        if not _same_scalar(first, value):
            raise InvalidInventory(
                'Inheritance: unrelated groups share priority and disagree on property field '
                f'{name}/{field_name}')
    return first


def _merge_profiles(context: _Context, names: Iterable[str],
                    target_kind: str) -> dict[str, dict[str, Any]]:
    """Merge the eligible profiles in *names*, marking a field the profiles disagree on."""
    collected: dict[tuple[str, str], list[Any]] = {}
    for profile_name in names:
        profile = context.profiles[profile_name]
        if target_kind not in profile['eligibility']['kinds']:
            continue
        for name, fields in profile['properties'].items():
            for field_name, value in fields.items():
                values = collected.setdefault((name, field_name), [])
                if not any(_same_scalar(value, other) for other in values):
                    values.append(value)
    merged: dict[str, dict[str, Any]] = {}
    for (name, field_name), values in collected.items():
        merged.setdefault(name, {})[field_name] = values[0] if len(values) == 1 else _CONFLICT
    return merged


def _profile_defaults(context: _Context, ancestors: set[str],
                      target_kind: str) -> dict[str, dict[str, Any]]:
    """Profile properties selected by each ancestor, admitted for the target's kind."""
    contributions: dict[str, dict[str, Any]] = {}
    for group in ancestors:
        merged = _merge_profiles(context, context.overlays[group].get('profiles', ()), target_kind)
        if merged:
            contributions[group] = merged
    return contributions


def resolve(document: dict[str, Any], resource_id: str) -> dict[str, dict[str, Any]]:
    """Return the effective ``{property: {field: scalar}}`` mapping for one declared UUID.

    The whole document is validated first, so a malformed, cyclic or dangling declaration is
    refused even when the defect sits away from *resource_id*. The input is not modified and
    the result is a fresh mapping.
    """
    context, by_id = _validated(document)
    return _resolve(context, by_id, resource_id)


def _resolve(context: _Context, by_id: dict[str, dict[str, Any]], resource_id: str) -> dict[str, dict[str, Any]]:
    """Resolve one target using an already validated graph, shared across a batch."""
    target = by_id.get(resource_id) if isinstance(resource_id, str) else None
    if target is None:
        raise InvalidInventory('Inheritance: resource is not declared')
    ancestors = _ancestors(context, [resource_id])
    profile_defaults = _profile_defaults(context, ancestors, target['kind'])
    explicit_groups = {group: context.overlays[group]['properties']
                       for group in ancestors if context.overlays[group].get('properties')}
    resource_overlay = context.resource_overlays.get(resource_id, {})
    explicit_resource = resource_overlay.get('properties', {})
    resource_defaults = _merge_profiles(context, resource_overlay.get('profiles', ()),
                                        target['kind'])

    fields: set[tuple[str, str]] = set()
    for properties in (explicit_resource, resource_defaults, *profile_defaults.values(),
                       *explicit_groups.values()):
        for name, values in properties.items():
            for field_name in values:
                fields.add((name, field_name))

    result: dict[str, dict[str, Any]] = {}
    for name, field_name in sorted(fields):
        if name in explicit_resource and field_name in explicit_resource[name]:
            value = explicit_resource[name][field_name]
        elif any(name in properties and field_name in properties[name]
                 for properties in explicit_groups.values()):
            value = _choose(context, explicit_groups, name, field_name, 'group fields')
        elif name in resource_defaults and field_name in resource_defaults[name]:
            value = resource_defaults[name][field_name]
            if value is _CONFLICT:
                raise InvalidInventory(
                    'Inheritance: ambiguous profile defaults bound to the resource for property '
                    f'field {name}/{field_name}')
        else:
            value = _choose(context, profile_defaults, name, field_name, 'profile defaults')
        result.setdefault(name, {})[field_name] = value
    return result
