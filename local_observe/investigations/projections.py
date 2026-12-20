"""Adapters for approved projections. Never pass tool schemas or comparison tapes to replay."""
import re

from local_observe.observer.contract import digest, instant, name, require


def tool_row(projected, at):
    """Take the wire result of inventory.observations.project('ai', ...)."""
    instant(at)
    tools = projected.get('tools')
    require(isinstance(tools, list) and len(tools) <= 32, 'invalid_tool_list')
    pins = {}
    for tool in tools:
        require(isinstance(tool, dict) and set(tool) == {'name', 'digest'}, 'invalid_tool')
        key = name(tool['name'])
        require(key not in pins and isinstance(tool['digest'], str)
                and re.fullmatch('[0-9a-f]{64}', tool['digest']), 'invalid_tool_pin')
        pins[key] = tool['digest']
    return {'timestamp': at, 'labels': {'order': list(pins), 'definition': digest(pins)}}


def quality_row(summary, at):
    """One frozen comparison supplies at most one dated observation. Retain simulation status."""
    instant(at)
    precision = summary.get('precision')
    repeats = summary.get('per_repeat')
    corpus = summary.get('manifest_corpus_sha256')
    if (summary.get('verdict') not in ('measured-pass', 'measured-fail')
            or type(precision) not in (int, float) or not 0 <= precision <= 1
            or not isinstance(repeats, list) or len(repeats) != 3
            or not isinstance(corpus, str) or not re.fullmatch('[0-9a-f]{64}', corpus)
            or type(summary.get('simulation')) is not bool
            or not all(isinstance(r, dict) and r.get('unlabelled_findings') == 0
                       and type(r.get('precision')) in (int, float) and 0 <= r['precision'] <= 1 for r in repeats)):
        return {'timestamp': at, 'labels': {'measured': False}}
    return {'timestamp': at, 'value': precision, 'labels': {
        'measured': True, 'simulation': summary['simulation'], 'corpus': corpus}}
