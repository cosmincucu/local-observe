"""Offline call receipts and sampled review effort. No device or price discovery."""
import math
from collections import defaultdict

from .model import CorpusError
from .provenance import valid_hash


def _count(value):
    if type(value) is not int or value < 0:
        raise CorpusError('Non-negative integer required')
    return value


def _price(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise CorpusError('Invalid token price')
    return value


def measure(calls, useful, *, simulated):
    """Group local receipts by deployment, member, model and exact weights, preserving missing data."""
    _count(useful)
    if type(simulated) is not bool:
        raise CorpusError('Measurement origin required')
    groups = defaultdict(list)
    for call in calls:
        identity = tuple(call[key] for key in ('deployment', 'pool_member', 'model', 'weights_sha256'))
        if any(not isinstance(key, str) or not key.strip() for key in identity[:3]):
            raise CorpusError('Missing deployment, member or model')
        if identity[3] is not None and not valid_hash(identity[3]):
            raise CorpusError('Invalid weight digest')
        groups[identity].append(call)
    members = []
    for (deployment, member, model, weights), rows in groups.items():
        totals = {}
        for field in ('elapsed_ms', 'input_tokens', 'output_tokens', 'peak_vram_bytes'):
            values = [None if r[field] is None else _count(r[field]) for r in rows]
            aggregate = max if field == 'peak_vram_bytes' else sum
            totals[field] = aggregate(values) if None not in values else None
        cost = 0
        for row in rows:
            prices = row['usd_per_million']
            if prices is None or row['input_tokens'] is None or row['output_tokens'] is None:
                cost = None
                break
            cost += sum(row[k] * _price(prices[k]) / 1e6 for k in ('input_tokens', 'output_tokens'))
        members.append(dict(totals, deployment=deployment, pool_member=member, model=model,
                            weights_sha256=weights, calls=len(rows), usd=cost))
    known = members and all(row['usd'] is not None for row in members)
    return {'simulated': simulated, 'members': members, 'useful': useful, 'hardware_certified': False,
            'usd_per_useful': sum(row['usd'] for row in members) / useful if known and useful else None}


def effort(interruptions, quiet, seconds, *, sizes=(1, 10, 100), every=12):
    """One sampled quiet review per started batch per resource, plus all interruptions."""
    if not _count(every):
        raise CorpusError('Positive sampling interval required')
    reviews = _count(interruptions) + (_count(quiet) + every - 1) // every
    return [{'resources': size, 'minutes': _count(size) * reviews * _count(seconds) / 60}
            for size in sizes]
