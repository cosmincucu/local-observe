"""Exercise the same installed package and evidence path for each control."""
from .errors import InvestigationError
from .replay import replay

CASES = {'problem': 'findings', 'normal': 'clean', 'ambiguous': 'unknown',
         'missing': 'incomplete', 'stale': 'incomplete', 'overmatch': 'clean'}


def prove(package, fixtures):
    """Require independent controls and a specific expected detector finding."""
    if not isinstance(fixtures, dict) or set(fixtures) != set(CASES):
        raise InvestigationError('missing_controls')
    results = {}
    for case, expected in CASES.items():
        document, code = fixtures[case]
        report = replay({'schema_version': 1, 'packages': [package]}, document)['packages'][package]
        if (report['verdict'] != expected or (expected == 'clean' and not report['complete'])
                or (case == 'stale' and not any(u.startswith('missing-or-stale:') for u in report['unknowns']))
                or (case == 'problem' and code not in [item['code'] for item in report['findings']])
                or (expected != 'findings' and report['findings'])):
            raise InvestigationError('control_failed', case)
        results[case] = report
    return results
