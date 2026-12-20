"""One refusal type for the recorded investigation library.

A refusal is a stable code plus a bounded detail (a declared identifier, a field name or an index), so a
caller can branch on the diagnosis without parsing prose and no private payload is ever copied into a
message. Every refusal in this package happens before a report is returned: a selection that did not
load, a recording whose rows are not readable, or a detector that claimed an observation with no
evidence all leave the caller holding an exception instead of a partial result.
"""
from __future__ import annotations


class InvestigationError(ValueError):
    """A refused selection, recording or replay, carrying a payload-free code.

    `detail` is deliberately narrow: an identifier this package validated, a fixed field name, or an
    integer index. It is never a row value, label body, path or message from a downstream service.
    """

    def __init__(self, code: str, detail: str | int | None = None) -> None:
        self.code = code
        self.detail = detail if isinstance(detail, int) or (
            isinstance(detail, str) and len(detail) <= 64 and detail.replace('-', '').isalnum()) else None
        super().__init__(code)
