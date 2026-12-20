"""The optional authenticated review seam over the observer's own journal: three routes, no new state.

The observer already records every cycle it admits and every human correction it is given, in a private
SQLite journal owned by the OS account that runs it (`local_observe/observer/journal.py`). This module is
the only way a human at a browser reaches that journal: two bounded reads and one append, behind the
bearer credential `api.py` already authenticates. It adds no database, no scheduler, no notification and
no second copy of any review rule.

The invariants, each with the reason it is shaped this way:

1. **Off is off.** With no configured path this module is never imported by `create_app`, and the three
   paths answer `404 not_found` exactly as they did before it existed. A configured path must name an
   *existing* journal: the observer's `Journal` creates a database and a private directory when opened on
   a directory that has none, so this seam looks for the file and refuses instead of opening. A typo in a
   deployment variable must never produce an empty state directory that looks reviewable.
2. **Authority is the credential, never the body.** Every route requires the `human` role, and the
   reviewer retained in the journal is `platform-human:<authenticated identity>`. No request field names
   an identity, a role or a reviewer, so a `reader`, `producer`, `proposer`, `executor` or `summary`
   token can neither read review data nor become a reviewer.
3. **The journal is opened per call and closed before the answer is sent.** Nothing here keeps a
   connection open across requests. Journal operations run off the serving loop with at most four
   admitted operations and no waiting queue; database contention cannot block authentication or health.
4. **Malformed input is refused before journal access.** Method, authority, query bytes,
   identifier shape, body size, JSON shape and exact field names are decided before the journal opens.
   Every refusal body is a fixed vocabulary: `api.py`'s existing shapes plus `journal.py`'s own payload-free
   codes. An unopenable journal, an unexpected exception or a stored record this build cannot project is
   one 503 body that names nothing; the reason goes to the log alone. No path, exception text, credential
   or request value is echoed in a refusal.
5. **Nothing here writes a cycle.** The seam appends to the append-only `feedback` table and never
   modifies `cycles`, delivery, acceptance or expiry. A `quiet`, unanswered, failed or in-flight cycle is
   reported as `review: unknown` and `reviewable` only when the journal would accept a grade for it —
   being unreviewed is never evidence of being correct.
6. **Concurrency is the journal's decision, taken inside its own write transaction.** A caller echoes the
   cycle digest and the newest review ID it was shown; `Journal.feedback` refuses a changed digest
   (`cycle_digest_changed`) or a review that is no longer newest (`stale_review`) while holding the write
   lock, and returns the original receipt for a byte-identical retry of an ID it already holds.

The cycle list's `queue_reason` reuses the two reasons `local_observe/evaluation/feedback.py` puts in its
review queue, per row. The workload report's every-nth-quiet sampling is a property of a measured window,
so it is not applied here and no row claims a queue position.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any

from local_observe.log import get_logger
from local_observe.observer.contract import ObserverError, digest, name, strict_json

from .state import Actor, StateError, label, require

log = get_logger(__name__)

#: The environment variable naming the observer's private state directory. Unset is the documented off
#: switch; a set-but-blank value is a refusal, the way `LO_NOTIFICATION_MODE` treats a blank line.
ENVIRONMENT = 'LO_OBSERVER_REVIEW_STATE'

#: The journal file `Journal` owns inside that directory. Its absence means "no observer state here",
#: which is a refusal, never an empty page of results.
JOURNAL_FILE = 'observer.sqlite3'

#: The three literal paths this seam owns. Membership is an exact test with no prefix and no
#: trailing-slash folding, so every other path — including anything else under `/v1/observer/` — stays
#: the main API's to answer.
CYCLES_ROUTE = '/v1/observer/cycles'
CYCLE_ROUTE = '/v1/observer/cycle'
FEEDBACK_ROUTE = '/v1/observer/feedback'
ROUTES = frozenset({CYCLES_ROUTE, CYCLE_ROUTE, FEEDBACK_ROUTE})

#: The reviewer prefix the platform's authenticated human identities are recorded under. The OS-derived
#: `os-uid:` reviewer remains the CLI's, and nothing here can name it from a request body.
REVIEWER_PREFIX = 'platform-human:'

#: Newest-first page cap. The observer's own retrieval bound (`examples(limit=10..100)`) and the
#: platform's `/v1/records` default are both 100; a review surface with a larger cap is a page nobody
#: reads and a query that holds the journal's read lock longer than a human can wait.
MAX_PAGE = 100
#: Raw query bytes admitted before parsing. One canonical cycle ID plus a `limit` fits in far less, and
#: every legal value here is ASCII, so the bound costs nothing and stops an unbounded scan.
MAX_QUERY_BYTES = 256
#: Raw body bytes admitted before concatenation — the same ceiling `api.py` already applies to its own
#: POST bodies, so no route here accepts a larger request than the transport it hangs off.
MAX_BODY_BYTES = 65536
#: Nesting an observer review can legitimately reach: body, `values`, `outcome_refs`. Anything deeper is
#: a shape this surface does not accept, and refusing it is cheaper than bounding it later.
MAX_BODY_DEPTH = 8

#: The statuses a review can be recorded against. This is `observer.journal.REVIEWABLE_STATUSES`, kept
#: as a local literal because the journal is imported only on the enabled path (see `_open`);
#: `test_observer_review_api` asserts the two never drift apart, and the journal repeats this judgement
#: inside its own write transaction, so this copy only decides which honest status to answer with.
REVIEWABLE = ('completed', 'partial', 'failed')
#: The two review-queue reasons `evaluation/feedback.py` uses, and `None` for "this row needs nothing".
QUIET_SAMPLE = 'quiet-sample'
FINDING_OR_GAP = 'finding-or-coverage-gap'
#: The journal's own vocabulary for "no human has graded this". Never `correct`, never a default grade.
UNREVIEWED = 'unknown'
REVIEWED = 'reviewed'

# Fixed bodies. None is ever formatted with caller bytes, a path or an exception message.
NOT_FOUND = {'error': 'not_found'}
METHOD_NOT_ALLOWED = {'error': 'method_not_allowed'}
SUMMARY_UNAUTHORISED = {'error': 'summary_only'}
NOT_AUTHORISED = {'error': 'not_authorised', 'detail': 'Actor is not authorised for this operation'}
BODY_TOO_LARGE = {'error': 'body_too_large'}
#: The one answer for "this process may not read the observer's state, for a reason the caller cannot
#: act on": ownership, an unreadable or unversioned journal, a record that will not project, a driver
#: fault. Which of them it was is logged by class or by journal code and never returned.
STATE_UNAVAILABLE = {'error': 'observer_state_unavailable'}

#: `journal.py`'s verdicts on the review document a caller supplied. These are the caller's own error and
#: the codes are payload-free by that module's contract, so they may be named back.
FEEDBACK_REQUEST_CODES = frozenset({'invalid_fields', 'invalid_usefulness', 'invalid_correctness',
                                    'invalid_corrected_answer', 'invalid_outcome_refs',
                                    'invalid_review_seconds', 'invalid_export_approval',
                                    'unknown_outcome_reference', 'corrected_evidence_required_for_export'})
#: Codes that say the request was well-formed but the retained state no longer agrees with it.
FEEDBACK_CONFLICT_CODES = frozenset({'cycle_not_reviewable', 'feedback_id_reused', 'stale_review',
                                     'cycle_digest_changed'})
#: Every code a body-parse refusal may name; an unlisted one is answered with a plain `invalid_request`.
BODY_CODES = frozenset({'json_too_large', 'duplicate_json_key', 'invalid_json', 'structure_too_deep',
                        'invalid_object', 'too_many_items', 'string_too_long', 'nonfinite_number',
                        'nonfinite_json', 'invalid_value'})

_DIGEST = re.compile(r'\A[0-9a-f]{64}\Z')

# One page of the newest cycles, with the two facts a reviewer needs beside each record: whether the
# journal holds any feedback for it, and which review ID is newest. Correlated subqueries over a primary
# key and a `cycle_id` lookup, bounded by the same `limit` the outer query carries.
_PAGE_SQL = ('SELECT c.cycle_id, c.document, '
             'EXISTS(SELECT 1 FROM feedback f WHERE f.cycle_id = c.cycle_id) AS reviewed, '
             '(SELECT f.feedback_id FROM feedback f WHERE f.cycle_id = c.cycle_id '
             'ORDER BY f.rowid DESC LIMIT 1) AS latest_feedback_id '
             'FROM cycles c{where} ORDER BY c.rowid DESC LIMIT ?')
_CURSOR_SQL = 'SELECT c.rowid FROM cycles c WHERE c.cycle_id = ? LIMIT 1'
_COUNT_SQL = 'SELECT count(*) FROM cycles'


def state_path_from_environment(environ: dict[str, str] | None = None) -> Path | None:
    """Return the observer state directory this process may review, or ``None`` when disabled.

    Called by `api.app_factory` before any state file is opened, so a deployment that names a missing
    journal refuses to start instead of booting a platform with a review surface pointed at nothing.

    Args:
        environ: The environment to read; defaults to this process's.

    Returns:
        The absolute directory holding an existing `observer.sqlite3`, or ``None`` when
        ``LO_OBSERVER_REVIEW_STATE`` is unset.

    Raises:
        ValueError: The variable is set but blank, names a relative path, or names a directory with no
            existing journal. Only the variable's name appears in any of these messages.
    """
    values = os.environ if environ is None else environ
    declared = values.get(ENVIRONMENT)
    if declared is None:
        return None
    if not declared.strip():
        raise ValueError(f'{ENVIRONMENT} is set but blank; unset it or name an existing observer state '
                         f'directory')
    return existing_state(declared)


def existing_state(value: Path | str) -> Path:
    """Return ``value`` as an absolute directory that already holds a journal, refusing every else.

    Raises:
        ValueError: A blank or relative path, or a directory with no `observer.sqlite3` regular file. A
            directory this process cannot stat is refused with the same words as one that does not exist:
            the caller cannot fix either by reading a permission detail.
    """
    path = Path(value) if isinstance(value, (str, Path)) else Path(str(value))
    if not str(value).strip():
        raise ValueError(f'{ENVIRONMENT} names no state directory')
    if not path.is_absolute():
        raise ValueError(f'{ENVIRONMENT} must name an absolute state directory')
    try:
        journal = path / JOURNAL_FILE
        if not journal.is_file():
            raise ValueError(f'{ENVIRONMENT} must name an existing observer journal; no {JOURNAL_FILE} '
                             f'was found to review')
    except OSError:
        raise ValueError(f'{ENVIRONMENT} must name an existing observer journal; no {JOURNAL_FILE} '
                         f'was found to review') from None
    return path


def owns(path: Any) -> bool:
    """Return whether one of the three review paths is named exactly by *path*."""
    return isinstance(path, str) and path in ROUTES


class _Refusal(Exception):
    """One answer this edge already chose, raised out of the helper that chose it.

    Private, never logged, and carries only a fixed body: it exists so the checks below can return a
    value instead of every caller re-testing one.
    """

    def __init__(self, status: int, body: dict[str, Any]) -> None:
        super().__init__(body['error'])
        self.status = status
        self.body = body


def _identifier(value: Any) -> str:
    """Return a bounded identifier, refusing anything else before the journal sees it."""
    try:
        return name(value)
    except ObserverError:
        raise _Refusal(400, {'error': 'invalid_request', 'detail': 'invalid_identifier'}) from None


def _digest(value: Any) -> str:
    """Return a lowercase SHA-256 digest, refusing anything else before it is compared to anything."""
    if not isinstance(value, str) or _DIGEST.match(value) is None:
        raise _Refusal(400, {'error': 'invalid_request', 'detail': 'invalid_cycle_digest'})
    return value


def _query(raw: Any, allowed: set[str]) -> dict[str, str]:
    """Return the named query parameters, refusing every other spelling of a query string.

    Exactly `name=value` pairs, names from *allowed*, no repeat, no blank, no bare `&`, ASCII only and
    bounded first — so nothing unbounded is ever traversed. Percent-decoding is deliberately absent:
    every legal identifier here is already URL-safe, and a decoder that replaces undecodable bytes
    would answer "what did the caller name?" with a guess.
    """
    body = raw if isinstance(raw, bytes) else b''
    if len(body) > MAX_QUERY_BYTES:
        raise _Refusal(400, {'error': 'invalid_request', 'detail': 'query_too_large'})
    try:
        text = body.decode('ascii')
    except UnicodeDecodeError:
        raise _Refusal(400, {'error': 'invalid_request', 'detail': 'invalid_query'}) from None
    found: dict[str, str] = {}
    for segment in text.split('&') if text else ():
        key, separator, value = segment.partition('=')
        if not separator or not key or not value or key not in allowed or key in found:
            raise _Refusal(400, {'error': 'invalid_request', 'detail': 'invalid_query'})
        found[key] = value
    return found


def _page(raw: Any) -> tuple[int, str | None]:
    """Return the ``(limit, after)`` a cycle page asks for, with the defaults spelled out."""
    values = _query(raw, {'limit', 'after'})
    limit = MAX_PAGE
    if 'limit' in values:
        text = values['limit']
        if not text.isascii() or not text.isdecimal() or str(int(text)) != text or not 1 <= int(text) <= MAX_PAGE:
            raise _Refusal(400, {'error': 'invalid_request', 'detail': 'invalid_limit'})
        limit = int(text)
    return limit, (_identifier(values['after']) if 'after' in values else None)


def _cycle_id(raw: Any) -> str:
    """Return the one cycle identifier a detail read names."""
    values = _query(raw, {'cycle_id'})
    if set(values) != {'cycle_id'}:
        raise _Refusal(400, {'error': 'invalid_request', 'detail': 'cycle_id_required'})
    return _identifier(values['cycle_id'])


def _summary(cycle_id: str, document: Any, reviewed: bool, latest_feedback_id: Any) -> dict[str, Any]:
    """Project one stored cycle into a review summary — no evidence, no answer, no grade.

    The projection is total or it refuses: a record that lacks a field, or carries a type this surface
    cannot name, is state this build cannot read, and answering with a partial row would be a claim about
    a cycle nobody has read.
    """
    if not isinstance(document, dict):
        raise _Refusal(503, STATE_UNAVAILABLE)
    try:
        status = document['status']
        coverage = document['coverage']
        decision = document['decision']
        mode = document['mode']
        delivery_status = document['delivery']['status']
        answer = document['answer']
        started_at, ended_at = document['started_at'], document['ended_at']
    except (KeyError, TypeError) as exc:
        log.warning('Observer cycle cannot be projected', extra={'error_class': type(exc).__name__})
        raise _Refusal(503, STATE_UNAVAILABLE) from None
    findings: Any
    if answer is None:
        findings = []
    elif isinstance(answer, dict):
        findings = answer.get('findings') or []
    else:
        raise _Refusal(503, STATE_UNAVAILABLE)
    if (not isinstance(status, str) or not isinstance(coverage, str) or not isinstance(mode, str)
            or not isinstance(delivery_status, str) or decision not in (None, 'quiet', 'watch', 'tell')
            or not isinstance(findings, list)
            or not (ended_at is None or isinstance(ended_at, str))):
        raise _Refusal(503, STATE_UNAVAILABLE)
    # The same per-row rule the workload report applies, without its window-based quiet sampling: a
    # complete quiet result with no grade is a sample, anything that spoke or fell short is a gap. A
    # cycle that cannot be graded yet (still `running`, or `skipped`) gets no reason at all: the report
    # counts a still-open coverage gap inside a measured window, while a review surface that queues work
    # nobody can review yet is a form that fails the moment it is opened.
    gap = coverage != 'complete' or bool(findings) or decision == 'tell'
    quiet = decision == 'quiet' and coverage == 'complete'
    reviewable = status in REVIEWABLE
    reason: str | None = None
    if reviewable and not reviewed:
        reason = FINDING_OR_GAP if gap else (QUIET_SAMPLE if quiet else None)
    return {'cycle_id': cycle_id, 'started_at': started_at, 'ended_at': ended_at, 'status': status,
            'coverage': coverage, 'decision': decision, 'mode': mode, 'delivery_status': delivery_status,
            'review': REVIEWED if reviewed else UNREVIEWED, 'reviewable': reviewable,
            'findings': len(findings), 'queue_reason': reason,
            'latest_feedback_id': latest_feedback_id}


class ObserverReview:
    """The three review routes over one existing observer journal directory."""

    def __init__(self, state: Path | str, *, context=None, index_path=None, display_config=None) -> None:
        """Bind this service to an existing journal, refusing any other configuration.

        Raises:
            ValueError: ``state`` is blank, relative, or a directory with no journal to review — the
                same refusals `state_path_from_environment` makes, so a caller that builds an app
                directly is refused exactly as a deployment through the environment is.
        """
        self.state = existing_state(state)
        self.context = context
        self.index_path = index_path
        self.display = display_config or {}
        self._capacity = threading.BoundedSemaphore(4)
        self._jobs: set[asyncio.Future] = set()
        try:
            journal = _open(self.state)
            journal.close()
        except (OSError, sqlite3.Error, ObserverError, _Refusal):
            raise ValueError('LO_OBSERVER_REVIEW_STATE requires an owned existing observer journal') from None

    def owns(self, path: Any) -> bool:
        """Return whether *path* is one of this service's three routes."""
        return owns(path)

    async def handle(self, scope: dict[str, Any], receive: Any, actor: Actor | None
                     ) -> tuple[int, dict[str, Any]] | None:
        """Answer one review route, or return ``None`` when the caller disconnected mid-body.

        Called by `api.py` after bearer authentication and before its own GET/POST gates, so the role
        test below is the only authority decision these paths get. `api.py` classifies anything raised
        out of here exactly as it classifies its own handlers.
        """
        path, method = scope.get('path'), scope.get('method')
        try:
            self._authorise(actor)
            if method == 'GET' and path == CYCLES_ROUTE:
                return 200, await self._offloop(self._cycles, scope.get('query_string', b''))
            if method == 'GET' and path == CYCLE_ROUTE:
                return 200, await self._offloop(self._cycle, scope.get('query_string', b''))
            if method == 'POST' and path == FEEDBACK_ROUTE:
                if scope.get('query_string'):
                    # A review submission is a body. A query parameter on this route could only ever be
                    # ignored, and an ignored field on a form that decides a human grade is a defect the
                    # caller should meet at once rather than a silent difference in what was recorded.
                    raise _Refusal(400, {'error': 'invalid_request', 'detail': 'invalid_query'})
                raw = await _body(receive)
                if raw is None:
                    return None
                return 200, await self._offloop(self._append, raw, actor)
            if method in ('GET', 'POST'):
                # An owned path with the other method: the path is ours, the verb is not.
                return 405, METHOD_NOT_ALLOWED
        except _Refusal as refusal:
            return refusal.status, refusal.body
        return 405, METHOD_NOT_ALLOWED

    async def _offloop(self, operation, *args):
        if not self._capacity.acquire(blocking=False):
            raise _Refusal(503, {'error': 'observer_review_busy'})

        def run():
            try:
                return operation(*args)
            finally:
                # Cancellation is not completion: only the actual operation returns capacity.
                self._capacity.release()

        try:
            job = asyncio.get_running_loop().run_in_executor(None, run)
        except BaseException:
            self._capacity.release()
            raise
        self._jobs.add(job)

        def finished(future):
            self._jobs.discard(future)
            if not future.cancelled():
                future.exception()

        job.add_done_callback(finished)
        return await asyncio.shield(job)

    def _authorise(self, actor: Actor | None) -> None:
        """Refuse every credential that is not an authenticated human, before any journal is opened."""
        if actor is not None and actor.role == 'summary':
            # The transport's own word for this role, kept identical to every other route's answer so a
            # summary credential cannot tell this surface from any other by probing a status.
            raise _Refusal(403, SUMMARY_UNAUTHORISED)
        try:
            require(actor, 'human')
        except StateError:
            raise _Refusal(403, NOT_AUTHORISED) from None

    def _journal(self, work: Any, *, request_codes: frozenset[str] = frozenset()) -> Any:
        """Open the existing journal, run one bounded call, and close it before the answer travels.

        *request_codes* names the journal codes that judge the caller's own submission on this call site;
        a code outside them is treated as state this process cannot use, because the only codes the
        journal raises for its own reasons (`private_owned_directory_required`, `unsupported_journal_version`,
        `duplicate_json_key` on a *stored* document) are exactly the ones a caller did not cause.
        """
        journal = None
        try:
            journal = _open(self.state)
            return work(journal)
        except _Refusal:
            raise
        except ObserverError as exc:
            code = str(exc)
            if code in FEEDBACK_CONFLICT_CODES:
                raise _Refusal(409, {'error': 'conflict', 'detail': code}) from None
            if code in request_codes:
                raise _Refusal(400, {'error': 'invalid_request', 'detail': code}) from None
            log.warning('Observer review state refused', extra={'refusal_code': code})
            raise _Refusal(503, STATE_UNAVAILABLE) from None
        except (OSError, sqlite3.Error) as exc:
            log.warning('Observer review state failed', extra={'error_class': type(exc).__name__})
            raise _Refusal(503, STATE_UNAVAILABLE) from None
        finally:
            if journal is not None:
                try:
                    journal.close()
                except (OSError, sqlite3.Error, ObserverError) as exc:
                    # The answer this call computed is already final; a descriptor we could not hand back
                    # is logged, never charged to the caller.
                    log.warning('Observer review journal close failed',
                                extra={'error_class': type(exc).__name__})

    def _cycles(self, raw_query: bytes) -> dict[str, Any]:
        """Return the newest cycle summaries, with truncation stated rather than inferred."""
        limit, after = _page(raw_query)

        def work(journal: Any) -> dict[str, Any]:
            if after is None:
                where, arguments = '', [limit + 1]
            else:
                cursor = journal.db.execute(_CURSOR_SQL, (after,)).fetchone()
                if cursor is None:
                    # The cursor names no retained cycle. That is a fact about the request, and it cannot
                    # be answered with an empty page that would also be the answer for a short journal.
                    raise _Refusal(404, NOT_FOUND)
                where, arguments = ' WHERE c.rowid < ?', [cursor[0], limit + 1]
            rows = journal.db.execute(_PAGE_SQL.format(where=where), tuple(arguments))
            # One row more than the page was asked for, so "there is a newer-or-older side you have not
            # seen" is a measurement and not a guess: `truncated` is true only when a row really was cut,
            # and `next_after` names the cursor that returns the next page.
            page, truncated = [], False
            for row in rows:
                if len(page) == limit:
                    truncated = True
                    break
                # Retain summaries only: a page of 100 maximum-size cycle documents is 50 MiB.
                page.append(_summary(row[0], strict_json(row[1], 524288, max_depth=20), bool(row[2]), row[3]))
            total = journal.db.execute(_COUNT_SQL).fetchone()[0]
            return {'schema_version': 1,
                    'cycles': page,
                    'limit': limit, 'returned': len(page), 'total_cycles': total,
                    'truncated': truncated,
                    'next_after': page[-1]['cycle_id'] if truncated and page else None}

        return self._journal(work)

    def _cycle(self, raw_query: bytes) -> dict[str, Any]:
        """Return one retained replay, the digest a review form must echo, and the newest review ID."""
        expanded = raw_query.endswith(b'&view=review')
        cycle_id = _cycle_id(raw_query.removesuffix(b'&view=review'))

        def work(journal: Any) -> dict[str, Any]:
            cycle = journal.get(cycle_id)
            if cycle is None:
                raise _Refusal(404, NOT_FOUND)
            total = journal.db.execute('SELECT count(*) FROM feedback WHERE cycle_id=?', (cycle_id,)).fetchone()[0]
            rows = journal.db.execute('SELECT document FROM feedback WHERE cycle_id=? ORDER BY rowid DESC LIMIT 100',
                                      (cycle_id,)).fetchall()
            feedback = [strict_json(row[0]) for row in reversed(rows)]
            for record in feedback:
                record.setdefault('review_seconds', None)
            replay = {**cycle, 'review': 'reviewed' if feedback else 'unknown', 'feedback': feedback}
            extra = {}
            if expanded:
                last = journal.db.execute(
                    'SELECT cycle_id,document FROM feedback ORDER BY rowid DESC LIMIT 1').fetchone()
                previous = journal.get(last[0]) if last and last[0] != cycle_id else None
                stamp = strict_json(last[1]).get('recorded_at') if last else None
                if previous:
                    from local_observe.observer.contract import instant
                    if not stamp or not cycle.get('started_at') or instant(cycle['started_at']) <= instant(stamp):
                        previous = None
                from .presentation import dependency_info, resource_info
                context = {'native': self.display.get('native_views'), 'console': self.display.get('console_url')}
                if self.context:
                    try:
                        context.update(self.context(cycle_id) or {})
                    except (LookupError, OSError, ValueError, sqlite3.Error):
                        context['missing'] = ['Resource context unavailable']
                extra['experience'] = experience(cycle, feedback=feedback, context=context,
                                                 previous=previous, native=context.get('native'))
                for source in extra['experience']['coverage']['sources']:
                    resource = source.get('resource_id')
                    if self.index_path and resource:
                        source.update(resource_info(self.index_path, resource, self.display))
                        source.update(dependency_info(self.index_path, resource, self.display))
                extra['experience']['last_review'] = {'at': stamp, 'cycle_id': last[0]} if last else None
            return {**extra, 'schema_version': 1, 'cycle_sha256': digest(cycle),
                    'reviewable': cycle['status'] in REVIEWABLE,
                    'latest_feedback_id': feedback[-1]['feedback_id'] if feedback else None,
                    'feedback_total': total, 'feedback_truncated': total > len(feedback),
                    'replay': replay}

        return self._journal(work)

    def _append(self, raw: bytes, actor: Actor) -> dict[str, Any]:
        """Validate one review submission exactly, then let the journal decide it under its write lock."""
        document = _object(raw)
        if set(document) != {'cycle_id', 'feedback_id', 'cycle_sha256', 'previous_feedback_id', 'values'}:
            # Exact, not a subset: a body carrying `reviewer`, `identity` or `role` is an attempt to
            # supply the authority this process decides, and a missing field is an unfinished form.
            raise _Refusal(400, {'error': 'invalid_request', 'detail': 'invalid_fields'})
        cycle_id = _identifier(document['cycle_id'])
        feedback_id = _identifier(document['feedback_id'])
        cycle_sha256 = _digest(document['cycle_sha256'])
        previous = document['previous_feedback_id']
        previous_id = None if previous is None else _identifier(previous)
        values = document['values']
        identity = actor.identity
        try:
            label(identity)
        except StateError:
            # The mounted credential set named an identity this journal cannot retain. That is a
            # deployment fact, not something the caller can correct.
            log.warning('Observer reviewer identity is unusable', extra={'refusal_code': 'invalid_identifier'})
            raise _Refusal(503, STATE_UNAVAILABLE) from None

        def submit(journal: Any) -> dict[str, Any]:
            # One journal open, one write transaction. A cycle that is not retained is answered here (404),
            # because "no such cycle" is not a state collision; whether a retained cycle can be graded at
            # all is the journal's decision (`cycle_not_reviewable`), taken while it holds the write lock.
            if journal.get(cycle_id) is None:
                raise _Refusal(404, NOT_FOUND)
            record = journal.feedback(cycle_id, feedback_id, values,
                                      reviewer=REVIEWER_PREFIX + identity, cycle_sha256=cycle_sha256,
                                      previous_feedback_id=previous_id)
            return {'schema_version': 1, 'feedback': record}

        return self._journal(submit, request_codes=FEEDBACK_REQUEST_CODES)


def _open(state: Path) -> Any:
    """Open the existing journal, refusing a state directory whose journal has disappeared since startup.

    Raises:
        _Refusal: `observer_state_unavailable` when the file is not there. The observer's `Journal`
            creates a database it is pointed at, so this check is what keeps a deleted or never-created
            state directory from becoming a reviewable empty one.
    """
    try:
        if not (state / JOURNAL_FILE).is_file():
            raise _Refusal(503, STATE_UNAVAILABLE)
    except OSError:
        raise _Refusal(503, STATE_UNAVAILABLE) from None
    # Imported here, and only on the enabled path: the journal module pulls the observer's contract and
    # an app that serves no review request must not pay for either, and nothing in the observer package
    # may be able to fail a platform import on its account.
    from local_observe.observer.journal import Journal
    return Journal(state, create=False)


async def _body(receive: Any) -> bytes | None:
    """Collect the request body under `MAX_BODY_BYTES`, or return ``None`` on a disconnect.

    The size test is against `len(collected) + len(pending)` before concatenation, so an oversized body
    is refused by the chunk that would have overflowed the buffer rather than by the buffer — the same
    shape `api.py` and `verification_api.py` use.
    """
    collected = bytearray()
    while True:
        chunk = await receive()
        if chunk['type'] == 'http.disconnect':
            return None
        pending = chunk.get('body', b'')
        if len(collected) + len(pending) > MAX_BODY_BYTES:
            raise _Refusal(413, BODY_TOO_LARGE)
        collected += pending
        if not chunk.get('more_body'):
            return bytes(collected)


def _object(raw: bytes) -> dict[str, Any]:
    """Return the submitted review as a parsed object, refusing every other spelling of bytes.

    Duplicate keys, non-finite numbers, oversized or over-deep documents and undecodable UTF-8 are all
    refused here with a journal code or one fixed sentence — never with a decoder message quoting the
    caller's text, and never by letting `json.loads` silently keep the last of two repeated keys.
    """
    try:
        document = strict_json(raw, MAX_BODY_BYTES, max_depth=MAX_BODY_DEPTH)
    except ObserverError as exc:
        code = str(exc)
        raise _Refusal(400, {'error': 'invalid_request',
                             'detail': code if code in BODY_CODES else 'invalid_request'}) from None
    if not isinstance(document, dict):
        raise _Refusal(400, {'error': 'invalid_request', 'detail': 'invalid_object'})
    return document


# Optional read projection. No writes or notifications.
EXPERIENCE_SCHEMA = 1
#: Outcome words, in precedence order. `failed`, `partial` and `running` describe the
#: cycle before its decision: a partial quiet run is a gap, not a quiet hour.
OUTCOMES = ('failed', 'partial', 'running', 'missing', 'finding', 'watch', 'quiet')
#: The only URL shape a native view may carry. A telephone number, a `javascript:` URL or
#: a relative guess is not a view, and an unvalidated link is how a retained string
#: becomes navigation.
_NATIVE_URL = re.compile(r'\Ahttps://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?(?:/[^\s<>"\']*)?\Z')


def _findings(cycle: dict[str, Any]) -> list[dict[str, Any]]:
    answer = cycle.get('answer')
    if not isinstance(answer, dict):
        return []
    found = answer.get('findings')
    return found if isinstance(found, list) else []


def outcome(cycle: dict[str, Any]) -> dict[str, Any]:
    """Classify one retained cycle as quiet, watch, finding, partial, failed or missing.

    The classification is a statement about this record only. It never upgrades a model
    hypothesis to a fact and never turns absent evidence into a quiet hour.
    """
    status = cycle.get('status')
    coverage = cycle.get('coverage')
    decision = cycle.get('decision')
    evidence = cycle.get('evidence') if isinstance(cycle.get('evidence'), list) else []
    findings = _findings(cycle)
    if status == 'failed' or coverage == 'failed':
        name, reason = 'failed', 'The cycle failed or its coverage failed; no verdict was retained.'
    elif status == 'partial' or coverage == 'partial':
        name, reason = 'partial', 'Part of the investigation completed; the missing part stays a gap.'
    elif status == 'running':
        name, reason = 'running', 'The cycle is still running; nothing is concluded yet.'
    elif status != 'completed' or coverage != 'complete' or not evidence:
        name, reason = 'missing', 'No usable evidence was retained, so a quiet result is unavailable.'
    elif decision == 'tell' or findings:
        name, reason = 'finding', 'The observer recorded a finding; the explanation remains unverified.'
    elif decision == 'watch':
        name, reason = 'watch', 'The observer asked for another look rather than reporting a finding.'
    elif decision == 'quiet':
        name, reason = 'quiet', 'This window was quiet. That is not proof the system is healthy.'
    else:
        name, reason = 'missing', 'No decision and no complete evidence were retained.'
    return {'outcome': name, 'reason': reason,
            'decision': decision, 'status': status, 'coverage': coverage,
            'findings': len(findings)}


def stable_link(cycle_id: str) -> dict[str, str]:
    """The one browser link and the one API link for a retained cycle.

    Both are derived from the journal identifier alone, so a link that worked on a
    desktop opens the same record after signing in on a phone.
    """
    _identifier(cycle_id)
    return {'web': '/#investigation=' + cycle_id,
            'api': CYCLE_ROUTE + '?cycle_id=' + cycle_id}


def _rows(item: dict[str, Any]) -> list[dict[str, Any]]:
    rows = item.get('rows')
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _number(value: Any) -> float | None:
    import math
    if type(value) in (int, float) and math.isfinite(value):
        return value
    return None


def changes(cycle: dict[str, Any], feedback: list[dict[str, Any]] | None = None,
            previous: dict[str, Any] | None = None) -> dict[str, Any]:
    """What moved inside this window, and what moved since the last reviewed cycle.

    A numeric source contributes its first and last value in time order; a log source
    contributes a row count, never a value it does not have.
    """
    from local_observe.observer.contract import encoded, instant

    def difference(a, b):
        import math
        delta = a - b
        return round(delta, 6) if math.isfinite(delta) else None

    def series(document):
        for item in (document or {}).get('evidence', []):
            if not isinstance(item, dict):
                continue
            groups = {}
            for row in _rows(item):
                number = _number(row.get('value'))
                if number is not None:
                    groups.setdefault(encoded(row.get('labels')), []).append((row.get('timestamp'), number))
            for labels, samples in (groups or {None: []}).items():
                key = (item.get('resource_id'), item.get('source'), item.get('metric_name'), labels)
                try:
                    ordered = sorted((instant(stamp), value) for stamp, value in samples)
                except (ObserverError, TypeError, ValueError):
                    ordered = []
                if len({pair[0] for pair in ordered}) != len(ordered):
                    ordered = []
                yield key, ordered, len(samples) if samples else len(_rows(item))

    before = {key: points[-1] for key, points, _ in series(previous) if points}
    rows = []
    for key, points, count in series(cycle):
        first = points[0][1] if points else None
        last = points[-1][1] if points else None
        prior = before.get(key)
        baseline = prior[1] if prior and points and prior[0] < points[0][0] else None
        rows.append({'resource_id': key[0], 'source': key[1], 'metric': key[2], 'labels': key[3],
                     'rows': count, 'first': first, 'last': last,
                     'delta': difference(last, first) if len(points) > 1 else None,
                     'previous': baseline,
                     'since_previous': difference(last, baseline) if baseline is not None else None})
    return {'basis': 'since the previous cycle' if previous else 'within this window',
            'since': (previous or {}).get('ended_at'), 'changes': rows}


def facts(cycle: dict[str, Any]) -> dict[str, Any]:
    """Cited facts, contrary facts and the unverified hypothesis, resolved exactly.

    A schema-2 assessment carries application-resolved facts and conflict IDs. A schema-1
    answer carries citations, which are resolved against the retained rows here. Neither
    path invents a row: a citation that does not resolve is omitted from `cited` and named
    in `unresolved`.
    """
    evidence = {item.get('evidence_id'): item for item in (cycle.get('evidence') or [])
                if isinstance(item, dict)}
    calls = cycle.get('model_calls') if isinstance(cycle.get('model_calls'), list) else []
    assessment = None
    for call in reversed(calls):
        if isinstance(call, dict) and isinstance(call.get('assessment'), dict):
            assessment = call['assessment']
            break
    answer = cycle.get('answer') if isinstance(cycle.get('answer'), dict) else {}
    cited: list[dict[str, Any]] = []
    unresolved: list[str] = []
    contrary: set[str] = set()
    if assessment is not None:
        contrary = {item for item in assessment.get('conflicts', []) if isinstance(item, str)}
        for fact in assessment.get('facts') or []:
            if not isinstance(fact, dict):
                continue
            cited.append({'fact_id': fact.get('fact_id'), 'source': fact.get('source'),
                          'resource_id': fact.get('resource_id'), 'evidence_id': fact.get('evidence_id'),
                          'row_index': fact.get('row_index'), 'field': fact.get('field'),
                          'value': fact.get('value'), 'calculation': fact.get('calculation'),
                          'timestamp': _row_value(evidence, fact, 'timestamp'),
                          'contrary': fact.get('fact_id') in contrary})
        hypothesis = assessment.get('hypothesis')
    else:
        hypothesis = None
        for citation in answer.get('citations') or []:
            if not isinstance(citation, dict):
                continue
            item = evidence.get(citation.get('evidence_id'))
            stamp = _row_value(evidence, citation, 'timestamp')
            if (item is None or stamp is None
                    or _row_value(evidence, citation, citation.get('field')) != citation.get('value')):
                unresolved.append(str(citation.get('evidence_id')))
                continue
            cited.append({'fact_id': None, 'source': item.get('source'),
                          'resource_id': item.get('resource_id'),
                          'evidence_id': citation.get('evidence_id'),
                          'row_index': citation.get('row_index'), 'field': citation.get('field'),
                          'value': citation.get('value'), 'calculation': 'identity',
                          'timestamp': stamp, 'contrary': False})
    if not isinstance(hypothesis, str):
        hypothesis = answer.get('rationale') if isinstance(answer.get('rationale'), str) else None
    return {'cited': cited, 'unresolved': sorted(set(unresolved)),
            'contrary': [item for item in cited if item['contrary']],
            'hypothesis': hypothesis, 'hypothesis_verified': False}


def _row_value(evidence: dict[str, dict[str, Any]], citation: dict[str, Any], field: str) -> Any:
    item = evidence.get(citation.get('evidence_id'))
    index = citation.get('row_index')
    if item is None or type(index) is not int:
        return None
    rows = _rows(item)
    if not 0 <= index < len(rows):
        return None
    return rows[index].get(field)


def _scope_resources(cycle: dict[str, Any]) -> list[str]:
    """The resources this record measured or cited, in first-seen order.

    This is the scope a trusted change must belong to before it can describe what moved: a
    change to an unrelated resource is not this cycle's missing input.
    """
    resources = []
    for item in cycle.get('evidence') or []:
        if isinstance(item, dict) and isinstance(item.get('resource_id'), str):
            resources.append(item['resource_id'])
    for fact in facts(cycle)['cited']:
        if isinstance(fact.get('resource_id'), str):
            resources.append(fact['resource_id'])
    return list(dict.fromkeys(resources))


def topology(cycle: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
    """The declared one-hop graph around this cycle, and the impact it implies.

    Only `context.dependencies` entries of kind `declared` are drawn. An inference read
    from a span is not a declaration and is never labelled as one. The affected resource
    is the one the cycle cited or measured; only callers independently observed as slow count as impact.
    """
    context = context if isinstance(context, dict) else {}
    resources = _scope_resources(cycle)
    edges = [{'caller': item['caller'], 'uses': item['uses'], 'kind': item['kind']}
             for item in context.get('dependencies') or []
             if isinstance(item, dict) and item.get('kind') == 'declared'
             and isinstance(item.get('caller'), str) and isinstance(item.get('uses'), str)]
    # The opening subject is the first resource the cycle measured or cited; a caller
    # log later in the list names a symptom rather than the thing that changed.
    affected = resources[0] if resources else None
    impacted = [edge['caller'] for edge in edges if edge['uses'] == affected]
    return {'nodes': resources, 'edges': edges, 'affected': affected,
            'impacted': list(dict.fromkeys(item for item in impacted if item in context.get('slow_callers', []))),
            'declared_only': True}


def coverage(cycle: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
    """Per-source coverage plus the inputs the cycle never had.

    A trusted change row whose coverage is partial (or absent) is a missing input when it
    belongs to a resource this cycle measured or cited. It keeps `complete` false and names the
    field so the next check can request it. A change to another resource is ignored: it did not
    constrain this window.
    """
    context = context if isinstance(context, dict) else {}
    sources = [{'source': item.get('source'), 'resource_id': item.get('resource_id'),
                'coverage': item.get('coverage'), 'rows': len(_rows(item)),
                'observed_at': item.get('observed_at')}
               for item in cycle.get('evidence') or [] if isinstance(item, dict)]
    missing = [item for item in context.get('missing') or [] if isinstance(item, str)]
    scope = set(_scope_resources(cycle))
    from local_observe.inventory.validation import is_secret_key
    for item in context.get('changes') or []:
        if (not isinstance(item, dict) or not isinstance(item.get('resource_id'), str)
                or item['resource_id'] not in scope):
            continue
        if item.get('coverage') == 'complete':
            continue
        field = item.get('field')
        if not isinstance(field, str) or not field or is_secret_key(field):
            continue
        gap = 'change:' + field
        if gap not in missing:
            missing.append(gap)
    for item in cycle.get('activity', []):
        if isinstance(item, dict) and item.get('status') in ('skipped', 'failed', 'running', 'partial'):
            missing.append(str(item.get('source')) + ' (' + str(item.get('error') or item['status']) + ')')
    incomplete = [item['source'] for item in sources if item.get('coverage') != 'complete']
    return {'sources': sources, 'missing_inputs': missing,
            'incomplete_sources': incomplete,
            'complete': cycle.get('coverage') == 'complete' and bool(sources) and not incomplete and not missing}


def native_views(cycle: dict[str, Any], native: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Configured native links for the cycle's resources, with no guessed destination."""
    native = native if isinstance(native, dict) else {}
    resources = []
    for item in cycle.get('evidence') or []:
        if isinstance(item, dict) and isinstance(item.get('resource_id'), str):
            resources.append(item['resource_id'])
    result = []
    for resource_id in list(dict.fromkeys(resources)):
        item = native.get(resource_id)
        if isinstance(item, dict) and isinstance(item.get('url'), str) \
                and _NATIVE_URL.match(item['url']) and isinstance(item.get('label'), str):
            result.append({'resource_id': resource_id, 'label': item['label'][:160],
                           'url': item['url']})
        else:
            result.append({'resource_id': resource_id, 'label': 'Native view not configured',
                           'url': None})
    return result


def next_check(cycle: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
    """The next useful check: a permitted follow-up source, or the evidence that is missing."""
    answer = cycle.get('answer') if isinstance(cycle.get('answer'), dict) else {}
    follow = [item for item in answer.get('follow_up') or [] if isinstance(item, str)]
    context = context if isinstance(context, dict) else {}
    missing = coverage(cycle, context)['missing_inputs']
    evidence = cycle.get('evidence') if isinstance(cycle.get('evidence'), list) else []
    if follow:
        text = 'Request the permitted follow-up source(s): ' + ', '.join(follow) + '.'
    elif missing:
        text = 'Request the missing input(s): ' + ', '.join(missing) + ', before explaining the cause.'
    elif not evidence:
        text = 'Re-run the same window with a reachable source before drawing a conclusion.'
    else:
        text = 'Re-run the same window and compare it with the previous ordinary cycle.'
    return {'follow_up': follow, 'missing': missing, 'text': text}


def observations(context, resources):
    """Expose only display fields from trusted, cycle-scoped resource and incident projections."""
    rows = []
    for item in context.get('changes', [])[:50]:
        if isinstance(item, dict) and item.get('resource_id') in resources:
            from local_observe.inventory.validation import is_secret_key
            if is_secret_key(str(item.get('field', ''))):
                continue
            rows.append({key: item[key] for key in ('resource_id', 'source', 'field', 'before', 'after',
                                                     'observed_at', 'coverage', 'confidence')
                         if isinstance(item.get(key), (str, int, float, bool))})
    incident = context.get('incident') or {}
    for item in incident.get('occurrences', [])[:50]:
        if isinstance(item, dict) and item.get('resource_id') in resources:
            rows.append({'incident_id': incident.get('incident_id'),
                         **{key: item.get(key) for key in ('resource_id', 'source', 'event_id', 'source_event_id',
                                                          'status', 'severity', 'observed_at')}})
    if isinstance(context.get('backup_started'), str):
        rows.append({'backup_started': context['backup_started'],
                     'prior_latency_ms': [item.get('write_latency_ms') for item in context.get('prior_backups', [])[:10]
                                          if isinstance(item, dict)]})
    return rows


def experience(cycle: dict[str, Any], *, feedback: list[dict[str, Any]] | None = None,
               context: dict[str, Any] | None = None, previous: dict[str, Any] | None = None,
               native: dict[str, Any] | None = None) -> dict[str, Any]:
    """One joined-up review projection for a retained cycle, phone and desktop alike.

    Every value here is derived from the record and the caller's declared context. There
    is no model call, no journal write and no notification. Strings stay data: a caller
    that renders them must use text content, exactly as the review page does.
    """
    facts_view = facts(cycle)
    graph = topology(cycle, context)
    context = context or {}
    from local_observe.observer.contract import redact
    return {'schema_version': EXPERIENCE_SCHEMA,
            'console': context.get('console') if isinstance(context.get('console'), str)
            and _NATIVE_URL.fullmatch(context['console']) and not set('?#').intersection(context['console'])
            else None,
            'observations': redact(observations(context, graph['nodes'])),
            'cycle_id': cycle.get('cycle_id'),
            'link': stable_link(cycle['cycle_id']) if isinstance(cycle.get('cycle_id'), str) else None,
            'outcome': outcome(cycle),
            'changes': changes(cycle, feedback, previous),
            'coverage': coverage(cycle, context),
            'topology': graph,
            'native_views': native_views(cycle, native),
            'cited': facts_view['cited'],
            'unresolved_citations': facts_view['unresolved'],
            'contrary': facts_view['contrary'],
            'hypothesis': {'text': facts_view['hypothesis'],
                           'verified': facts_view['hypothesis_verified']},
            'impact': {'affected': graph['affected'], 'resources': graph['impacted'],
                       'text': ('Affected callers: ' + ', '.join(graph['impacted'])
                                if graph['impacted'] else 'Caller impact is unknown.')},
            'next_check': next_check(cycle, context),
            'reviews': {'held': len(feedback or []),
                        'newest': (feedback or [])[-1].get('feedback_id') if feedback else None}}
