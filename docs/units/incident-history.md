# Review incident history in recording mode

Use the platform's Python interface on an isolated copy of the platform database.
For observer evidence, use the matching protected journal. Keep delivery workers stopped.
No endpoint, trigger, Telegram channel or board connection is added. The simulator never
claims a delivery or changes the observer's delivery setting.

## Follow an incident

Call `local_observe.platform.incident_history.project(store, incident_id, now=utc_time)`
inside the trusted platform process. Supply an aware UTC clock for reproducible results.
Use the existing authenticated review boundary for presentation. Treat evidence, audit
details and destination information as private.

- `incident_key` is the opening condition's stable key across episodes. It includes producer,
  rule and version, resource UUID and condition. `incident_id` identifies the episode.
  `recurrence.previous` and `recurrence.next` link episodes. An acknowledgement belongs
  to its original episode.
- `resource_id` is the opening subject. Each entry in `occurrences` retains its own
  `event_id`, `source`, `source_event_id`, resource, observed and received times, status,
  severity, evidence and correlation rationale. Timing and topology support grouping.
  Neither proves cause. Use `resources` for each subject's first and last observation.
- Read `decisions`, `acknowledged`, `deliveries` and `updates` together. Escalation stages
  have separate outbox histories. Maintenance includes the start and excludes the end.
  Expired windows leave their suppression reasons on affected deliveries. An unknown
  outcome needs reconciliation before any manual retry. A missing board or channel
  grants no fallback. A recorded receipt alone cannot prove external delivery.
- Check `gaps` before interpreting counts or missing decisions. Reads can stop at 2,000
  occurrences, 250 deliveries, 250 decisions per source or 100 proposals, or at a query
  budget. A missing incident returns status `missing`.

## Rehearse attention policy

Pass `replay=journal.replay(cycle_id)` and optional independent `context` to `project`
to inspect citations and gaps. Select the matching episode explicitly. All cited resources
must belong to it. Backup timing remains a hypothesis. Context stays outside the model.

Use `record_replay(store, incident_id, journal, cycle_id, proposer, now=utc_time)` to
record the proposal. A new caller is a material update. Another cycle with the same
subjects adds evidence to the same proposal without another interruption. Exact retries
add nothing. Use `dismiss(store, incident_id, proposal_id, human, now=utc_time)` to retain
a human dismissal through later updates. No observation can change rule severity or recovery.

For synthetic policy inputs call `propose(store, incident_id, proposal, actor, now=utc_time)`.
An AI example is `{"origin":"ai","kind":"impact","summary":"Slow writes"}` from a proposer.
Set `board_available=False` or `model_available=False` to simulate loss. The store admits
two new AI proposals per UTC day, including observer proposals. Updates spend no new slot.
Use `silence(store, incident_id, human, now=utc_time)` to immediately block new AI proposals
and updates for that episode. Pass `silent=False` to resume. A producer's mandatory rule
remains independent. Its `notify` flag describes a simulation only. Real rule delivery
continues under its existing suppression, acknowledgement and escalation controls.

## Roll back

Before rehearsal use `Store.backup` to a fresh file. Verify SQLite integrity and read back
the incident, outbox and attempts. Keep the original and candidate copies separate.
This change adds control keys and audit entries without changing the schema. With workers
stopped, open a verified copy using the prior build and compare incident IDs, outbox rows
and attempts. Do not drain, retry or reissue the outbox. The prior build ignores proposal
keys and lacks the grouped subject correction. Retain the candidate copy for review and
reconcile any external effects before resuming a worker.
