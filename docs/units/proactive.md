# Review changes before an alert

Use this optional recording profile to screen hourly windows or replay a saved investigation.
It runs locally without a model. It does not install a scheduler, a collector endpoint or an
incident writer. Run it alongside the existing threshold checks. Keep the threshold alerts enabled.

## Hourly review

Call `local_observe.platform.proactive.analyse(config, now, ...)` once per scheduled hour
with a recording [observer configuration](observer.md), a 3,600 second window and an aware
UTC end time. Use the approved store reader or supply a replay reader implementing
`read(source, window, end)`. Each configured source must support historical windows.
The reader must preserve sample times and report truncation. The screen reads all configured
sources up to the source budget in ID order, including follow-up sources. Budget for one read
per source per period. File inputs require a matching replay reader for previous windows.

The return pair is the review and the supporting local evidence. Store them together in
protected storage. Never pass the context, raw labels, or the entire review to a model.
For the same window, match the current evidence IDs against `Journal.replay` and use only
the validated [fact interface](observer-replay.md). The regular observer owns scheduling,
reference limits and delivery policy. A quiet screen alone cannot complete an observer hour.

- The review compares each metric's exact label set with its own prior daily peaks in the
  same UTC hour. The median and three scaled median absolute deviations get a 10% margin
  for small fluctuations. Two comparable days are the minimum. Set `days` from 2 to 14.
  A rising excursion requires three or more increasing samples. The anomaly rate is the
  fraction of current points above the upper band. These are screening heuristics.
- Logs compare severity categories and hourly counts. A new severity or a change beyond
  twice or below half the median is worth checking. The screen does not classify log prose.
- A missing series requires history and a complete current read of other series. A failed
  or empty source stays unknown. Pass additional missing (UUID, question) pairs in `missing`.
  Review gaps even when the status is watch. Missing disk data cannot prove backup contention.
- Level shifts rank above rate, category and observation changes, then gaps. The default is
  five picks, maximum ten, within 65,536 UTF-8 bytes. Check omitted counts and consult the
  separate assessments, snapshots and gaps for the full comparison. No review triggers a send.
- Supply bounded `DeclaredEdge` objects from `Topology.declared_edges()` for reviewed dependencies
  and `ObservedEdge` objects from measured calls. Check upstream truncation before use.
  Walks stay separate by direction and evidence type (default three hops, eight neighbours,
  32 nodes each). Only callers on a declared path with current independent slowdown evidence
  in `slow` enter `affected`. This is potential impact, never proof of cause.
  Provide only current-window UUIDs. External probes expire after an hour. Mixed results
  preserve the contrary vantage. Failure everywhere tested still leaves other locations unknown.
- Use [the examples](../../tests/fixtures/observer/signals.json) for probe and context fields.
  Each note references a reviewed change, schedule, maintenance window, normal workload,
  backup or guide by ID, plane, date and resource. Only the eight latest within 24 hours
  appear per pick. Expected work never suppresses a candidate.

## Sensor passes

Use `local_observe.inventory.observations` in the collector and receiver. Bind an
`Expectation` to a declared UUID, one source, question, collector host and trust class.
Use a new source identity if the device, host boundary or trust policy changes.
Set the expected wire values with `project(question, approved_metadata)`. The reviewed inputs are

| Question | Required metadata |
| --- | --- |
| inventory | name, kind from the existing discovery snapshot |
| network | address, segment, peer identifiers |
| package or image | package or image identifier and version |
| config | config_digest, the lowercase SHA-256 from the configuration snapshot |
| schedule | numeric cron schedule |
| permissions | roles list |
| ai | model, version, auth (required, optional or disabled), client, route, tools |

Use separate source IDs for multiple items of one kind on a resource. Supply only approved
identifiers, never URLs with credentials, raw configurations, personal names or keys.
Set `approved_clients` for AI attribution. Tool rows require name and inputSchema. Only the
name and a digest of the definition leave the collector. Reordering the catalogue, required
fields or enum choices has no effect. Ordered arguments stay ordered. No tool is invoked.

1. Keep device credentials exclusively at the collector. Mount a separate random signing key
   per origin and a separate bearer token for the authenticated transport. Use
   `mounted(absolute_key_file).encode()` for the 32–4096 byte signing key at each end.
   Protect both ledger directories with mode 0700. Open separate `Ledger(path)` files.
2. Call `sender.collect(policy, key, observed_at, metadata, health="ok", effective=...)`.
   For discovery, use `discovery_pass(policy, document, readonly_index, now)` and the document's
   observation time. Report an error pass if collection or validation fails. Only a fresh,
   complete, in-scope pass may report absence. Use the declared sleeping policy for planned
   loss of visibility. Never infer identity from DHCP. A rename retains its UUID.
3. Call `sender.flush(transport(https_base, token_file))`. Bind the receiver's POST
   `/observations` adapter to an authenticated origin and look up the policy and key
   from that binding. Return HTTP 200 with the exact object from
   `receiver.receive(policy, key, event, now)` only after success. Bound the JSON request
   to 65,536 bytes and reject duplicate keys. A failed acknowledgement leaves the event
   pending. Stop collection and restore connectivity at 256 pending passes. Never reset
   sequence numbers on restart. An origin signature authenticates delivery only.
4. Pass `receiver.coverage(policies, now)` to `analyse` as `coverage`. Supply every expected
   source and question, including silent ones. Read `history(policy)` for individual passes.
   The last accepted state survives malformed, late, stale, sleeping and partial passes.
   Inspect status before using a retained value. A late sequence can fill a gap without
   replacing current state. The latest 256 sequence positions per stream form the replay
   window. Older events are refused. Archive history separately before it leaves that window.
   Corroboration needs a fresh matching observation from a different source on a separate
   host explicitly declared independent. The operator must verify that independence.

## Check and roll back

From the [base test environment](../testing-standards.md), set `PYTHONPATH=tests:.` on Linux.
Run `python -m unittest test_proactive test_inventory_observations`.
Run `python tests/test_proactive.py` for a synthetic recording comparison with one request
per series. Timings include local request rendering and an in-process reply, not inference.

Before enabling collection, pause writers and take verified SQLite backups of the declaration
index, discovery history, observer journal and any existing collector and receiver ledgers.
Check integrity and replay a known record from the backups. To roll back, stop the optional
passes, preserve the queue, cursor and receiver ledger together and switch to the previous
build. The declaration, discovery and journal formats are unchanged. Rebuild the index from
the same approved declarations and verify prior replay. To resume, reopen the matched
ledgers, confirm the last sequence and retry pending acknowledgements before collecting.
Never restore only a sender cursor over a newer receiver.
