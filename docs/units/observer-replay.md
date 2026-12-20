# Investigation replay shared by product components

[Storage fixture](../../tests/fixtures/observer/storage.json) is synthetic. Use the window end
as the fixed UTC clock. Read the two envelopes by source ID, without a live store or provider.
`config` describes the original exact-citation profile. Select configuration schema 2
for the local fact view. Source envelopes and the on-disk journal remain version 1.

| Input | Expected interpretation |
|---|---|
| latency, store A | 6.1 to 84.2 ms, an increase of 78.1 ms within the same series |
| caller, application B | Follow-up log belongs to B, with a declared dependency on A |
| context | Three slow callers, a backup four minutes before the change, two prior ordinary runs |
| missing per-disk measurements | The cause is uncertain. Backup contention is a hypothesis. |

The context object supplies independent test inputs for topology, guide and package consumers.
It does not implicitly add evidence to a model request. A second source costs a second reference.
Use the normal variant to replace the final value, log body and slow caller list.
Apply partial to the caller envelope or malformed to its row. Neither permits a complete quiet verdict.

## Interfaces

- Collectors supply the same source envelopes to `contract.snapshot`. Keep resource UUIDs,
  half-open UTC windows, nested labels, source classification and freshness.
- A local fact identifies an observed field or a calculation over observed inputs.
  The application resolves current references to exact citations. No peer should infer
  causal truth from narrative text or construct a reference from a display position.
- Correlation joins separate per-resource findings by investigation ID and known edges.
  Each finding cites only its own subject. Missing inputs stay visible in cycle activity.
- Consumers read `Journal.replay` for the original snapshots, validated answers and
  per-call provenance. Feedback is independent of completion. No test needs delivery.
- The installation supplies its own approved source declarations and budgets. Test both a
  one-reference refusal and a two-reference success using a recording transport.
