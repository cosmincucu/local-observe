# Inventory

Authoritative declarations, immutable derived indexes and review-only discovery.
Run `python -m local_observe.inventory --help` or the installed `lo-inventory`.

- `validation.py` and `schemas/`: strict declaration parsing and canonical
  hashes, and `validation.is_secret_key` is the one credential-name screen —
  `check_attributes` refuses such an attribute and `local_observe.log` re-exports
  the same function for redaction, so the two cannot drift apart.
- `index.py`: build/query versioned SQLite snapshots; preserve UUIDs and aliases.
- `discovery.py`, `docker_provider.py`, `sweep_provider.py`, `kube_provider.py`,
  `worker.py`: observations from scoped providers, drift and durable proposals;
  discovered data never silently replaces declared intent.
- `forge.py`: scoped reviewed-PR integration, separate from declaration promotion.
- `api.py`: optional authenticated inventory reader.

## What a declared resource carries

`schemas/declared.json` closes the resource object
(`additionalProperties: false`) and requires `id`, `kind`, `name`, `aliases`,
`attributes` and `relations`; `credential_refs` and `owner` are the two
optional fields. The built index stores exactly `id, kind, name, attributes,
credential_refs, owner` in `resources` (`index.py`), and every read of a
declared resource goes through that index.

`owner` is one bounded string — at least one character, at most 128, a leading
alphanumeric followed by `[A-Za-z0-9._@+ -]` — naming the on-call identity the
operator's overlay declares: a team, an account, a mailbox-shaped string.
Line breaks are refused, including a final newline; validation requires the
entire string to use the permitted characters. It
is never a hostname and never inferred from one; an alias says how a resource
is *found*, and who is woken when it breaks is a different claim.
`platform/presentation.py::owner_info` reads that column first and prints it
as declared. A resource declaring only the older `attributes['owner']` still
routes, and its label names the spelling it came from and asks for the typed
one; `attributes` is an open map of scalars, so an owner declared there may be
a number or a boolean and the view says "not a name" rather than printing it.
correlation followups drafted the typed field on its own and withdrew it: the field, the column
and the read order landed together in typed inventory records (2026-09-10), because a schema
field the build drops is an owner declared and never shown.

**A built index is at schema version 2** (`index.SCHEMA_VERSION`, written into
SQLite's `user_version`). Version 1 has no `owner` column, so reading one
would answer "No owner declared" for a resource whose operator did name an
owner. `index.readonly()` refuses it instead, in a sentence that names the
fix: rebuild from the declaration with `lo-inventory build`. Nothing is
migrated in place — the index is derived data, every byte of it reproducible
from the declaration, which is cheaper and safer than a migration path for a
file the operator never edits. `build()` lands on the stale file's own path:
it replaces an index of this product at any schema version and still refuses
to overwrite a file that is not one. Version 1 files cannot be read at all, so
there is no window in which an old index serves an old answer.

## Preview inherited settings

To check one resource before deployment, load an extended declaration and resolve
its UUID. This preview runs offline and leaves the index unchanged. Keep the
ordinary inventory for the CLI, API and index builder. These still reject group
records and the extra `monitoring` block.

```python
from local_observe.inventory.inheritance import resolve
from local_observe.inventory.validation import read_document

document = read_document("preview.yaml")
settings = resolve(document, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")
```

Save this synthetic example as `preview.yaml`.

```yaml
schema_version: 1
resources:
  - {id: aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1, kind: host, name: sample-host,
     aliases: [], attributes: {}, relations: []}
  - {id: cccccccc-cccc-4ccc-8ccc-ccccccccccc3, kind: group, name: child,
     aliases: [], attributes: {},
     relations: [{type: aggregates, target: aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1}]}
  - {id: bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2, kind: group, name: parent,
     aliases: [], attributes: {},
     relations: [{type: aggregates, target: cccccccc-cccc-4ccc-8ccc-ccccccccccc3}]}
monitoring:
  schema_version: 1
  profiles:
    sample:
      version: 1
      eligibility: {kinds: [host]}
      properties: {probe: {interval: 300, enabled: true}}
  groups:
    bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2: {name: parent, priority: 50, profiles: [sample],
      properties: {probe: {interval: 450}}}
    cccccccc-cccc-4ccc-8ccc-ccccccccccc3: {name: child, priority: 50,
      properties: {probe: {interval: 600}}}
  resources:
    aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1: {properties: {probe: {interval: 1200}}}
```

The host gets `{"probe": {"enabled": true, "interval": 1200}}`. Set
`monitoring.resources` to `{}` and the child group supplies 600 instead.
Renaming a resource or reordering records preserves its UUID and settings.

Each group needs a matching entry in `monitoring.groups` with a name and
nonnegative integer priority. A group points to its members with `aggregates`.
Profiles apply only to listed resource kinds. Each property maps field names
to scalar values. For each field the first applicable level wins.

1. Explicit resource setting.
2. Explicit group setting.
3. Profile selected by the resource.
4. Profile selected by a group.

Within a group level, a descendant that contributes the field takes precedence
over its own ancestors. Among the remaining groups the highest priority wins.
Equal values agree. Different values tied at the winning priority raise
`InvalidInventory`. Resolve the tie with an explicit resource setting or a
different priority. An override resolves only the fields it sets.

The preview rejects cycles, missing references, credential-like field names
and malformed declarations. Use `schemas/inheritance.json` for the extended
format. Ordinary resources still follow `schemas/declared.json`. To stop
using the preview, keep using the original declaration. No migration is needed.

## Preview missing telemetry for hosts

Use `local_observe.inventory.silence.preview(document, stamps)` with an extended
declaration containing only hosts and groups. The result contains one decision
per host and a list of rules with sorted resource UUIDs. The preview runs
offline. It reads no collectors, writes no rules and sends no notifications.

For example, add a hostname alias to the host in the previous example and
define a default on the existing profile.

```python
from local_observe.inventory.silence import preview

host = document["resources"][0]
host["aliases"] = [{"type": "hostname", "value": "sample.example"}]
document["monitoring"]["profiles"]["sample"]["properties"]["silence_alert"] = {
    "verdict": "alert", "rule": "Missing CPU samples", "identify_by": "resource_id",
    "metric": "system.cpu.load_average.1m", "severity": "warning",
    "lane": "page", "missing_for_seconds": 300,
}
report = preview(document, {"sample.example": host["id"]})
```

Supply the hostname-to-UUID mapping from a separate check of collector
configuration. The example uses synthetic evidence. An alerting host identified by
`resource_id` needs at least one matching hostname stamp. Unknown aliases, conflicting
identities and missing evidence cause `InvalidInventory`. Rule names must agree on
the identity label, the signal, positive integer timeout in seconds, severity and lane. The lane
is a label only. The preview has no recipients or delivery configuration.

To opt out, set the host's `silence_alert` to
`{"verdict": "off", "category": "maintenance", "reason": "Planned outage"}`.
Use distinct host names within each rule and a reason of at least 12 characters.
Quote `"off"` in YAML. The host retains its category and reason without a
deadline, rule membership or required stamp. Correct refused declarations
and rerun the preview. Existing settings and stored data remain unchanged.

### Alternative metric labels

A host whose collector series is named by a metric label instead of the resource UUID
declares that label and value in its own `monitoring.resources` overlay, and the caller
supplies matching evidence keyed by the host UUID. Only the direct overlay may declare a
value. A value inherited from a profile or group setting is refused.

```python
from local_observe.inventory.silence import preview

document["monitoring"]["resources"].setdefault(host["id"], {"properties": {}})[
    "properties"]["silence_alert"] = {
        "identify_by": "instance", "value": "sample.example:9100",
    }
label_evidence = {host["id"]: {"metric": "system.cpu.load_average.1m",
                                "identify_by": "instance",
                                "value": "sample.example:9100"}}
report = preview(document, {}, label_evidence=label_evidence)
```

Obtain the evidence from an observation outside the declaration. Copying a setting into
the evidence record would hide a wrong label. The preview checks agreement only. It
cannot verify the source or freshness of the observation.

If a group opts out, a host can still declare a complete alternative alert in its
own overlay. Supply all eight fields there, including the verdict, rule, metric,
label, value, severity, lane and deadline. The inherited opt-out reason and category
then apply only to the group default. A partial override or a reason or category
on the alert itself is refused.

The alert needs no stamp, and a stamp never substitutes for the evidence. Each evidence
record carries exactly `metric`, `identify_by` and `value` as nonblank text and must equal
the effective metric, label and value. Missing, malformed, extra or mismatched evidence
is refused, as is evidence for a host that keeps its UUID identity or has opted out.

An alternative alerting row adds `value`, and its rule adds a `values` mapping from UUID
to value while keeping the same sorted UUID list. Rule members must agree on the label
and the other neutral settings, so a host using a different label belongs in its own
rule. Duplicate values within one rule and repeated metric-label-value series are
refused. Refusal messages never repeat the evidence text. Rules without alternatives
keep their previous shape, and `resource_id` alerts still require a stamp and may not
declare a value.

## The provider contract

A discovery source implements `discovery.Provider`: `observe()` returns
`Observation` values and `snapshot()` returns those observations sealed by
`discovery.snapshot()` into the document `discovery.ingest` appends. Those are
the only two verbs, and no provider takes an index, a path, a client or a
connection — a source cannot be handed something to write to. An `Observation`
carries what was seen (source, observed_at, aliases, attributes, evidence, and
optionally kind, name and a resource UUID *echoed from an operator's own label*);
it carries no decision. `index.resolve` matches identity, `drift` compares
against declarations, `propose` writes a review file and `forge.publish` opens
the pull request — all of them driven by `worker.py`, never by a provider.
Nothing between a provider and a human merge writes a declaration, and
`tests/test_discovery_providers.py` enforces that by reading each provider's
syntax tree (with a positive control proving the reader works).

Each source reads the least its purpose allows, through a named allowlist. The
Docker read asks the daemon for five fields (`FIELDS` in `docker_provider.py`):
id, state, project, service and the `local-observe.resource_id` label — so
`Config.Env`, where an operator's secrets sit, is never transferred. The
Kubernetes source reads seven paths plus container image names (`KUBE_FIELDS`
and `IMAGES_PATH` in `kube_provider.py`) out of a listing the operator captured
elsewhere; annotations, `env`/`envFrom`, image-pull and secret volumes, service
accounts, scheduling fields and registry digests are dropped, and the listing is
injected rather than fetched — this product holds no cluster client. The sweep
source holds no prober either: it enumerates ranges that must be IPv4 CIDR
notation inside RFC 1918 *and* inside the operator's declared sweep allowlist,
within a bound of 4096 addresses, and refuses the plan before probing. A range
outside those gates, or written with host bits set, is an error and never a
silently narrowed scan. Real ranges live in operator configuration; the only
address a shipped file names is the synthetic naming placeholder (`10.11.0.0/24`, commented
in `examples/inventory/observed.yaml`).

Silence is aged, not deleted. `discovery.ageing()` reports what a source stopped
seeing beyond a grace window, with the `observed_at` and evidence of the last
time it saw it, and every entry says `removed: false` — the observed plane is
append-only and declarations are human-owned. A source may only make that claim
when its newest snapshot is fresh, successful and `complete`; a stale, failed or
partial read returns a status (`source_stale`, `source_unavailable`,
`coverage_incomplete`) and an empty list, because "my probe broke" and "nothing
is there" are different answers. A fourth refusal caps the round: at most
`max_aged_percent` of the observations this source has ever been seen to report
(default 50, floored at one so a single vanished host can still age) may go
silent in one go, and a round that would age more answers `ageing_capped` with
counts and an empty list — a prober that answers "no" for every address looks
exactly like an empty network, so a round over the cap says so and concludes
nothing. Docker and Kubernetes therefore read with `complete: false`; the sweep
seals `complete: true` for a plan it probed in full, but it skips a silent
address rather than raising, so its conclusion is bounded by
`max_aged_percent` rather than by the plan.

Widening any of those three allowlists widens what leaves someone's host or
cluster, so it is a reviewed change to this section, to the module docstring and
to the pinned allowlist literal in the provider tests — in one PR, never a
feature flag.

The private repo owns declarations. Index snapshots are derived artifacts, not
the source of truth. Recovery must bind a rebuild to the exact declaration
revision and compare its contents. Pending discovery/proposal state is not
disposable merely because the inventory index can be rebuilt.
