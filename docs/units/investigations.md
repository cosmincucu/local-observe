# Select and replay investigations

Use these optional packages to review a recorded hour without making a network request.
The operator supplies an inventory selection and redacted measurements. A package can
explain evidence while the model is unavailable. No package starts a collector, schedules
a check, creates incidents, sends a notification or changes security policy.

## Try the recorded example

From an installed checkout with the base test requirements, run this Python example.

```python
import json
from pathlib import Path
from local_observe.investigations import catalog, definitions, load, replay

selection = {"schema_version": 1, "packages": ["storage-backup"]}
print(catalog())                       # setup preview, including missing-source requirements
print(load(selection))                 # validate the exact selection
print(definitions()["storage-backup"]) # inspect detector, step, proof and view references
hour = json.loads(Path("tests/fixtures/observer/storage.json").read_text(encoding="utf-8"))
result = replay(selection, hour)["packages"]["storage-backup"]
print(result["findings"], result["guide"], result["unknowns"])
```

Expect a 78.1 ms increase. The backup started four minutes before the slow observation.
Two earlier runs were ordinary. Contention remains a hypothesis. Check the declared caller
and store UUIDs in the timeline. The missing disk measurement and absent restore test
remain unanswered. The example cannot establish successful protection.

Save the selection separately from existing modules. To resolve targets, call
`local_observe.investigations.loader.bind(text, applies_to, index_path)` with JSON or YAML
selection text, the [module](../../examples/modules/README.md) selector and the built index.
It returns the full selected definitions and the resolved inventory revision and UUIDs.
Use one subject per recording, drawn from those UUIDs. Reject an unexpected revision.
An empty packages array selects monitoring only. Unknown keys, duplicate names, unknown
packages and nested arrays such as `[["storage-backup"]]` fail before replay.

## Input and coverage

The [executable examples](../../tests/test_investigations_replay.py) show all fields.
Use a version 1 recording with `subject` (canonical UUID), `window` (UTC start inclusive,
end exclusive, one hour), `observations` and `context`. The shared [observer recording](observer-replay.md)
can instead supply its configured subject and first window. Observer sources use the
existing snapshot validator. Each normalized observation contains a source ID, resource_id,
the same window, observed_at and rows of timestamp, labels and optional numeric value.
Only the caller log may use a different UUID. Keep one service, device or agent session
per review. Supply approved context from the same subject and hour. A context prefix in
the setup preview refers to that key in the context map. Never supply secrets or raw prompts.

A missing source, truncated result or latest sample older than 15 minutes cannot clear
the hour. A missing observation time also leaves a gap. Input is limited to 1 MiB,
64 observations and 512 rows each. Each approved step retains up to 64 unique items.
The timeline shows up to 64 entries. Use the cited source, timestamp and subject to look
up the row in the protected recording. The citation hashes the normalized step item.
It is distinct from an observer journal citation. Never pass recordings or guide text
to the model. Only the predeclared step identifiers may be used for a follow-up.

Read `verdict` and `complete` together. A finding can coexist with partial coverage.
The guide points to the relevant report view, stops on a gap or budget limit and suggests
at most three one-time reads. Its display text grants no authority. The decision view
links finding IDs, evidence links detectors to steps, timeline shows attribution and
unknowns keeps contrary observations and unresolved questions. No automatic recovery
or clearance is inferred from absence.

| Selection | Interpretation and limits |
|---|---|
| storage-backup | Compare the same series. A rise of at least 10 ms or growing usage at 90% or more merits review. Supply the scheduled job result, comparable starts, queue and separate restore evidence. |
| service-reliability | Normalize DNS, TLS, HTTP/API and path results by declared vantage. Use the recorded Gatus verdict, certificate expiry, internal health, change ID, declared callers and Healthchecks verdict. A heartbeat older than 120 seconds is uncertain. One failing vantage establishes local impact only. |
| network-equipment | Supply controller and managed identities, reachability, sleep, presence, health and aggregate flows. Absence requires an authoritative completed observation. Sleep or shared identity limits attribution. An unmanaged appliance has no host-level proof. |
| ai-infrastructure | Compare approved route and member digests, version, authentication and weights with the latest metadata. A route receipt alone cannot establish weights. Use projections.tool_row on approved AI wire metadata and projections.quality_row on each independently dated comparison summary. Three comparable decreasing measured rates flag regression. A simulation describes the fixture only. |
| agent-automation | Deduplicate event IDs per session. Review three repeated calls, two failures, stalls, threefold usage or undeclared tools. A single activity signal stays uncertain. Check planned work, progress and pending approvals before intervention. |
| software-security | Supply one observed service and package, feed timestamps, advisory intervals and approved detector context. A match names the running build and the next check. Review the source limit, actor and confidence independently. |

## Advisory scope

Normalize each OSV interval to a separate row for the exact package and ecosystem.
Use numeric npm or PyPI releases with up to four parts, introduced inclusive, fixed
exclusive, last_affected inclusive, or one exact version per row. Keep published and
fetched times separate. A feed older than 24 hours stays uncertain. Unsupported versions,
name-only KEV candidates and missing dates do not establish exposure. A withdrawal is read
only from a fresh OSV record: a stale fetch, a record from another source or an unreadable
withdrawal flag leaves the advisory unresolved rather than clean. A matching CVE ID
can corroborate exploitation in the catalogue. A malicious-package identifier marks
a matching version. Neither is proof of compromise. Use only current approved detector
results. This package does not add intrusion rules or compile Sigma, fetch feeds, map
images to packages, deploy a dashboard or route alerts. Those remain separate operations.

## Upgrade and remove

Keep the prior product wheel, selection, custom module directory and inventory revision.
Verify the backup before upgrading. Install the candidate in isolation, rebind the
selection, inspect missing requirements and replay a known hour. Compare the custom
module contents and loader output with the prior version. To remove a package, omit its
ID and reload. To roll back the library, disable selection and reinstall the prior wheel
with its matching selection. Replay writes no state and needs no database migration.
Keep any independently retained evidence under its original access policy.

Run `python -X utf8 -B -m unittest discover -s tests -p 'test_investigations*.py'`.
The shared proof runner requires problem, normal, ambiguous, missing, stale and overmatch
controls. [Domain checks](../../tests/test_investigations_domains.py) exercise the limits
and [loader checks](../../tests/test_investigations_loader.py) cover malformed definitions.
Synthetic success does not establish live coverage or model quality.
