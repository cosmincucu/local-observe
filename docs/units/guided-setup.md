# Guided setup and trusted execution

Guided setup prepares a small observer configuration over an existing telemetry store
and an optional local model endpoint. It uses platform authentication for planning,
human decisions and runner requests. It never starts a service or executes a shell.
The transport and runner must use independent credentials; never mount a human or
trusted runner credential in an assistant service.

The integration constructs `GuidedSetup(store, configuration_root, runner_identity)`
and passes it as `guided_setup=` to `platform.api.create_app`. The configuration root
must already be an owned POSIX directory with mode 0700. The platform database must
be a regular owned 0600 file under an owned 0700 parent. Create these with a private
umask before initializing the platform. Windows guided application is unsupported.

The existing `lo-deployment` command is unaffected; the HTTP operations below are the
shared mechanism for a manual client and an assistant. A command-line integration
uses `lo-guided-setup --url https://platform.example.test --token-file /run/secrets/CALLER`.
Use `plan --profile profile.json`, then a separate human client's
`decision PLAN_ID --decision approved --expires-at TIMESTAMP`, then `request PLAN_ID`.
Only the configured runner's client can call `apply PLAN_ID`; `verify PLAN_ID` checks the result.
The profile cannot select the caller's role or credential.

Platform startup enables guided setup only when both `LO_GUIDED_SETUP_ROOT` and
`LO_GUIDED_SETUP_RUNNER` are supplied. The root is the existing protected configuration
directory; the identity must have its own executor credential in the platform role map.
`LO_TRUSTED_RUNNERS_FILE` separately selects an exact version-1 JSON object with
`schema_version: 1` and `runners: {identity: [binding, ...]}`. Blank, partial or invalid
configuration refuses startup. With these settings absent, existing platform behavior remains.
Use a private creation umask and an owned 0600 database before enabling either service.

| Request | Credential | Body / result |
|---|---|---|
| `POST /v1/setup/guide` | proposer or human | `{"answers":{}}` starts the interview. Resubmit accumulated answers to preview the plan. |
| `POST /v1/setup/checks` | reader, proposer, executor or human | `plan_id` verifies applied files and reads first-check results for that plan. |
| `POST /v1/setup/plan` | proposer or human | `{ "profile": ... }`; returns deterministic plan, hash ID and local preflight |
| `POST /v1/setup/decision` | human | `plan_id`, `decision` (`approved` or `denied`), UTC `expires_at` within one hour |
| `POST /v1/setup/request` | proposer, executor or human | `plan_id`; queues a currently approved plan |
| `GET /v1/setup/pending` | configured runner | Up to 20 queued plan IDs |
| `POST /v1/setup/apply` | configured runner | `plan_id`; applies and verifies the stored plan |
| `POST /v1/setup/verify` | reader, proposer, executor or human | `plan_id`; verifies existing output without writes |

All objects reject extra fields. New setup/handoff request parsers also reject duplicate
JSON keys, nonfinite constants and deeply nested input. A caller-supplied approver,
plan, destination or recomputed hash is never approval. The server binds the exact
profile, source-tree digest, destination directory identity, runner and file hashes
to its durable human decision. Source drift requires service restart and a new plan.
An approval can be withdrawn until application begins. The SQLite write transaction
serializes withdrawal against application.

## Ask the assistant to prepare a plan

Use the proposer credential and the command prefix above. Run `guide` to see the questions and
available packages. The assistant asks the first missing question in `guide.next_question`,
then calls `guide --answers answers.json` with the accumulated answers. Answers stay with the
client. Supply only secret file references. Start with a single declared resource.

```json
{
  "name": "store-watch",
  "resources": ["11111111-1111-4111-8111-111111111111"],
  "outcomes": ["failure", "finding"],
  "sources": {
    "telemetry": {
      "url": "https://telemetry.example.test",
      "token_file": "/run/secrets/store-reader",
      "metric_name": "storage.write_latency_ms"
    },
    "available": [],
    "context": []
  },
  "model": null,
  "cadence": 3600,
  "privacy": "internal",
  "adapters": {"type": "recording"},
  "packages": []
}
```

Select package IDs from the catalogue and put the source IDs you can read in
`sources.available`. A catalogue requirement named `context.*` identifies recorded context.
Declare the context keys you hold in `sources.context` (bare names, or
`context.`-prefixed). Context is never inferred from a source permission. A legacy
`sources.available` list that already carries `context.*` entries is still honoured as a
declaration. Review the requirements, limits and cost of each package. Look for source IDs
in `missing_permissions` and context keys in `missing_context`. Either kind of gap keeps
`coverage` incomplete and the package outside
`ready_packages`. An absent catalogue still allows empty selection. For AI, supply the
measured local model block below. Restricted data requires `model: null`. The declared
outcomes record priorities without changing alert policy.

Read `guide.diff` and save only `guide.profile` as your private profile. Use the same
`plan` command as for manual setup and compare the plan ID and every file hash with the
preview. The version 2 profile adds `selection`, `privacy` and `outcomes`. Its
`investigations.json` is the version 1 package selection for the profile's resource.
Custom modules and existing profiles stay separate. Changing the selection requires a new
plan. Package selection alone starts no jobs and grants no access.

For monitoring without AI keep the existing telemetry pipeline and independent alerts running.
Check a fresh sample of the chosen metric in the native store. The plan omits model files and
credentials, and sets the model call budget to zero. Leave the observer process off in this
mode. Running the model observer with a zero budget records an incomplete cycle.

After the trusted runner applies the plan, run `checks PLAN_ID`. This checks the files
again and lists each selected step. A trusted installation can supply
`GuidedSetup(..., check_reader=lookup)` where `lookup(plan_id)` reads its recorded step IDs
and returns each status as `passed`, `failed`, `missing_permission` or `not_checked`.
Without a result the step stays unchecked. All steps must pass to verify a package.
Retry only after checking source access and freshness. No assistant request supplies results.

## Manual setup

The version 1 profile has exactly these fields, plus the optional `fact_references`
described below:

```json
{
  "schema_version": 1,
  "name": "example",
  "interval_seconds": 3600,
  "telemetry": {
    "url": "https://telemetry.example.test",
    "token_file": "/run/secrets/store-reader",
    "resource_id": "11111111-1111-4111-8111-111111111111",
    "metric_name": "system.cpu.utilization"
  },
  "model": {
    "url": "https://model.example.test",
    "token_file": "/run/secrets/model-reader",
    "model": "observer-model",
    "local": true,
    "capability": {
      "schema_version": 1,
      "context_tokens": "unknown",
      "tools": false,
      "json_mode": "unknown",
      "streaming": false,
      "vision": false,
      "parallel": "unknown",
      "quant": "unknown",
      "measured_tok_per_s": "unknown"
    }
  },
  "channel": {"type": "recording"}
}
```

Supply the actual inventory resource ID, stored metric name and measured model
capabilities. Unknown capability values are valid configuration and refuse unsupported
model use; setup does not invent measurements. Telemetry uses the existing ClickHouse
read-only store facade and its default analysis user. Model endpoints must be local
by explicit operator declaration and use HTTPS origins without an API path. The client
appends its API path. This starter does not configure a
remote-model privacy policy. A Telegram preference may instead name exactly `type`,
`token_file` and `destination_file`, with both references under `/run/secrets/`.

The version 1 model example creates `profile.json`, runnable `observer.json`,
`observer-environment.json`, `ai-policy.json`, `ai-capability.json` and `channel.json`.
The environment artifact is a JSON mapping for the launcher, never shell text to source.
It supplies `LO_CLICKHOUSE_URL`, `LO_CLICKHOUSE_READ_PASSWORD_FILE`, `LO_AI_BASE_URL`,
`LO_AI_MODEL`, `LO_AI_API_KEY_FILE`, `LO_AI_OUT_OF_LAN=0`, `LO_AI_CAPTURE=0`,
`LO_AI_POLICY` and `LO_AI_CAPABILITY`. The two policy paths point into the approved
destination. Secrets remain mounted; setup neither reads nor copies them. Configure
the observer's protected runtime directory separately from configuration and Git.

The model example runs in recording mode with one metric source and one model
call per cycle. Live model delivery remains disabled even when Telegram is selected.
`channel.json` records that preference for subsequent independently evaluated channel
integration. Urgent rule alerts keep their own existing configuration. Preflight
establishes local filesystem readiness only; endpoint access, metric availability,
credential validity and measured capabilities require runtime verification.

### Local fact references (opt-in)

A manual version 1 profile may add one optional top-level field, `fact_references: true`.
With this option enabled, the generated `observer.json` selects
[fact references](observer-replay.md) by setting its `schema_version` to 2.
It keeps the single metric and configured interval (3600 seconds for an hourly
profile) and allows at most one model call per cycle. No retained examples are
configured (`retrieval_examples: 0`),
so a cycle retrieves nothing from the journal. The profile has one initial source and
no further allowed source, so a reply that names a follow-up is refused instead of
starting another round. `profile.json` records the flag, so the reviewed plan hash
covers it.

The opt-in is refused unless the profile already declares an explicitly local model
(`local: true`) and `channel` is exactly `{"type": "recording"}`. `null`, strings,
numbers, lists and nested arrays are rejected, and so is the same field on a version 2
guided profile: the flag belongs only to the manual version 1 profile. Omit the field
and the rendered files are byte-identical to earlier versions. Changing the flag needs
a new profile, plan and human decision; the observer still records only. To roll back,
prepare a profile without the field and keep the previous approved configuration
until the new plan is verified; never edit applied files.

Files are created exclusively with mode 0600, read back and hashed. No existing file
is overwritten. Paths use directory descriptors and refuse ancestor/target symlinks,
FIFOs, hardlinks, unexpected content and unsafe permissions. A matching `.setup-plan`
marker permits an interrupted application to resume only its missing files. An
unchanged completed apply is a verification-only repeat, including after approval
expiry. A partial plan needs a still-current approval to resume.

If a crash leaves no valid marker, a truncated file or changed content, retain the
directory for inspection and prepare a new profile name. Do not delete or repair
unknown content automatically. Missing unchanged files after completed application
are reported as drift. Back up the platform database and operator configuration
before upgrades; restore the matching pair and reconcile any external effects before
running again.

## Trusted action handoff

Construct `RunnerHandoff(store, action_policy, {runner_identity: [binding, ...]})`
and pass it as `runner_handoff=` to `create_app`. Each binding has exactly `action`,
`version`, ordered canonical UUID `targets`, `dag` and specification `sha256`.
Only empty action parameters are supported by this deterministic executor.

The human first reads `GET /v1/actions/review?action_id=...`, then includes its
`binding_sha256` in the existing action-decision POST when approving. The server
recomputes that digest inside the decision transaction and stores it separately from
the proposal. A changed binding invalidates review and approval. An approval from
before handoff configuration cannot be reused: create and review a new proposal.
Denial/withdrawal uses the existing two-field decision request.

In the operator UI, **Approve** fetches this review and opens a confirmation showing
the exact action, version, target inventory IDs, immutable DAG name, specification
SHA-256, binding SHA-256, request SHA-256, runner identity and approval expiry. The
confirmation submits that reviewed binding hash. Cancelling submits nothing. A
missing, malformed or mismatched review leaves a visible error and sends no decision;
there is no automatic legacy approval fallback. **Deny** and **Withdraw approval** send
`denied`; withdrawal is available while the action is approved and the server refuses
it after claim. Another decision cannot run while review or confirmation is pending.

When no trusted runner handoff is configured, the same authenticated human-only
review endpoint returns a successful response with exactly `mode: "manual"`,
`action_id`, `request` and `request_sha256`. The UI confirms **Manual request only.
No trusted runner or DAG binding.** It shows the complete stored request, including
parameters and evidence, its fingerprint and expiry. Confirmation uses the existing
two-field human decision request; a separately authorised manual executor can still
claim the approved action through the existing API. Assistants gain no approval role.
This mode must be explicitly returned by the server: a 404, timeout, malformed review
or other error never enables manual approval. If handoff configuration changes between
review and decision, the decision fails because manual requests lack the now-required
binding hash, or bound requests carry a hash where no runner binding is configured.

The existing MCP `execute_action` tool now posts `/v1/actions/execute` with only the
action ID. It returns a queue receipt, never an execution credential or a claim of
success. Missing runner configuration remains a non-consuming refusal. With a
handoff configured, the legacy direct claim endpoint is disabled. Only configured
runner identities can read `GET /v1/runner/requests` or post `/v1/runner/claim`.

The trusted runner calls `run_request(platform_client, dagu_client, request, binding,
journal_directory, immutable_dag_root=...)`. Both clients hold its own credentials.
The owned journal directory must already be 0700. Token-bearing intent and execution
journals are 0600 from first write, including exclusive random temporary files.
The runner fsyncs its token before claiming; the DB stores only its digest.

Fresh dispatch fails closed without a read-only DAG mount and a DAG name ending in
`-<first 16 hex characters of specification SHA-256>`. The runner verifies the
corresponding `.yaml` file and Dagu's reported specification. **Deployment acceptance
must establish that Dagu uses this same immutable release source and has no mutable
alternate specification source or writable alias.** A read-only bind mount over a
separately writable source does not establish that property. Do not enable the runner
until that mapping is proven. Another GET/hash check alone cannot close the race
between reading a specification and starting a DAG by name.

## Trusted runner command

Run the trusted runner as its own POSIX process, with its platform executor credential
and engine credential in separate protected files. The command works directly from
an installed package:

```sh
python -m local_observe.platform.runner_cli --config /etc/local-observe/runner.json --once
python -m local_observe.platform.runner_cli --config /etc/local-observe/runner.json --poll
```

The config is strict JSON with no duplicate or unknown fields:

```json
{
  "schema_version": 1,
  "identity": "trusted-runner",
  "platform": {
    "url": "https://platform.example.test",
    "credential_file": "/run/secrets/runner-platform"
  },
  "engine": {
    "url": "https://engine.example.test",
    "credential_file": "/run/secrets/runner-engine",
    "scheme": "Basic"
  },
  "journal_root": "/var/lib/local-observe/runner",
  "immutable_dag_root": "/opt/local-observe/dags",
  "poll_seconds": 10,
  "timeout_seconds": 10,
  "bindings": [{
    "action": "inspect",
    "version": "1",
    "targets": ["11111111-1111-4111-8111-111111111111"],
    "dag": "inspect-0000000000000000",
    "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
  }]
}
```

Replace the example target and zero hash with the reviewed inventory ID and SHA-256 of
the exact DAG file. Configure the identical binding in the platform's trusted runner
map. The DAG file is `<dag>.yaml` under the immutable root. A name without the hash
suffix, a writable filesystem, a missing file or different file hash refuses startup
before reading credentials or contacting either service. The deployment requirement
to prove that Dagu uses the same immutable release source still applies.

Configuration and credential files must be owned regular files with mode 0400 or
0600, without symlinks or hardlinks. Paths must be absolute and contain no `..`
components. Create the journal root with mode 0700, owned by the runner account.
Credentials contain one ASCII token of at least 24 characters with an optional final
newline; for Basic authentication, the engine file holds the base64 encoding of
`username:password`. Both credentials must differ. `engine.scheme` defaults to
`Bearer`; the platform uses Bearer. There is no credential-value argument or environment
fallback. URLs must be HTTPS origins; redirects and proxy inheritance are disabled by
the shared HTTP client. Restart the process after changing configuration or credentials.

The runner verifies its authenticated identity and executor role, then validates an
entire queue snapshot against its exact binding allowlist before dispatch. A pass
handles at most 20 requests, once each, with no inline retry. The optional polling
interval is 1–300 seconds; the HTTP socket timeout is 1–20 seconds; both default to 10.
The timeout bounds each socket operation, not a hard deadline for the whole pass.
One OS-held lock covers the process's journal root across passes; a second runner
using that root refuses to start. Each pass rechecks the storage and immutable files.

Each pass prints a JSON receipt containing only runner identity, action/execution IDs
and status. `processed` means the pass ran; inspect each result for `executing` or a
terminal outcome. Normal passes exit 0 in once mode. Refusal, failure or unknown
outcome exits 2 and stops polling for inspection; interruption exits 130. Intent and
execution journals remain available for recovery. Never delete or regenerate them to
retry an uncertain execution. Independent runner replicas must not use different
journal roots for the same identity; this local process lock is not a distributed lock.

## Recovery and migration

Queue identity is the action ID; its execution remains single-use. Request retries
cannot produce another queue entry. A lost claim response can recover only with the
same runner identity and journaled token. Recovery without a dispatch journal polls
the execution ID and records unknown when absent; it never starts a job. A crash
after durable dispatch intent also only polls. Missing journals/tokens, unknown
outcomes and old-backup restoration require operator reconciliation; never recreate
an action to hide the uncertainty. The human may withdraw before claim; claim checks
current policy, target opt-in, incident state, expiry and approved binding atomically.

Schema 10 adds `runner_approvals`, `runner_requests` and `setup_plans` through the
existing explicit `lo-platform migrate` path, with its verified pre-migration copy
and audit. No existing table is rewritten. Older binaries refuse schema 10; rollback
uses the verified prior backup, with external execution reconciliation first.

Tests cover authenticated role separation, exact approval binding, output hash
readback, recovery, refusal paths, schema 9 migration and concurrent queue/claim
attempts. Queue tests use an in-memory engine; actual immutable mount mapping and
live service behavior remain deployment acceptance checks.
