# Console (experimental)

**Status: experimental.** The automated checks named in [conformance.md](conformance.md) pass
against this source. No installation, phone or tablet acceptance is recorded here; record your
own before relying on it.

local-observe Console is an optional, installable web app for working with an assistant: ask
for an outcome, leave, answer a question when one needs you, and come back to the result. It is
the supported assisted workflow. Nothing else in the product depends on it. Telemetry, incident
handling and rule notifications run the same with or without it, and with or without a model.

## What it provides

| View | What the person gets | Needs |
| :-- | :-- | :-- |
| Chat | One conversation with the assistant. Every message shows who wrote it, when and what happened to it: saved, working, replied, interrupted or outcome unknown. A request by the assistant to run a command is shown with the exact command and answered there. A run can be stopped. Three optional additions, each off until switched on: the tool calls of a turn under the message that caused them, the model's published reasoning beside them, and adding text to a turn while the assistant works on it. | the relay and an agent harness |
| Needs you | Questions from the assistant or from a worker, each with its options and what is blocked. One answer per question; a second device's late answer is refused. | nothing more |
| Running | Every job and run, its state, last progress and, for a coding session, its live steps. A run that stopped reporting is listed as lost contact, never as live. | workers that report |
| Push | Opt-in Web Push. A notification names the item to open and never carries what is being decided. | device names and a VAPID contact |
| Usage | Plan windows and a cost comparison, read from a file the installation writes. Any provider the file names is shown; one whose API price it does not publish is shown as not measured. A stale or missing reading says so. | a usage file |
| Terminals | tmux sessions on a configured host, in the page, surviving a lost connection. | the terminal broker on that host |
| Settings | Push, the look of the app (light, dark or the device's, and an accent), what a turn shows, standing requirements sent with every Chat message, the order of the terminal list, what the server was started with (read-only), the assistant's name, every signed-in device with a sign-out for each, and a layout review tool for marking what is the wrong size on a screen. | nothing more |

A view whose dependency is not configured says it is not set up. The page works from phone
width to desktop width; see [conformance.md](conformance.md) for what is measured.

## The assistant's name

`LO_CONSOLE_ASSISTANT_NAME` sets the name a new installation shows (default `Assistant`). The
signed-in operator can change it in Settings at any time. A rename is presentation only. Stored
messages, threads, credentials, approval targets and audit references use the fixed actor id
`assistant`, so conversations, history and pending decisions are untouched and every device
shows the new name the next time it loads the page.

## Identity, approvals and audit

- **One human sign-in, the platform's.** The console holds no accounts. `LO_CONSOLE_HUMAN_IDENTITY_URL`
  is the platform's `/v1/me` over HTTPS, and every sign-in and every use of a remembered device
  is checked there. The console accepts exactly one answer: the configured identity with role
  `human`. A busy or unreachable identity service means "could not check", never "signed out".
- **Remembered devices.** After one sign-in a device holds a cookie (`HttpOnly`, `Secure`,
  `SameSite=Strict`) for `LO_CONSOLE_SESSION_DAYS` days, default 30. The lifetime slides while
  the device is used. Sign-out, expiry, a sign-out from another device, or the platform refusing
  the login ends it. The table is kept in memory and mirrored only to a memory-backed directory
  on the host (`LO_CONSOLE_SESSIONS_DIR`, see Settings); it is never on disk and never in a
  backup. A restart or a replacement of the console container keeps devices signed in; a host
  restart signs every device out. If the directory is missing from a memory filesystem or the
  console cannot write to it, the table stays in the process only, a restart of the console
  signs every device out, and the console says so in its first log lines. At most eight
  devices are remembered.
- **Who may answer what.** A producer or worker reports its own work with its own scoped token.
  Only the signed-in person answers a question or an approval. An ordinary chat message is never
  an answer to either.
- **Runtime approvals.** When the agent harness asks to run a command, the offer is bound to the
  run, the message, the request and its generation. An answer that names an older offer is
  refused before it reaches the harness.
- **Platform actions.** A change to the installation goes through the platform's reviewed action
  and execution rules. The console links to the exact approval record in the operator interface
  and does not decide it. There is one authoritative decision per action, and it is the
  platform's.
- **Audit.** The platform's audit is the record of platform decisions. The console's own
  databases record conversations, questions, answers and their delivery. For a runtime
  approval, inspect the `runtime_decisions` table in a verified chat checkpoint. Each attempt
  stores the message, run, request, optional generation, choice and Unix time in seconds.
  A non-null `confirmed_at` means the harness acknowledged that choice, including a denial.
  It does not prove that the command ran. A null value means delivery is unconfirmed, including
  interruption between delivery and local confirmation. Check the harness before answering
  again. Console never replays an attempt automatically. Receipts omit the command and prompt.

`LO_CONSOLE_SERVICE_JOBS_URL` and `LO_CONSOLE_WEBHOOK_BASE` connect two optional external
approval services. Both are off when unset, which is the default, and neither is needed for
anything above.

## The agent boundary

The console never talks to an agent harness directly. `relay.py` runs beside the harness, holds
the harness key, and forwards exactly five operations: submit one message, read that run,
health, answer one approval request, stop one run. Two more exist behind their own switches
and are 404 until set: read what a run has done so far (`RELAY_EVENTS=1`) and add one text to
a working run (`RELAY_STEER=1`). Everything else is 404. A compromised
console can therefore do no more than the operator's chat can.

A compatible harness answers this API:

| Operation | Shape |
| :-- | :-- |
| `POST /v1/runs` with `Idempotency-Key` | `{"input", "session_id"?}` -> 202 `{"run_id"}`; the same key and body returns the same run |
| `GET /v1/runs/{run_id}` | `status` (`queued`, `running`, `waiting_for_approval`, `completed`, `failed`, `cancelled`, `interrupted`), `output` when completed, `error`, `session_id`, and the pending approval |
| `POST /v1/runs/{run_id}/approval` | `{"choice": once, session, always or deny, "request_id", "execution_generation"?}` |
| `POST /v1/runs/{run_id}/stop` | `{}` |
| `GET /health` | 200 when the harness can take work |
| `GET /v1/runs/{run_id}/events` (optional) | a `text/event-stream` of that run's events; the relay reads what is there, keeps listed event kinds and fields, masks secrets and answers one bounded JSON page |
| `POST /v1/runs/{run_id}/steer` (optional) | `{"input"}`, at most 4000 characters; 409 unless that run is working |

A run id is `run_` followed by 32 hexadecimal characters. A text-completion endpoint alone
cannot supply these operations. `fixture_harness.py` is a deterministic stand-in for
installation tests: it answers from a script, executes nothing and must not be used as an
assistant.

The turn trace needs the switch on both sides: `LO_CONSOLE_CHAT_TRACE_ENABLED=1` on the console
and `RELAY_EVENTS=1` on the relay. `LO_CONSOLE_CHAT_REASONING_ENABLED=1` adds the model's
published reasoning and needs the trace. `LO_CONSOLE_CHAT_STEER_ENABLED=1` with `RELAY_STEER=1`
offers "Add to this turn". A harness that publishes no tool results or reasoning on its run
API can keep a masked, bounded excerpt of both in a spool the relay mounts read-only
(`RELAY_TRACE_DIR`); `local_observe/console/harness_plugins/console-trace` is such a plugin for
hermes-agent. Place the trace directory directly inside a private data directory owned by
the assistant account with mode `0700`. Mount only the trace directory read-only in the
relay. Within that private boundary the plugin creates relay directories with mode `0755`
and masked records with mode `0644`, even under a restrictive umask. Other locations retain
the process umask and the relay may be unable to read the records. Check existing directory
permissions during upgrades. The plugin leaves them unchanged.

Requirements set in Settings travel with each message as that turn's
`instructions` (at most 6000 characters) and are framed as preferences: they never widen what
the harness lets the assistant do.

## Workers, coding sessions and terminals

- `worker_client.py` and `worker_mcp.py` let a job register runs, report progress and ask the
  operator a question with a per-run token. A worker can read and write only its own job.
- `launcher.py` starts one capped, headless coding session at a time on the host where it is
  installed: at most 60 minutes and 5 US dollars, in a fresh worktree of an allowed repository,
  with at most one pull request and never a merge. The account it runs as, the console address,
  the host label and each agent's forge identity come from a root-owned `launcher.json`; with
  any of them missing a start is refused. It supports Claude Code, Codex and Pi. A Pi session
  runs only on a model listed in the `model-gateway.json` installed beside the launcher, through
  the provider named by `LO_CONSOLE_LAUNCHER_PI_PROVIDER` (default `local`) in Pi's own provider
  table, needs `pi_extension/ask-owner.ts` installed beside the launcher, defaults to 30 minutes
  and is ended early when it stops making progress.
- `terminal_broker.py` runs on a destination host and lists, starts and ends tmux sessions named
  with `LO_CONSOLE_TERMINAL_PREFIX` (default `console-`). It answers only calls carrying the
  secret it shares with the console. Enable terminals only for a destination you would give the
  signed-in operator a shell on.

## Settings

Required: `LO_CONSOLE_IMAGE`, `LO_CONSOLE_PUBLIC_URL`, `LO_CONSOLE_HUMAN_IDENTITY_URL`,
`LO_CONSOLE_HUMAN_IDENTITY`, `LO_CONSOLE_CREDENTIALS_DIR`. Each optional setting is described where
it appears in [compose.yaml](compose.yaml). There is no built-in address, contact, account,
link domain or forge identity: an unset value turns its feature off or is refused at start with
a sentence naming it.

`LO_CONSOLE_SESSIONS_DIR` (default `/run/lo-console-sessions`) is the host directory remembered
sign-ins are mirrored to. It must be on a memory filesystem, belong to UID 65532 and be mode
0700, and it must exist before the console starts; the start is refused otherwise. Create it
now, and have the host create it again at every boot (`/run` is empty after a restart):

```
sudo install -d -m 0700 -o 65532 -g 65532 /run/lo-console-sessions
echo 'd /run/lo-console-sessions 0700 65532 65532 -' | sudo tee /etc/tmpfiles.d/lo-console-sessions.conf
```

The `assistant` profile needs `LO_CONSOLE_AGENT_UPSTREAM`, the address of your agent harness
(`http://host:port`). Without it the relay does not start and says why. The `fixture` profile
brings its own relay, already pointed at the stand-in; run one profile or the other.

Credentials are files in `LO_CONSOLE_CREDENTIALS_DIR`, mounted read-only, never environment values:

| File | Holder | Purpose |
| :-- | :-- | :-- |
| `relay.token` | console and relay | the console's token for the relay |
| `agent-api.key` | relay only | the agent harness key |
| `producers.json` | console | SHA-256 of each producer token that may post into Chat |
| `readers.json` | console | SHA-256 of each token that may read the inbox summary |
| `inbox-admin.token` | console and launcher | mints a job's run token |

`mint_token.py` creates, replaces and revokes producer and reader tokens.

What the operator chooses in Settings is kept in `LO_CONSOLE_PREFERENCES_FILE` (default
`/data/settings.json`), beside the assistant's name in `LO_CONSOLE_SETTINGS_FILE`. Neither holds
a secret. When `LO_CONSOLE_ASSISTANT_MEMORY_DIR` names a directory mounted read-only that holds
the assistant's own `USER.md` and `MEMORY.md`, Settings shows them; the console never writes
them.

## State

`/data` holds `inbox.sqlite3` (schema 3), `chat.sqlite3` (schema 6, including attachments),
`subscriptions.json`, `vapid.json` (a secret), `console.json` (settings) and the preferences
file named by `LO_CONSOLE_PREFERENCES_FILE`. A database written by a newer schema is refused at
start. A checkpoint covers both databases and both JSON files, not the credential files and not
remembered sign-ins. See [backup.md](backup.md) and [upgrade.md](upgrade.md).

## Exposure

The console listens on loopback. Publish it only behind HTTPS on its own origin: the cookie is
`Secure`, the service worker and Web Push require HTTPS, and the manifest's scope is the origin
root. The service worker caches the static shell only, never anything under `/api/`, and on
activation removes only caches whose name starts with `lo-console-`.

## Limits

- One operator identity per installation.
- Push delivery depends on the browser vendor's push service; without it, or with home
  unreachable, the same items are in the inbox when the app is next opened.
- Estimated cost in Usage is a comparison, not a bill.
- Earlier candidate chat clients remain possible through the [MCP component](../mcp/CONTRACT.md);
  see the [chat decision](../chat/CONTRACT.md).

## Investigation links

Set `LO_CONSOLE_EVIDENCE_URL` to the HTTPS platform origin to enable the return
link. Configure the matching Console origin in the [platform display settings](../../../docs/units/observer.md).
A link with `#investigation=<cycle_id>` offers a draft question. Open Chat and check
the text before sending. An existing draft takes precedence. No review, credential,
telemetry, approval or message is transferred automatically. If Chat is unavailable,
the inbox and evidence link remain independent. The links add no stored state.
