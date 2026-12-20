# Console conformance

Run these checks against your selected installation and record the source revision,
configuration, results and limitations outside product source. The first section is what the
repository's own checks cover; none of it is installation acceptance.

## What the source checks cover

Run from the repository root in the environment [testing](../../../docs/testing-standards.md)
describes for the console tier.

| Check | Command | What it holds |
| :-- | :-- | :-- |
| Console tests | `python -B -m pytest -q -p no:cacheprovider tests/console` | The stores, routes, sign-in, relay, launcher, terminal broker, worker client, push wire formats and the checkpoint tool, each against the shipped file |
| Acceptance story | `python -B -m pytest -q tests/console/test_acceptance.py` | Console, relay and fixture harness together over loopback, with no model |
| Page scripts | `node tests/console/browser/smoke.mjs`, `chat-smoke.mjs`, `inbox-smoke.mjs`, `settings-smoke.mjs` | The shipped scripts in a stub browser: what is rendered, what is sent, and what is never stored |
| Layout | `python tests/console/browser/layout_check.py` | Every measured view at every size in `display-targets.json`, in a headless Chromium or Chrome; writes `layout-receipt.json` on a full pass |

The acceptance story is: ask a question whose answer needs an action; leave while the assistant
works; from another signed-in device open the pending decision and see the exact command;
answer once; see the other device's late answer refused; follow the original run to its result.
It also holds that a denied action ends the same run with nothing run, that a summary-only
request needs no interruption and stays read-only, that the inbox, the running list, the
conversation and the device list answer with the assistant down, and that renaming the
assistant with a decision pending keeps the decision, the history and the identifiers.

The identity service and the push sender are stand-ins in these checks. The fixture harness
executes nothing, so "the action ran" is never part of what they show.

## What the source checks do not cover

- A real phone or tablet: installing the app, a notification arriving with the app closed, the
  tap landing on the right item, safe areas and touch targets on a real screen. The layout check
  measures by width in a desktop browser engine and reports no safe areas.
- Safari and Firefox. The layout check runs in Chromium or Chrome only.
- The Settings view's own content in the layout check. Its tab is measured in every view; its
  cards are covered by `settings-smoke.mjs` only.
- A real agent harness, a real coding agent, real tmux sessions and a real push service.
- The platform's `/v1/me` over your HTTPS front.
- Upgrade and rollback with your data.

## Installation checks

Record each result as passed, failed, not run or waived, with the device and browser.

1. **Clean start.** With only the required settings, `GET /health` answers 200, the page loads
   over your HTTPS origin, the tabs for unconfigured views say they are not set up, and an
   unsigned request to `/api/service-jobs/devices` answers 401.
2. **Sign-in and devices.** Sign in on two devices. Settings lists both and marks the one in
   use. Sign the other out from the first; its next request is refused. Restart the console
   container, then remove it and create it again (`docker compose up -d --force-recreate
   console`); the remaining device is still signed in after each. The console's first log
   lines name the directory the sign-ins were restored from.
3. **The story with the fixture.** Start the `fixture` profile. `docker compose ps` reports the
   console, the relay and the stand-in as healthy within two minutes. Send `/approve <command>`,
   close the app, open the decision on the second device, check the command shown, answer once,
   and confirm the first device shows the same result. Send `/summary <text>` and confirm no
   decision is offered. Stop the fixture afterwards; it is not an assistant.
4. **Assistant down.** Stop the relay. The inbox, Running and Settings still work, Chat says
   the assistant cannot be reached, and a message sent now is kept and not reported as answered.
5. **Rename.** With a decision pending, rename the assistant. The decision is still there, the
   history is unchanged, and both devices show the new name after a reload. Repeat with a
   second chosen name.
6. **Push, when enabled.** With the app closed, a question raises one notification that names
   no content, and tapping it opens that question. With push off, or the server unreachable,
   the same question is in the inbox when the app is next opened. Do not send routine test
   notifications to enrolled devices.
7. **Your harness.** Replace the fixture with your agent harness and repeat step 3 with a
   harmless command. Confirm the platform records the action it reviewed and executed.
8. **Terminals, when enabled.** Sign out while a terminal is open and confirm the stream
   closes; reopen and confirm the same session is attached; confirm the broker refuses a call
   without its shared secret.
9. **Checkpoint.** Take, verify and restore a checkpoint into a scratch directory as
   [backup.md](backup.md) describes, and start a console against it.
10. **Layouts.** Phone, foldable, tablet and desktop, both orientations, with the on-screen
    keyboard open, in each browser you use.
