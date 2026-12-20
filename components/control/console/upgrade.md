# Console upgrade and rollback

The console image, its settings and its data directory move together. Rehearse an upgrade on a
verified copy of your data before applying it to the live installation, and never run a
migration for the first time on the only copy.

## Before

1. Take and verify a checkpoint ([backup.md](backup.md)). Record the running image identity.
2. Read the release notes for a schema change. This build reads inbox schema 3 and chat schema
   6. The upgrade adds an empty runtime decision table. Earlier approvals cannot be
   reconstructed from conversation text. A newer build migrates forward at start, one
   step per transaction. A build refuses a
   database written by a newer schema, so an older image cannot open migrated data.
3. Make sure the sign-in directory exists on the host (`LO_CONSOLE_SESSIONS_DIR`, default
   `/run/lo-console-sessions`, owned by UID 65532, mode 0700; [CONTRACT.md](CONTRACT.md) has the
   commands). The compose file mounts it from the host and refuses to start the console without
   it. An installation made before this directory existed kept sign-ins inside the container,
   so its devices sign in once more after this upgrade.
4. Restore the checkpoint into a scratch directory, start the new image against it with push
   unset, and run the checks in [conformance.md](conformance.md).

## Apply

Pin the new image, then recreate the console. The relay and any fixture run from the same
image and are recreated with it.

```sh
docker compose up -d console
docker compose logs --tail 20 console
curl -fsS http://127.0.0.1:4178/health
```

What an installed client does:

- The service worker asks the server first for the page and its scripts, so the next open or
  Refresh loads the new version. The stored copy is used only when the server does not answer.
- Keep the same HTTPS origin and scope. Changing either makes the installed app a different app:
  its sign-in, its stored tab and its push subscription do not carry over.
- Keep `vapid.json`. Existing push subscriptions stay valid only with the key they were made with.
- Remembered devices stay signed in across a restart or a replacement of the container. They are
  signed out by a host restart, or when the sign-in directory is not memory-backed or not
  writable by the console.
- A deep link from an earlier notification (`/?chat=…`, `/?inbox=…`) still opens its item.

## Roll back

Rollback restores the image, the settings and the state together.

1. Stop the console.
2. Pin the previous image and restore the previous settings.
3. If the newer build migrated a database, restore the checkpoint taken before the upgrade with
   `backup.py restore --replace`. Without a migration the data directory can stay.
4. Start the console and repeat the checks.

Everything written after the checkpoint is lost by step 3: messages, answers and enrolled
devices. Runs the agent harness started in that time still happened. Review them as outcome
unknown before repeating any work.

## Moving from an earlier, separately built console

An installation that ran a console built from another source tree may hold different column
names, author values, cookie name, cache name, tmux session prefix or environment variable
names. Convert a copy of its data to this schema with that installation's own mapping, verify
message and attachment identifiers and order on the copy, and record where a fresh sign-in or a
new push enrolment is really required. Set `LO_CONSOLE_TERMINAL_PREFIX` to the old prefix to
keep terminals that are running. The product ships no such mapping.
