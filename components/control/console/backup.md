# Console backup and recovery

Back up the console's data directory, its credential files and the image identity it ran with.
This build reads inbox schema **3** and chat schema **6**. The chat checkpoint includes
runtime decisions. Protect it as carefully as the conversation history.

## Take a checkpoint

The databases use write-ahead logging. Copying only a running database's main file can lose
committed data. Use the checkpoint tool, which copies each database with SQLite's online backup
API while the console runs, checks its integrity and writes a manifest:

```sh
docker compose exec console python backup.py create \
  --data /data --output /data/checkpoints/console-20260101
```

The output directory must be new. It holds `inbox.sqlite3`, `chat.sqlite3` (attachments are
inside it), `subscriptions.json`, `vapid.json`, `console.json`, the operator's preferences
(`settings.json` unless `LO_CONSOLE_PREFERENCES_FILE` names another file inside the data
directory) and `MANIFEST.json` with every file's size and SHA-256, both schema versions and
the preferences file the checkpoint holds. Move it to protected storage: `vapid.json` is the
private key every enrolled device trusts, and the databases hold your conversations.

Verify a checkpoint wherever it is stored. Verification re-reads every file against the
manifest and repeats the integrity check; an edited, missing, added or damaged file fails it:

```sh
python backup.py verify --checkpoint /approved/private/backups/console-20260101
```

Also retain, outside the checkpoint:

- the credential files in `LO_CONSOLE_CREDENTIALS_DIR` (`relay.token`, `agent-api.key`,
  `producers.json`, `readers.json`, `inbox-admin.token`), in your secret store;
- the pinned image identity and the compose variables you set;
- on a launcher host, `launcher.json` and `repos.json`; on a terminal host, the broker's token.

Remembered sign-ins are never in a checkpoint. They exist in memory only.

## Restore

Stop the console. Restore verifies first and refuses a data directory that already holds a
database unless `--replace` is given:

```sh
docker compose stop console
docker compose run --rm --no-deps console python backup.py restore \
  --checkpoint /data/checkpoints/console-20260101 --data /data --replace
docker compose up -d console
```

The restore copies the checkpoint into `.restore-staged` inside the data directory and checks
every copy before it touches the state that is there. That state is moved to `.restore-previous`
only while the replacement is put in place, and is moved back if anything fails: a restore that
reports an error has left the data directory as it was. If the process itself is killed part
way, one of those two directories remains and the next restore refuses to run until you have
looked at it; `.restore-previous` then holds the state from before the restore.

After a restore:

- Every device signs in again.
- The look of the app, the order of the terminal list, the requirements for Chat and the layout
  notes come back with the checkpoint. A checkpoint made by a build that did not keep
  preferences has none in it: the restore says so, and leaves the preferences file already in
  the data directory as it is.
- Enrolled devices keep receiving push only when the restored `vapid.json` is the key they
  subscribed with. Restoring an older key, or losing it, means each device enables push again.
- A question answered after the checkpoint is open again, and an answer the original session
  already received will not be re-sent by it. Treat a run whose state disagrees with what you
  remember as outcome unknown and review it before repeating any work.
- The agent harness and the platform keep their own state. No console checkpoint captures an
  effect outside the console. Restore the platform from [its own backup](../platform/backup.md).

## Test a restore

Restore the checkpoint into an empty directory on another host or path, start a console
against it with push unset, sign in, and confirm the last message, the open questions, the
assistant's name and the requirements in Settings are the ones you expect. A checkpoint that
has never been restored is not yet a backup.
