# Backups

The scheduled handler in `src/scheduled.ts` starts a daily D1 export to the `ATTACHMENTS` R2
bucket at 03:17 UTC. The default configuration uses a daily trigger (`17 3 * * *`) and resumes
pending exports during hourly maintenance.

With `WORKERS_FREE=true`, the hourly trigger (`17 * * * *`) starts the export at 03:17 UTC
and checks for a checkpoint on subsequent hours. A private `BackupRunner` Durable Object runs
each step. The separate maintenance trigger (`47 * * * *`) cannot use the export allowance.
The daily step reserves up to six additional D1 statements for event retention. Export steps
allow 32 statements, including table discovery, page reads and conditional updates to seal
old credentials. This gives a maximum of 38 statements on the daily step and 32 on each
resume. No checkpoint on a resume hour means no D1 queries for backup.

The optional `BACKUP_MAX_QUERIES` setting can reduce the export allowance on either plan.
Use an integer from 2 to the default for the step. Invalid settings log
`backup.invalid_query_limit` and use that step's default. A page read and an update must fit
in one step. Allow enough steps to finish before the checkpoint expires.

## Layout

```
backups/<YYYY-MM-DD>/run-<epoch seconds>-<hex>/<table>.<NNNN>.jsonl   one JSON object per row, about 5 MB per part
backups/<YYYY-MM-DD>/run-<epoch seconds>-<hex>/manifest.json          tables, ordered parts, row counts, SHA-256; written last
```

- Tables are read in pages ordered by `rowid` (200 rows per page by default so tables with large encrypted payloads
  and future tables stay safely within the Worker memory limit; 2,000 rows per page for an explicit allowlist of
  narrow metadata and join tables such as `events`, `ciphers_collections`, `folders_ciphers`, `groups_users` and
  `users_collections`) and flushed to R2 as part files of about 5 MB. BLOB columns are written as
  `{"$blob":"<base64>"}`.
- Scheduled runs hold a conditional R2 lease (`backups/.lock`, 10-minute stale expiry) and give each run a random hex
  nonce in its directory prefix so concurrent invocations cannot overwrite or delete each other's parts. Runs track both
  D1 query usage (paid defaults of 600 statements on the daily run and 400 on hourly resume)
  and wall-clock time (20 seconds per invocation). Periodic progress checkpoints (`backups/.in-progress.json`) are
  throttled to at most once every 5 seconds (staying below R2's per-key write rate limit) and logged as non-fatal
  warnings if a periodic write fails; when pausing on a step budget limit, the final checkpoint write retries with
  short backoff. The hourly cron resumes any pending checkpoint (skipping 03:xx UTC when the daily trigger runs) until
  all tables finish, then writes `manifest.json`, deletes the checkpoint and prunes expired backups. Checkpoints older
  than 24 hours are discarded and their incomplete parts are removed so a stalled run never blocks future backups.
- Before starting the daily export, the daily trigger prunes audit events older than `EVENT_RETENTION_DAYS` (default
  `365`; set `0` to disable, see `docs/events.md`) in bounded batches so unbounded event growth does not bloat backups.
- Every run has its own directory. The manifest is written last (an older manifest at the same path is deleted first),
  so a run directory without `manifest.json` is incomplete. Do not restore from it. A failed step
  retains parts that a saved checkpoint might reference.
- A failure fails the scheduled invocation (the export is awaited), so it appears in the dashboard and in
  `backup.failed` log lines.
- Backups older than 14 days are deleted after each successful export.
- Skipped tables: `d1_migrations`, the short-lived rate limit counters (`admin_rate_limits`) and login-with-device
  requests (`auth_requests`, which hold encrypted key material).
- Redacted columns: `devices.refresh_token` (written as an empty string, which the token endpoint treats as revoked),
  `devices.twofactor_remember` and `devices.push_token` (null), and `users.email_new_token` (null). Every device must
  sign in again after a restore. `users.api_key` and `users.totp_recover` are stored AES-GCM encrypted under a key derived from a Worker secret
  (not in D1); before each export any remaining plain value is encrypted in place. Keep `DATA_ENCRYPTION_KEY` (or
  `JWT_SECRET`) to read them after a restore. Set `DATA_ENCRYPTION_KEY` before you ever rotate `JWT_SECRET`. Without it these secrets are sealed under `JWT_SECRET`, and rotating destroys every user API key and two-step recovery code that was not read while `JWT_SECRET_PREVIOUS` was still set, along with organisation secrets. Sealing them again on read is only a best-effort convenience; nothing re-seals in bulk. An unreadable value fails with 500 and is never overwritten.
  TOTP seeds (`twofactor`, type 0) and Duo client secrets (`twofactor`, type 2; `organization_twofactor`, type 6) are
  also AES-GCM sealed under the same Worker secret before storage and before each scheduled export; any unsealed value
  is redacted if `exportDatabase` runs without `env`. Keep `DATA_ENCRYPTION_KEY` (or `JWT_SECRET`) so restored accounts
  can still verify two-step login.
- Nothing served to users may resolve a key under `backups/`; `src/blob-keys.ts` provides the guard.

## Consistency

The export is not a point-in-time snapshot. Pages and tables are read at slightly different moments, and a checkpointed
backup can span multiple hourly invocations. Rows written during a run can appear in one table and not in a related one
(for example a cipher whose folder link is missing), and a row that is deleted and re-inserted between resume steps can
receive a higher `rowid` and appear again in a later part. To handle resume duplicates safely, `scripts/restore-backup.mjs`
deduplicates rows within each table by primary key (keeping the latest exported copy) and emits plain `INSERT INTO`
statements. Restoring into an already-populated database is unsupported: plain `INSERT INTO` fails with a
`UNIQUE constraint failed` error instead of silently overwriting or cascade-deleting existing rows. The restore script
also defers foreign key checks, though orphaned references can still fail the final commit. For a consistent copy use D1
Time Travel (`cf cli search "d1 time travel restore"`) and treat these exports as a portable fallback, ideally taken at
the quiet hour the schedule uses.

## Security

Backups contain password hashes, encrypted vault data and two-factor secrets. Keep the bucket private (no public
access, no custom domain), and restrict who holds R2 read tokens. Vault ciphertext stays encrypted, but a stolen
backup allows offline guessing of master passwords, so treat it like the database itself.

## Restore

1. Download one backup directory, for example with `cf r2 objects get` (discover flags with
   `cf cli search "download r2 object"`), so it holds `manifest.json` and every `.jsonl` part file (flat, file names only).
2. Create a fresh D1 database and apply migrations (`cf d1 migrations apply <database-id> --dir migrations`).
3. Generate SQL, verified against the manifest checksums:

   ```sh
   node scripts/restore-backup.mjs ./backup-dir --out-dir ./restore-sql
   ```

4. Apply the parts in order (pass each file with `@` so large parts do not hit command-line argument limits):

   ```sh
   for f in ./restore-sql/part-*.sql; do pnpm exec cf d1 query <database-id> --sql @"$f" || break; done
   ```

   Without `--out-dir` the script prints one SQL stream to stdout. Tables are ordered by foreign key dependency and every part starts with `PRAGMA defer_foreign_keys = on;`.
5. The restore script ends with `DELETE FROM "auth_requests"` (so no pending or approved device login request
   survives, even from an older backup that still contained them) and resets `org_integrations.cursor` to the
   newest restored event rowid per organisation so event integrations keep delivering new events after the restore.
6. Point the Worker at the restored database and test a login.

The script refuses a backup whose files do not match the manifest, and rejects table or column names that are not
plain identifiers.
