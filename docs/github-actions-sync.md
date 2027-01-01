# GitHub Actions secret and variable sync

Cloudwarden syncs chosen Secrets Manager entries to GitHub Actions secrets and variables for repositories and organisations.

## Security model

- **Server-side decryption trust boundary.** Each sync target stores a Secrets Manager machine account access token (`0.<id>.<secret>:<seed>`). Because the access token contains the decryption seed, storing it on the server lets Cloudwarden unwrap `sm_access_tokens.encrypted_payload` and recover the organisation symmetric key during sync. Enabling GitHub Actions sync therefore gives the server cryptographic access to Secrets Manager data for that organisation and is not zero-knowledge. Cloudwarden still enforces `sm_access_policies` for the token's machine account on every run, and revoking or expiring the token stops sync immediately. Use a dedicated, expiring machine account access token granted read access only to the projects or secrets that must sync.
- **Sealed credentials at rest.** Both the GitHub token and the Secrets Manager access token are encrypted together with AES-256-GCM (`src/orgs/sealed.ts`, purpose `gh-actions-sync:<targetId>`). GitHub Actions sync requires `DATA_ENCRYPTION_KEY` (at least 32 characters) and never falls back to `JWT_SECRET`. Credentials are never returned in API responses or written to logs.
- **Sealed-box encryption in transit.** Before calling `PUT .../actions/secrets/{name}`, Cloudwarden fetches the target Actions public key and encrypts each secret value with libsodium-compatible `crypto_box_seal` (X25519 + BLAKE2b-192 + XSalsa20-Poly1305) in `src/github-sync/sealed-box.ts`.
- **Destination retargeting guard.** Changing `apiBaseUrl`, `scope`, `owner`, or `repo` on an existing target drops the stored GitHub token and requires re-entry, so a stored token cannot be reused against another host, scope, owner, or repository. Outbound requests reject private IPs and HTTP redirects, enforce response body size limits (16 KiB), keep request timeouts active through body reads, and enforce a per-run deadline.
- **Audit trail.** Before the first outbound GitHub push, Cloudwarden writes a `started` run row (with destination host, scope, owner, and repo) in `gh_actions_sync_runs` and records Secrets Manager `Secret_Retrieved` (`2100`) events in `events` for every decrypted secret. Configuration changes (`config_created`, `config_updated`, `config_deleted`) record destination metadata and changed field names and survive target deletion.

## Endpoints

All endpoints require an authenticated organisation owner or admin with `accessSecretsManager` enabled (confirmed, non-stand-in member).

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/organizations/:orgId/github-actions-sync` | List sync targets for the organisation |
| `POST` | `/api/organizations/:orgId/github-actions-sync` | Create a sync target |
| `GET` | `/api/organizations/:orgId/github-actions-sync/:id` | Fetch one sync target |
| `PUT` | `/api/organizations/:orgId/github-actions-sync/:id` | Update a sync target (blank credentials are kept unless `apiBaseUrl`, `scope`, `owner`, or `repo` changes; supplying replacement credentials repairs unreadable sealed credentials) |
| `DELETE` | `/api/organizations/:orgId/github-actions-sync/:id` | Delete a sync target |
| `POST` | `/api/organizations/:orgId/github-actions-sync/:id/sync` | Trigger an immediate sync run (returns `409` while another run holds the lease) |
| `GET` | `/api/organizations/:orgId/github-actions-sync/:id/runs` | List recent sync and audit runs for one target |
| `GET` | `/api/organizations/:orgId/github-actions-sync/runs` | List recent sync and audit runs for the organisation |

## Target configuration

- `scope`: `repository` (requires `repo`, forbids visibility fields) or `organization` (forbids `repo`, supports `defaultVisibility`: `all`, `private`, or `selected` with `defaultSelectedRepositoryIds`).
- `mappings`: one or more items mapping a Secrets Manager entry (either `secretId`, or `sourceKey` with optional `projectId`) to a GitHub `targetName` and `kind` (`secret` or `variable`). Organisation targets may override `visibility` and `selectedRepositoryIds` per mapping. Names starting with `GITHUB_` are rejected.
- `scheduleCron`: optional 5-field UTC cron schedule (for example `0 */6 * * *`).
- `syncOnChange`: when `true`, the minute cron sweep runs the target automatically whenever the organisation `secretsRevisionDate` advances or sync-relevant target settings change.
- `apiBaseUrl`: optional HTTPS base URL for GitHub Enterprise Server (defaults to `https://api.github.com`).
- `allowAppNamespaceSync`: optional boolean (default `false`), allowed only for `repository` scope on the default GitHub API host (`https://api.github.com`) when `owner` and `repo` form a canonical lowercase `<owner>/<repo>` slug. Custom GitHub Enterprise hosts are rejected with `400`. Enabling it requires an organisation owner or admin with `accessSecretsManager`.

## Project-scoped app namespaces

By default (`allowAppNamespaceSync: false`), GitHub Actions sync does not mint namespace leases, so secrets inside projects bound to `app:<org>/<repo>` or `org:<org>/<name>` namespaces fail closed.

When a `repository`-scoped target sets `allowAppNamespaceSync: true`:

1. Cloudwarden enforces that `apiBaseUrl` is the default `https://api.github.com` host (both in API validation on `POST`/`PUT` and at runtime as defense-in-depth).
2. Cloudwarden checks for an `app:<owner>/<repo>` namespace (case-insensitive canonical lowercase match) in the same organisation with `kind: 'app'`, `status: 'active'`, `accessPolicy: 'bootstrap_once_standing_project_access'`, and `custodyMode !== 'proxy_only'`. If missing, revoked, set to `per_request_approval`, `proxy_only`, or targeting a custom GitHub host, no lease is minted, an `access_denied` row is written to `sm_namespace_audit_logs` (when the namespace exists), and bound reads fail closed.
3. During the sync run, Cloudwarden atomically mints a short-lived (60 second), read-only internal `sm_namespace_leases` row (`operation: 'read'`, `accessMode: 'read'`, `sharedRef: null`, `principal: 'sa:<serviceAccountUuid>'`, `threadId: 'thread-github-actions-sync'`) and writes a `lease_issued` row in `sm_namespace_audit_logs` (`reason: 'github_actions_sync'`, `targetAppId: <targetUuid>`).
4. Standard Secrets Manager access checks still apply:
   - The target's machine account must hold an explicit `sm_access_policies` read grant on the project or secret.
   - Secrets in any other `app:<other>/<other>` namespace are denied (`lease_namespace_mismatch`).
   - Secrets in any `org:*` shared namespace are denied (`lease_required`).
   - Any `proxy_only` secret (`proxyOnly: true`, `*_ASC_API_KEY_P8_BASE64`, or `custodyMode: 'proxy_only'`) is denied because the lease operation is `read`, not `proxy_operation`.
   - If a `secretId` mapping's key cannot be decrypted to check the `_ASC_API_KEY_P8_BASE64` suffix, it fails closed and is refused.
5. Before the first outbound GitHub push, Cloudwarden writes `secret_sync` rows in `sm_namespace_audit_logs` atomically alongside `Secret_Retrieved` (`2100`) events for synced namespace-bound secrets, and `access_denied` rows for denied namespace-bound secrets.
6. Before pushing each namespace-bound secret, Cloudwarden re-verifies that the bound namespace is still `active`, `bootstrap_once_standing_project_access`, non-`proxy_only`, and at the same `grantGeneration`, and that the internal lease is still unrevoked and unexpired. If revoked mid-run, remaining pushes abort immediately, remaining items are marked failed, and an `access_denied` audit row is recorded.
7. A `finally` block performs best-effort revocation of the internal lease when the sync finishes or fails. If the revocation write fails, exposure is strictly bounded by the 60-second lease expiry.

## Scheduling, leases, and retention

The minute cron (`* * * * *`) invokes `sweepGithubActionsSync` in `src/scheduled.ts`. Each run acquires a token-owned 5-minute D1 lease (`lease_until`, `lease_token`) conditionally on `config_revision` (and `enabled = 1` for scheduled runs), renews and verifies the lease before every outbound push, and updates status conditionally on matching lease owner and config revision so concurrent updates are never overwritten. Failed or partial runs back off exponentially (30 seconds up to 6 hours) and record a sanitised error summary without echoing response bodies or secret values.

Run history in `gh_actions_sync_runs` keeps the latest 200 entries per target and the hourly purge removes rows older than 90 days.
