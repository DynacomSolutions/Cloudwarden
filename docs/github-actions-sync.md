# GitHub Actions secret and variable sync

Cloudwarden syncs chosen Secrets Manager entries to GitHub Actions secrets and variables for repositories and organisations.

## Security model

- **Zero-knowledge opt-in.** Secrets Manager values stay encrypted in D1 with the organisation key. Each sync target stores a Secrets Manager machine account access token (`0.<id>.<secret>:<seed>`). Cloudwarden reads only the secrets granted to that machine account by `sm_access_policies`. Revoking or expiring the access token stops sync immediately.
- **Sealed credentials at rest.** Both the GitHub token and the Secrets Manager access token are encrypted together with AES-256-GCM (`src/orgs/sealed.ts`, purpose `gh-actions-sync:<targetId>`) using `DATA_ENCRYPTION_KEY`. Credentials are never returned in API responses or written to logs.
- **Sealed-box encryption in transit.** Before calling `PUT .../actions/secrets/{name}`, Cloudwarden fetches the target Actions public key and encrypts each secret value with libsodium-compatible `crypto_box_seal` (X25519 + BLAKE2b-192 + XSalsa20-Poly1305) in `src/github-sync/sealed-box.ts`.
- **Host retargeting guard.** Changing `apiBaseUrl` on an existing target drops the stored GitHub token and requires re-entry, so a stored token cannot be sent to a different host. Outbound requests reject private IPs and HTTP redirects.
- **Audit trail.** Every secret read records a Secrets Manager `Secret_Retrieved` (`2100`) event in `events`. Every sync execution and configuration change (`config_created`, `config_updated`, `config_deleted`) writes an audit row in `gh_actions_sync_runs` that survives target deletion.

## Endpoints

All endpoints require an authenticated organisation owner or admin with `accessSecretsManager` enabled (confirmed, non-stand-in member).

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/organizations/:orgId/github-actions-sync` | List sync targets for the organisation |
| `POST` | `/api/organizations/:orgId/github-actions-sync` | Create a sync target |
| `GET` | `/api/organizations/:orgId/github-actions-sync/:id` | Fetch one sync target |
| `PUT` | `/api/organizations/:orgId/github-actions-sync/:id` | Update a sync target (blank credentials are kept unless `apiBaseUrl` changes) |
| `DELETE` | `/api/organizations/:orgId/github-actions-sync/:id` | Delete a sync target |
| `POST` | `/api/organizations/:orgId/github-actions-sync/:id/sync` | Trigger an immediate sync run (returns `409` while another run holds the lease) |
| `GET` | `/api/organizations/:orgId/github-actions-sync/:id/runs` | List recent sync and audit runs for one target |
| `GET` | `/api/organizations/:orgId/github-actions-sync/runs` | List recent sync and audit runs for the organisation |

## Target configuration

- `scope`: `repository` (requires `repo`, forbids visibility fields) or `organization` (forbids `repo`, supports `defaultVisibility`: `all`, `private`, or `selected` with `defaultSelectedRepositoryIds`).
- `mappings`: one or more items mapping a Secrets Manager entry (either `secretId`, or `sourceKey` with optional `projectId`) to a GitHub `targetName` and `kind` (`secret` or `variable`). Organisation targets may override `visibility` and `selectedRepositoryIds` per mapping. Names starting with `GITHUB_` are rejected.
- `scheduleCron`: optional 5-field UTC cron schedule (for example `0 */6 * * *`).
- `syncOnChange`: when `true`, the minute cron sweep runs the target automatically whenever the organisation `secretsRevisionDate` advances.
- `apiBaseUrl`: optional HTTPS base URL for GitHub Enterprise Server (defaults to `https://api.github.com`).

## Scheduling and retries

The existing minute cron (`* * * * *`) invokes `sweepGithubActionsSync` in `src/scheduled.ts`. Targets use a 5-minute D1 lease (`lease_until`) to prevent overlapping runs. Failed or partial runs back off exponentially (30 seconds up to 6 hours) and record a sanitised error summary without echoing response bodies or secret values.
