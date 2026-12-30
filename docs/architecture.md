# Architecture

Cloudwarden is a single Cloudflare Worker that implements the Bitwarden server API, so official Bitwarden clients (browser extensions, desktop, mobile, CLI, web vault) can use it as a self-hosted server.

```
 Bitwarden clients
        |
        v
+-------------------- Cloudflare Worker (Hono) --------------------+
|  /identity/*        login, token refresh, prelogin, register     |
|  /api/*             sync, ciphers, folders, sends, orgs, account |
|  /notifications/*   WebSocket upgrade -> NotificationHub DO      |
|  /icons/*           optional favicon proxy                       |
|  /api/cloudwarden/* JSON admin API (ADMIN_ENABLED)               |
|  /                  optional web client static assets            |
+-------+------------------+-------------------+-------------------+
        |                  |                   |
        v                  v                   v
   D1 (SQLite)        R2 bucket          Durable Object
   relational data    attachments,       NotificationHub
                      file Sends         (live sync fan-out)
```

## Components

| Path | Purpose |
|---|---|
| `src/index.ts` | Worker entry, Hono app, Durable Object export |
| `src/routes/` | One module per API area |
| `src/db/schema.ts` | Drizzle schema (source of truth for migrations) |
| `migrations/` | Generated SQL migrations applied to D1 |
| `src/do/notification-hub.ts` | WebSocket hub (SignalR protocol) |
| `src/do/password-kdf.ts` | Private password derivation for Workers Free |
| `src/do/backup-runner.ts` | Private checkpointed export steps for Workers Free |
| `src/scheduled.ts`, `src/backup-schedule.ts` | Cron dispatch, idle work detection and backup schedules |
| `src/sm/`, `src/routes/secrets-manager.ts` | Secrets Manager: machine login, access model, API ([docs/secrets-manager.md](secrets-manager.md)) |
| `test/` | Vitest suites running inside workerd |

## Principles

1. **The server never sees plaintext (except explicit owner opt-in syncs).** Vault data is encrypted client-side. The server stores and returns opaque strings and never logs request bodies. Enabling server-side Secrets Manager sync (such as Doppler inbound sync or GitHub Actions sync) is an explicit opt-in by a confirmed Organisation Owner that stores the organisation key sealed with `DATA_ENCRYPTION_KEY` on the server so the Worker can encrypt or push secrets.
2. **Built from the contract.** The Bitwarden API contract (`docs/api/openapi.yaml`, TASKS #14) is the single source of truth. No code or logic is ported from other server implementations.
3. **Everything optional is off by default.** Signups, the admin API, icon proxy, web vault, email and push are opt-in via configuration.
4. **No identifying data in the repository.** Real hosts, IDs and secrets live only in deploy-time configuration and secrets. See `CONTRIBUTING.md`.

## Decisions

- [ADR 0001: D1 as the primary store](adr/0001-storage-d1.md)
- [ADR 0002: Server-side password hashing](adr/0002-password-hashing.md)
- [ADR 0003: Access token signing and rotation](adr/0003-jwt-signing.md)
