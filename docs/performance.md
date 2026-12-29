# Performance and Workers Free operation

## Private Secrets Manager validators

The read-only Secrets Manager list, project and count endpoints return a caller-scoped weak ETag.
The tag includes the organisation Secrets Manager revision and the resolved policy scope. A write
advances that revision in the same D1 batch as the write. Clients can send `If-None-Match` and
receive `304` without a JSON body. Responses remain `Cache-Control: private, no-cache` and vary on
`Authorization`, so an intermediary must revalidate and cannot share one caller's representation
with another caller.

The validator is not used for endpoints that return encrypted secret values to a machine account,
or for mutation routes. Retrieval audit events therefore keep their existing behaviour.

## Workers Free backup budget

Set `BACKUP_MAX_QUERIES=32` on a Workers Free deployment. The value is bounded to a positive
integer no greater than 1000, and an invalid or absent value uses the existing plan-independent
defaults. The smaller budget leaves headroom below the per-invocation D1 query limit for the
scheduled invocation and causes the existing checkpoint/resume path to continue on the next run.

## Deterministic verification

| Check | Result |
| --- | --- |
| `pnpm typecheck` | Pass |
| `pnpm exec biome check --write` on changed files | Pass |
| `pnpm vitest run test/backup.test.ts` | 1 file, 12 tests passed |

The backup test uses a workerd D1 and R2 fixture. It does not claim to be a Cloudflare production
latency measurement. Production request counts and CPU percentiles must be taken from each
deployment's Cloudflare Workers Analytics dashboard or GraphQL API.
