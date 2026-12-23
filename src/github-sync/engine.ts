// Outbound GitHub Actions sync engine and minute-cron sweep (mo-5pc8yw).
// Uses atomic `db.batch()` writes, concurrency leases, exponential backoff, Secrets Manager
// access-policy enforcement, and `Secret_Retrieved` (2100) event recording.
import { and, eq, lte } from 'drizzle-orm'
import { createDb, type Db, runBatch, schema } from '../db'
import type { Bindings } from '../env'
import { ApiError } from '../errors'
import {
  DeliveryError,
  dohResolver,
  type Fetcher,
  guardedFetcher,
  type Resolver,
} from '../integrations/destinations'
import { errorKind, log } from '../log'
import { seal, unseal } from '../orgs/sealed'
import { nextRun } from '../pam/cron'
import {
  type ActionsPublicKey,
  fetchActionsPublicKey,
  GithubSyncError,
  upsertActionsSecret,
  upsertActionsVariable,
} from './client'
import {
  type DecryptedSmSecret,
  loadReadableSmSecrets,
  SmDecryptError,
  verifySmAccessToken,
} from './sm-decrypt'
import type { OrgVisibility, SyncMapping, SyncScope, TargetCredentials } from './validation'

export type SyncTargetRow = typeof schema.ghActionsSyncTargets.$inferSelect
export type SyncRunRow = typeof schema.ghActionsSyncRuns.$inferSelect

export type SyncTrigger =
  | 'manual'
  | 'scheduled'
  | 'change'
  | 'config_created'
  | 'config_updated'
  | 'config_deleted'

export type SyncStatus = 'succeeded' | 'partial' | 'failed'

export interface SyncItemOutcome {
  targetName: string
  kind: 'secret' | 'variable'
  action: 'synced' | 'failed'
  error?: string
}

const LEASE_MS = 5 * 60_000
const BACKOFF_BASE_MS = 30_000
const BACKOFF_MAX_MS = 6 * 3600_000
const MAX_TARGETS_PER_RUN = 25
const CONCURRENCY = 4
const RUN_BUDGET_MS = 25_000
const EVENT_SM_SECRET_RETRIEVED = 2100

export const credentialsPurpose = (uuid: string) => `gh-actions-sync:${uuid}`

export const syncBackoffMs = (failures: number) =>
  Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** Math.max(0, failures - 1))

export const sealTargetCredentials = (env: Bindings, uuid: string, creds: TargetCredentials) =>
  seal(env, credentialsPurpose(uuid), JSON.stringify(creds))

export async function openTargetCredentials(
  env: Bindings,
  row: SyncTargetRow,
): Promise<TargetCredentials> {
  return JSON.parse(
    await unseal(env, credentialsPurpose(row.uuid), row.sealedCredentials),
  ) as TargetCredentials
}

export function parseMappings(raw: string): SyncMapping[] {
  return JSON.parse(raw) as SyncMapping[]
}

export function parseSelectedRepoIds(raw: string | null): number[] | null {
  return raw ? (JSON.parse(raw) as number[]) : null
}

function buildFetcher(env: Bindings, options: { fetcher?: Fetcher; resolve?: Resolver }): Fetcher {
  if (options.fetcher) {
    return guardedFetcher(options.fetcher, options.resolve ?? dohResolver())
  }
  if (env.GITHUB_SYNC_TRANSPORT) {
    const transport = env.GITHUB_SYNC_TRANSPORT
    return (input, init) => transport.fetch(new Request(input, init))
  }
  return guardedFetcher((input, init) => fetch(input, init), options.resolve ?? dohResolver())
}

function safeErrorMessage(err: unknown): string {
  if (err instanceof GithubSyncError) return err.message
  if (err instanceof SmDecryptError) return err.message
  if (err instanceof DeliveryError) return err.message
  if (err instanceof TypeError) return 'GitHub API could not be reached.'
  return 'GitHub Actions sync failed.'
}

function resolveMapping(
  mapping: SyncMapping,
  secrets: DecryptedSmSecret[],
): { secret?: DecryptedSmSecret; error?: string } {
  if (mapping.secretId) {
    const found = secrets.find((s) => s.uuid === mapping.secretId)
    if (!found) return { error: 'Secrets Manager secret not found or not readable.' }
    return { secret: found }
  }
  const matches = secrets.filter(
    (s) =>
      s.key === mapping.sourceKey &&
      (!mapping.projectId || s.projectUuids.includes(mapping.projectId)),
  )
  if (matches.length === 0) {
    return { error: 'Secrets Manager key not found or not readable.' }
  }
  if (matches.length > 1) {
    return {
      error: 'Multiple Secrets Manager secrets match this key; specify projectId or secretId.',
    }
  }
  return { secret: matches[0] }
}

/** Audit row insert statement; include in `runBatch` with config writes. */
export function configAuditStatement(
  db: Db,
  orgUuid: string,
  targetUuid: string,
  trigger: 'config_created' | 'config_updated' | 'config_deleted',
  actorUuid: string,
  now: number,
) {
  return db.insert(schema.ghActionsSyncRuns).values({
    uuid: crypto.randomUUID(),
    organizationUuid: orgUuid,
    targetUuid,
    trigger,
    actorUuid,
    status: 'succeeded',
    secretsSynced: 0,
    variablesSynced: 0,
    failedCount: 0,
    items: null,
    error: null,
    startedAt: now,
    finishedAt: now,
  })
}

export interface SyncExecutionOptions {
  fetcher?: Fetcher
  resolve?: Resolver
  now?: number
  /** When true (manual trigger), throws ApiError 409 if another sync holds the lease. */
  conflictOnLease?: boolean
}

/**
 * Runs an outbound sync for one target. Acquires an atomic concurrency lease, loads and decrypts
 * authorised Secrets Manager secrets, pushes secrets and variables to GitHub Actions, and writes
 * the target status, run audit row and SM `Secret_Retrieved` events atomically via `db.batch()`.
 */
export async function executeTargetSync(
  env: Bindings,
  target: SyncTargetRow,
  trigger: 'manual' | 'scheduled' | 'change',
  actorUuid: string | null,
  options: SyncExecutionOptions = {},
): Promise<SyncRunRow | null> {
  const db = createDb(env.DB_PRIMARY ?? env.DB)
  const startedAt = options.now ?? Date.now()

  // Acquire the lease atomically; concurrent runners lose here.
  const lease = await db
    .update(schema.ghActionsSyncTargets)
    .set({ leaseUntil: startedAt + LEASE_MS })
    .where(
      and(
        eq(schema.ghActionsSyncTargets.uuid, target.uuid),
        lte(schema.ghActionsSyncTargets.leaseUntil, startedAt),
      ),
    )
  if (lease.meta.changes === 0) {
    if (options.conflictOnLease) {
      throw new ApiError(409, 'A sync is already running for this target.')
    }
    return null
  }

  const mappings = parseMappings(target.mappings)
  const defaultSelectedIds = parseSelectedRepoIds(target.defaultSelectedRepositoryIds)
  const fetcher = buildFetcher(env, options)

  const [orgRow] = await db
    .select({ secretsRevisionDate: schema.organizations.secretsRevisionDate })
    .from(schema.organizations)
    .where(eq(schema.organizations.uuid, target.organizationUuid))
    .limit(1)
  const currentRevision = orgRow?.secretsRevisionDate ?? null

  const items: SyncItemOutcome[] = []
  const retrievedSecretUuids = new Set<string>()
  let serviceAccountUuid: string | null = null
  let secretsSynced = 0
  let variablesSynced = 0
  let failedCount = 0
  let topError: string | null = null

  try {
    const creds = await openTargetCredentials(env, target)
    const smSession = await verifySmAccessToken(
      db,
      target.organizationUuid,
      creds.smAccessToken,
      startedAt,
    )
    serviceAccountUuid = smSession.serviceAccountUuid
    const readableSecrets = await loadReadableSmSecrets(db, target.organizationUuid, smSession)

    const dest = {
      scope: target.scope as SyncScope,
      owner: target.owner,
      repo: target.repo,
      apiBaseUrl: target.apiBaseUrl,
    }

    const resolved = mappings.map((mapping) => ({
      mapping,
      result: resolveMapping(mapping, readableSecrets),
    }))

    const needsPublicKey = resolved.some((r) => r.mapping.kind === 'secret' && r.result.secret)
    let publicKey: ActionsPublicKey | null = null
    if (needsPublicKey) {
      publicKey = await fetchActionsPublicKey(fetcher, dest, creds.githubToken)
    }

    for (const { mapping, result } of resolved) {
      if (!result.secret) {
        failedCount++
        items.push({
          targetName: mapping.targetName,
          kind: mapping.kind,
          action: 'failed',
          error: result.error ?? 'Secrets Manager secret could not be resolved.',
        })
        continue
      }

      retrievedSecretUuids.add(result.secret.uuid)
      const visibility =
        dest.scope === 'organization'
          ? ((mapping.visibility ?? target.defaultVisibility ?? 'private') as OrgVisibility)
          : null
      const selectedRepositoryIds =
        dest.scope === 'organization' && visibility === 'selected'
          ? (mapping.selectedRepositoryIds ?? defaultSelectedIds ?? [])
          : null

      try {
        if (mapping.kind === 'secret') {
          if (!publicKey) throw new GithubSyncError('GitHub public key was not loaded.')
          await upsertActionsSecret(fetcher, dest, creds.githubToken, publicKey, {
            name: mapping.targetName,
            value: result.secret.value,
            visibility,
            selectedRepositoryIds,
          })
          secretsSynced++
        } else {
          await upsertActionsVariable(fetcher, dest, creds.githubToken, {
            name: mapping.targetName,
            value: result.secret.value,
            visibility,
            selectedRepositoryIds,
          })
          variablesSynced++
        }
        items.push({
          targetName: mapping.targetName,
          kind: mapping.kind,
          action: 'synced',
        })
      } catch (err) {
        failedCount++
        items.push({
          targetName: mapping.targetName,
          kind: mapping.kind,
          action: 'failed',
          error: safeErrorMessage(err),
        })
      }
    }
  } catch (err) {
    topError = safeErrorMessage(err)
    failedCount = mappings.length
  }

  const finishedAt = options.now ?? Date.now()
  const syncedTotal = secretsSynced + variablesSynced
  const status: SyncStatus =
    topError !== null || (failedCount > 0 && syncedTotal === 0)
      ? 'failed'
      : failedCount > 0
        ? 'partial'
        : 'succeeded'

  const summaryError =
    topError ??
    (failedCount > 0
      ? (items.find((i) => i.action === 'failed')?.error ??
        `${failedCount} item(s) failed to sync.`)
      : null)

  const nextFailures = status === 'succeeded' ? 0 : target.failureCount + 1
  const nextRunAt =
    status === 'succeeded'
      ? target.scheduleCron
        ? nextRun(target.scheduleCron, finishedAt)
        : null
      : target.scheduleCron || target.syncOnChange
        ? finishedAt + syncBackoffMs(nextFailures)
        : null

  const runRow: SyncRunRow = {
    uuid: crypto.randomUUID(),
    organizationUuid: target.organizationUuid,
    targetUuid: target.uuid,
    trigger,
    actorUuid,
    status,
    secretsSynced,
    variablesSynced,
    failedCount,
    items: items.length > 0 ? JSON.stringify(items) : null,
    error: summaryError,
    startedAt,
    finishedAt,
  }

  const statements = [
    db
      .update(schema.ghActionsSyncTargets)
      .set({
        leaseUntil: 0,
        lastRunAt: finishedAt,
        lastStatus: status,
        lastError: summaryError,
        failureCount: nextFailures,
        nextRunAt,
        ...(status === 'succeeded'
          ? { lastSuccessAt: finishedAt, lastSyncedRevision: currentRevision }
          : {}),
        updatedAt: finishedAt,
      })
      .where(eq(schema.ghActionsSyncTargets.uuid, target.uuid)),
    db.insert(schema.ghActionsSyncRuns).values(runRow),
    ...[...retrievedSecretUuids].map((secretUuid) =>
      db.insert(schema.events).values({
        uuid: crypto.randomUUID(),
        eventType: EVENT_SM_SECRET_RETRIEVED,
        organizationUuid: target.organizationUuid,
        secretUuid,
        serviceAccountUuid,
        actingUserUuid: null,
        eventDate: finishedAt,
      }),
    ),
  ]

  await runBatch(db, statements as never)

  if (status !== 'succeeded') {
    log(
      'warn',
      'gh_actions_sync.run_failed',
      {
        target: target.uuid,
        trigger,
        status,
        failures: nextFailures,
        failedCount,
      },
      env,
    )
  }

  return runRow
}

/**
 * Minute-cron sweep: runs enabled GitHub Actions sync targets whose cron/retry time is due
 * or whose `syncOnChange` flag detects an advanced `organizations.secretsRevisionDate`.
 */
export async function sweepGithubActionsSync(
  env: Bindings,
  options: { fetcher?: Fetcher; resolve?: Resolver; now?: number } = {},
): Promise<number> {
  const now = options.now ?? Date.now()
  const deadline = Date.now() + RUN_BUDGET_MS
  const db = createDb(env.DB_PRIMARY ?? env.DB)

  const candidates = await db
    .select({
      target: schema.ghActionsSyncTargets,
      secretsRevisionDate: schema.organizations.secretsRevisionDate,
    })
    .from(schema.ghActionsSyncTargets)
    .innerJoin(
      schema.organizations,
      eq(schema.organizations.uuid, schema.ghActionsSyncTargets.organizationUuid),
    )
    .where(
      and(
        eq(schema.ghActionsSyncTargets.enabled, true),
        lte(schema.ghActionsSyncTargets.leaseUntil, now),
      ),
    )

  const due: { target: SyncTargetRow; trigger: 'scheduled' | 'change' }[] = []
  for (const row of candidates) {
    const t = row.target
    const timeDue = t.nextRunAt !== null && t.nextRunAt <= now
    const inBackoff = t.failureCount > 0 && t.nextRunAt !== null && t.nextRunAt > now
    const revisionChanged =
      t.syncOnChange &&
      !inBackoff &&
      row.secretsRevisionDate !== null &&
      (t.lastSyncedRevision === null || row.secretsRevisionDate > t.lastSyncedRevision)

    if (timeDue) {
      due.push({ target: t, trigger: 'scheduled' })
    } else if (revisionChanged) {
      due.push({ target: t, trigger: 'change' })
    }
    if (due.length >= MAX_TARGETS_PER_RUN) break
  }

  if (due.length === 0) return 0

  let processed = 0
  const queue = [...due]
  const worker = async () => {
    for (let next = queue.shift(); next; next = queue.shift()) {
      if (Date.now() >= deadline) return
      try {
        const res = await executeTargetSync(env, next.target, next.trigger, null, {
          fetcher: options.fetcher,
          resolve: options.resolve,
          now: options.now,
        })
        if (res) processed++
      } catch (err) {
        log(
          'error',
          'gh_actions_sync.target_error',
          { target: next.target.uuid, errorKind: errorKind(err) },
          env,
        )
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, due.length) }, worker))
  return processed
}
