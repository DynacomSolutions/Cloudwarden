// Outbound GitHub Actions sync engine and minute-cron sweep (mo-5pc8yw).
// Uses atomic `db.batch()` writes, token-owned concurrency leases with optimistic config
// revisions, per-run deadlines, exponential backoff, Secrets Manager access-policy enforcement,
// pre-push `started` run and `Secret_Retrieved` (2100) audit records, and run-history pruning.
import { and, asc, desc, eq, gt, isNull, lt, lte, notInArray, sql } from 'drizzle-orm'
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
  canonicalRepositorySchema,
  type NamespaceRow,
  namespaceAuditStatement,
} from '../sm/project-namespace'
import {
  type ActionsPublicKey,
  fetchActionsPublicKey,
  GithubSyncError,
  upsertActionsSecret,
  upsertActionsVariable,
} from './client'
import { resolveMappedSmSecrets, SmDecryptError, verifySmAccessToken } from './sm-decrypt'
import {
  isDefaultGithubApiBaseUrl,
  type OrgVisibility,
  type SyncMapping,
  type SyncScope,
  type TargetCredentials,
} from './validation'

export type SyncTargetRow = typeof schema.ghActionsSyncTargets.$inferSelect
export type SyncRunRow = typeof schema.ghActionsSyncRuns.$inferSelect

export type SyncTrigger =
  | 'manual'
  | 'scheduled'
  | 'change'
  | 'config_created'
  | 'config_updated'
  | 'config_deleted'

export type SyncStatus = 'started' | 'succeeded' | 'partial' | 'failed'

export interface SyncItemOutcome {
  targetName: string
  kind: 'secret' | 'variable'
  action: 'synced' | 'failed'
  error?: string
}

export interface SyncDestinationAudit {
  host: string
  scope: SyncScope
  owner: string
  repo: string | null
}

export const LEASE_MS = 5 * 60_000
const BACKOFF_BASE_MS = 30_000
const BACKOFF_MAX_MS = 6 * 3600_000
const MAX_TARGETS_PER_RUN = 25
/** Bounded to 2 so the three concurrent minute-cron outbound sweeps stay within Workers' 6-connection cap (2 + 2 + 2). */
const CONCURRENCY = 2
const RUN_BUDGET_MS = 25_000
/** Short TTL for internal read-only namespace leases minted during a single sync run (mo-1a30be). */
const INTERNAL_NAMESPACE_LEASE_TTL_MS = 60_000
const INTERNAL_NAMESPACE_THREAD_ID = 'thread-github-actions-sync'
const INTERNAL_NAMESPACE_REASON = 'github_actions_sync'
/** Minimum remaining cron budget required to start a new outbound GitHub Actions sync. */
export const MIN_SYNC_BUDGET_MS = 2_000
const EVENT_SM_SECRET_RETRIEVED = 2100
export const MAX_RUNS_PER_TARGET = 200
export const RUN_RETENTION_MS = 90 * 24 * 3600_000

const MISSING_DEK_MESSAGE =
  'GitHub Actions sync requires DATA_ENCRYPTION_KEY (at least 32 characters) to be configured.'
const LEASE_LOST_MESSAGE = 'Sync aborted because the lease expired or target configuration changed.'
const NAMESPACE_REVOKED_MESSAGE =
  'Sync aborted because the project namespace grant or lease was revoked during the run.'
const RUN_TIMEOUT_MESSAGE = 'GitHub Actions sync timed out.'
const STALE_RUN_MESSAGE = 'GitHub Actions sync did not finish before its lease expired.'

export const credentialsPurpose = (uuid: string) => `gh-actions-sync:${uuid}`

export const syncBackoffMs = (failures: number) =>
  Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** Math.max(0, failures - 1))

/**
 * Requires a dedicated `DATA_ENCRYPTION_KEY` (at least 32 characters) for GitHub Actions sync
 * credential sealing rather than falling back to `JWT_SECRET`.
 */
export function requireDataEncryptionKey(env: Bindings): void {
  if (!env.DATA_ENCRYPTION_KEY || env.DATA_ENCRYPTION_KEY.length < 32) {
    throw new ApiError(503, MISSING_DEK_MESSAGE)
  }
}

export async function sealTargetCredentials(
  env: Bindings,
  uuid: string,
  creds: TargetCredentials,
): Promise<string> {
  requireDataEncryptionKey(env)
  return seal(env, credentialsPurpose(uuid), JSON.stringify(creds))
}

export async function openTargetCredentials(
  env: Bindings,
  row: SyncTargetRow,
): Promise<TargetCredentials> {
  requireDataEncryptionKey(env)
  if (!row.sealedCredentials.startsWith('v1.d.')) {
    throw new Error('Stored credentials were not sealed with DATA_ENCRYPTION_KEY.')
  }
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

/** Builds safe destination metadata (host, scope, owner, repo) for run and config audit rows. */
export function destinationAudit(dest: {
  apiBaseUrl: string
  scope: string
  owner: string
  repo: string | null
}): SyncDestinationAudit {
  let host = dest.apiBaseUrl
  try {
    host = new URL(dest.apiBaseUrl).host
  } catch {
    // Keep stored value if URL parsing fails unexpectedly.
  }
  return {
    host,
    scope: dest.scope as SyncScope,
    owner: dest.owner,
    repo: dest.repo,
  }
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
  if (err instanceof ApiError && err.status === 503) return err.message
  if (err instanceof TypeError) return 'GitHub API could not be reached.'
  return 'GitHub Actions sync failed.'
}

/** Audit row insert statement; include in `runBatch` with config writes. */
export function configAuditStatement(
  db: Db,
  orgUuid: string,
  targetUuid: string,
  trigger: 'config_created' | 'config_updated' | 'config_deleted',
  actorUuid: string,
  now: number,
  destination: SyncDestinationAudit,
  changedFields: string[] | null,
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
    destination: JSON.stringify(destination),
    changedFields: changedFields ? JSON.stringify(changedFields) : null,
    error: null,
    startedAt: now,
    finishedAt: now,
  })
}

/** Prunes old rows in `gh_actions_sync_runs` for one target beyond the latest `keep` entries. */
export function pruneTargetRunsStatement(db: Db, targetUuid: string, keep = MAX_RUNS_PER_TARGET) {
  const kept = db
    .select({ uuid: schema.ghActionsSyncRuns.uuid })
    .from(schema.ghActionsSyncRuns)
    .where(eq(schema.ghActionsSyncRuns.targetUuid, targetUuid))
    .orderBy(desc(schema.ghActionsSyncRuns.startedAt), desc(schema.ghActionsSyncRuns.uuid))
    .limit(keep)
  return db
    .delete(schema.ghActionsSyncRuns)
    .where(
      and(
        eq(schema.ghActionsSyncRuns.targetUuid, targetUuid),
        notInArray(schema.ghActionsSyncRuns.uuid, kept),
      ),
    )
}

/** Deletes `gh_actions_sync_runs` rows older than `retentionMs` (covers deleted targets too). */
export async function pruneExpiredGithubActionsSyncRuns(
  env: Bindings,
  now = Date.now(),
  retentionMs = RUN_RETENTION_MS,
): Promise<number> {
  const db = createDb(env.DB_PRIMARY ?? env.DB)
  const cutoff = now - retentionMs
  const res = await db
    .delete(schema.ghActionsSyncRuns)
    .where(lt(schema.ghActionsSyncRuns.startedAt, cutoff))
  return res.meta.changes ?? 0
}

interface InternalNamespaceLease {
  leaseUuid: string
  expiresAt: number
  namespace: NamespaceRow
}

/**
 * Mints a short-lived, read-only internal namespace lease when a repository-scoped target opts in
 * via `allowAppNamespaceSync` on the default GitHub API host and an active, standing-access,
 * non-proxy-only `app:<owner>/<repo>` namespace exists.
 * Fails closed and writes an `access_denied` audit row for any matching namespace that is revoked,
 * requires `per_request_approval`, uses `proxy_only` custody, or targets a custom GitHub host.
 */
async function maybeMintInternalAppNamespaceLease(
  db: Db,
  target: SyncTargetRow,
  serviceAccountUuid: string,
  now: number,
): Promise<InternalNamespaceLease | null> {
  if (!target.allowAppNamespaceSync || target.scope !== 'repository' || !target.repo) {
    return null
  }
  const slug = `${target.owner.toLowerCase()}/${target.repo.toLowerCase()}`
  if (!canonicalRepositorySchema.safeParse(slug).success) {
    return null
  }
  const namespace = `app:${slug}`
  const [ns] = await db
    .select()
    .from(schema.smProjectNamespaces)
    .where(
      and(
        eq(schema.smProjectNamespaces.organizationUuid, target.organizationUuid),
        eq(schema.smProjectNamespaces.namespace, namespace),
        eq(schema.smProjectNamespaces.kind, 'app'),
      ),
    )
    .limit(1)
  if (!ns) {
    return null
  }

  const principal = `sa:${serviceAccountUuid}`
  const deny = async (reason: string): Promise<null> => {
    await db.insert(schema.smNamespaceAuditLogs).values({
      uuid: crypto.randomUUID(),
      organizationUuid: target.organizationUuid,
      namespaceUuid: ns.uuid,
      namespace: ns.namespace,
      repository: ns.repository,
      action: 'access_denied',
      operation: 'read',
      actorId: principal,
      principal,
      threadId: INTERNAL_NAMESPACE_THREAD_ID,
      parentThreadId: null,
      delegationDepth: 0,
      grantGeneration: ns.grantGeneration,
      bootstrapApprovalId: ns.bootstrapApprovalId,
      sharedRef: null,
      targetAppId: target.uuid,
      outcome: 'denied',
      reason,
      leaseId: null,
      leaseExpiresAt: null,
      timestamp: now,
    })
    return null
  }

  if (!isDefaultGithubApiBaseUrl(target.apiBaseUrl)) {
    return deny('custom_github_host_denied')
  }
  if (ns.status !== 'active') {
    return deny('grant_revoked')
  }
  if (ns.accessPolicy !== 'bootstrap_once_standing_project_access') {
    return deny('per_request_approval_required')
  }
  if (ns.custodyMode === 'proxy_only') {
    return deny('proxy_only_namespace_denied')
  }

  const leaseUuid = crypto.randomUUID()
  const expiresAt = now + INTERNAL_NAMESPACE_LEASE_TTL_MS

  await runBatch(db, [
    db.insert(schema.smNamespaceLeases).values({
      uuid: leaseUuid,
      organizationUuid: target.organizationUuid,
      namespaceUuid: ns.uuid,
      sharedRefNamespaceUuid: null,
      sharedRef: null,
      targetAppId: null,
      operation: 'read',
      accessMode: 'read',
      actorUserUuid: null,
      actorServiceAccountUuid: serviceAccountUuid,
      principal,
      threadId: INTERNAL_NAMESPACE_THREAD_ID,
      parentThreadId: null,
      delegationDepth: 0,
      grantGeneration: ns.grantGeneration,
      orgGrantGeneration: null,
      issuedAt: now,
      expiresAt,
      revokedAt: null,
    }),
    namespaceAuditStatement(db, {
      organizationUuid: target.organizationUuid,
      namespaceUuid: ns.uuid,
      namespace: ns.namespace,
      repository: ns.repository,
      action: 'lease_issued',
      operation: 'read',
      actorId: principal,
      principal,
      threadId: INTERNAL_NAMESPACE_THREAD_ID,
      parentThreadId: null,
      delegationDepth: 0,
      grantGeneration: ns.grantGeneration,
      bootstrapApprovalId: ns.bootstrapApprovalId,
      sharedRef: null,
      targetAppId: target.uuid,
      outcome: 'allowed',
      reason: INTERNAL_NAMESPACE_REASON,
      leaseId: leaseUuid,
      leaseExpiresAt: expiresAt,
      timestamp: now,
    }),
  ] as never)

  return { leaseUuid, expiresAt, namespace: ns }
}

/**
 * Re-verifies before pushing a namespace-bound secret that both the bound `app:` namespace and the
 * minted internal lease are still active, standing-access, non-proxy-only, and at the same grant
 * generation. Records `access_denied` if revoked mid-run.
 */
async function verifyActiveInternalNamespaceLease(
  db: Db,
  target: SyncTargetRow,
  serviceAccountUuid: string,
  internalLease: InternalNamespaceLease,
  now: number,
): Promise<boolean> {
  const [lease] = await db
    .select({
      uuid: schema.smNamespaceLeases.uuid,
      revokedAt: schema.smNamespaceLeases.revokedAt,
      expiresAt: schema.smNamespaceLeases.expiresAt,
    })
    .from(schema.smNamespaceLeases)
    .where(eq(schema.smNamespaceLeases.uuid, internalLease.leaseUuid))
    .limit(1)

  const [ns] = await db
    .select()
    .from(schema.smProjectNamespaces)
    .where(eq(schema.smProjectNamespaces.uuid, internalLease.namespace.uuid))
    .limit(1)

  let reason: string | null = null
  if (!lease || lease.revokedAt !== null || lease.expiresAt <= now) {
    reason = 'lease_revoked_mid_run'
  } else if (ns?.status !== 'active') {
    reason = 'grant_revoked_mid_run'
  } else if (ns.accessPolicy !== 'bootstrap_once_standing_project_access') {
    reason = 'per_request_approval_required'
  } else if (ns.custodyMode === 'proxy_only') {
    reason = 'proxy_only_namespace_denied'
  } else if (ns.grantGeneration !== internalLease.namespace.grantGeneration) {
    reason = 'generation_mismatch'
  }

  if (!reason) return true

  const auditNs = ns ?? internalLease.namespace
  const principal = `sa:${serviceAccountUuid}`
  await db.insert(schema.smNamespaceAuditLogs).values({
    uuid: crypto.randomUUID(),
    organizationUuid: target.organizationUuid,
    namespaceUuid: auditNs.uuid,
    namespace: auditNs.namespace,
    repository: auditNs.repository,
    action: 'access_denied',
    operation: 'read',
    actorId: principal,
    principal,
    threadId: INTERNAL_NAMESPACE_THREAD_ID,
    parentThreadId: null,
    delegationDepth: 0,
    grantGeneration: auditNs.grantGeneration,
    bootstrapApprovalId: auditNs.bootstrapApprovalId,
    sharedRef: null,
    targetAppId: target.uuid,
    outcome: 'denied',
    reason,
    leaseId: internalLease.leaseUuid,
    leaseExpiresAt: internalLease.expiresAt,
    timestamp: now,
  })
  return false
}

export interface SyncExecutionOptions {
  fetcher?: Fetcher
  resolve?: Resolver
  now?: number
  clock?: () => number
  runBudgetMs?: number
  requestTimeoutMs?: number
  maxResponseBytes?: number
  maxRunsPerTarget?: number
  /** When true (manual trigger), throws ApiError 409 if another sync holds the lease. */
  conflictOnLease?: boolean
}

/**
 * Runs an outbound sync for one target. Acquires an atomic token-owned lease conditionally on
 * `config_revision` (and `enabled = 1` for scheduled/change runs), records a `started` run row
 * and Secrets Manager `Secret_Retrieved` (`2100`) events before the first outbound GitHub call,
 * re-verifies and renews the lease before each push, enforces a per-run deadline, and writes
 * the final status conditionally on the same lease token and config revision.
 */
export async function executeTargetSync(
  env: Bindings,
  target: SyncTargetRow,
  trigger: 'manual' | 'scheduled' | 'change',
  actorUuid: string | null,
  options: SyncExecutionOptions = {},
): Promise<SyncRunRow | null> {
  const db = createDb(env.DB_PRIMARY ?? env.DB)
  const clock =
    options.clock ?? (options.now !== undefined ? () => options.now as number : Date.now)
  const startedAt = clock()
  const runDeadline = startedAt + (options.runBudgetMs ?? RUN_BUDGET_MS)
  const leaseToken = crypto.randomUUID()
  const requireEnabled = trigger !== 'manual'

  // Acquire the lease atomically on matching config revision (and enabled=1 for scheduled runs),
  // then use only the returned row so stale snapshots cannot overwrite concurrent edits.
  const [claimedTarget] = await db
    .update(schema.ghActionsSyncTargets)
    .set({ leaseUntil: startedAt + LEASE_MS, leaseToken })
    .where(
      and(
        eq(schema.ghActionsSyncTargets.uuid, target.uuid),
        lte(schema.ghActionsSyncTargets.leaseUntil, startedAt),
        eq(schema.ghActionsSyncTargets.configRevision, target.configRevision),
        ...(requireEnabled ? [eq(schema.ghActionsSyncTargets.enabled, true)] : []),
      ),
    )
    .returning()

  if (!claimedTarget) {
    if (options.conflictOnLease) {
      throw new ApiError(409, 'A sync is already running for this target.')
    }
    return null
  }

  const mappings = parseMappings(claimedTarget.mappings)
  const defaultSelectedIds = parseSelectedRepoIds(claimedTarget.defaultSelectedRepositoryIds)
  const fetcher = buildFetcher(env, options)
  const dest = {
    scope: claimedTarget.scope as SyncScope,
    owner: claimedTarget.owner,
    repo: claimedTarget.repo,
    apiBaseUrl: claimedTarget.apiBaseUrl,
  }
  const destAuditJson = JSON.stringify(destinationAudit(dest))
  const runUuid = crypto.randomUUID()

  // Persist the `started` run row before decrypting secrets or making any outbound GitHub call.
  await db.insert(schema.ghActionsSyncRuns).values({
    uuid: runUuid,
    organizationUuid: claimedTarget.organizationUuid,
    targetUuid: claimedTarget.uuid,
    trigger,
    actorUuid,
    status: 'started',
    secretsSynced: 0,
    variablesSynced: 0,
    failedCount: 0,
    items: null,
    destination: destAuditJson,
    changedFields: null,
    error: null,
    startedAt,
    finishedAt: null,
  })

  const verifyAndRenewLease = async (): Promise<boolean> => {
    const now = clock()
    const renewed = await db
      .update(schema.ghActionsSyncTargets)
      .set({ leaseUntil: now + LEASE_MS })
      .where(
        and(
          eq(schema.ghActionsSyncTargets.uuid, claimedTarget.uuid),
          eq(schema.ghActionsSyncTargets.leaseToken, leaseToken),
          eq(schema.ghActionsSyncTargets.configRevision, claimedTarget.configRevision),
          gt(schema.ghActionsSyncTargets.leaseUntil, now),
          ...(requireEnabled ? [eq(schema.ghActionsSyncTargets.enabled, true)] : []),
        ),
      )
    return renewed.meta.changes > 0
  }

  const [orgRow] = await db
    .select({ secretsRevisionDate: schema.organizations.secretsRevisionDate })
    .from(schema.organizations)
    .where(eq(schema.organizations.uuid, claimedTarget.organizationUuid))
    .limit(1)
  const currentRevision = orgRow?.secretsRevisionDate ?? null

  const items: SyncItemOutcome[] = []
  let secretsSynced = 0
  let variablesSynced = 0
  let failedCount = 0
  let topError: string | null = null

  const requestOpts = {
    deadlineMs: runDeadline,
    clock,
    timeoutMs: options.requestTimeoutMs,
    maxResponseBytes: options.maxResponseBytes,
  }

  let internalLease: InternalNamespaceLease | null = null
  try {
    const creds = await openTargetCredentials(env, claimedTarget)
    const smSession = await verifySmAccessToken(
      db,
      claimedTarget.organizationUuid,
      creds.smAccessToken,
      startedAt,
    )
    internalLease = await maybeMintInternalAppNamespaceLease(
      db,
      claimedTarget,
      smSession.serviceAccountUuid,
      clock(),
    )
    const resolved = await resolveMappedSmSecrets(
      db,
      claimedTarget.organizationUuid,
      smSession,
      mappings,
      { namespaceLeaseId: internalLease?.leaseUuid },
    )

    // Record SM Secret_Retrieved (2100) audit events and namespace audit logs
    // (`secret_sync` / `access_denied`) atomically BEFORE any outbound call to GitHub.
    const principal = `sa:${smSession.serviceAccountUuid}`
    const retrievedSecretUuids = new Set<string>()
    const syncedNamespaces = new Map<string, NamespaceRow>()
    const deniedAudits: { ns: NamespaceRow; reasonCode: string }[] = []
    const seenDenied = new Set<string>()
    for (const r of resolved) {
      if (r.secret) {
        retrievedSecretUuids.add(r.secret.uuid)
        for (const ns of r.namespaces ?? []) {
          syncedNamespaces.set(ns.uuid, ns)
        }
      } else if (r.denied) {
        for (const ns of r.denied.namespaces) {
          const dedupeKey = `${ns.uuid}:${r.denied.reasonCode}`
          if (seenDenied.has(dedupeKey)) continue
          seenDenied.add(dedupeKey)
          deniedAudits.push({ ns, reasonCode: r.denied.reasonCode })
        }
      }
    }
    if (retrievedSecretUuids.size > 0 || deniedAudits.length > 0) {
      const eventDate = clock()
      const auditStatements: unknown[] = []
      for (const secretUuid of retrievedSecretUuids) {
        auditStatements.push(
          db.insert(schema.events).values({
            uuid: crypto.randomUUID(),
            eventType: EVENT_SM_SECRET_RETRIEVED,
            organizationUuid: claimedTarget.organizationUuid,
            secretUuid,
            serviceAccountUuid: smSession.serviceAccountUuid,
            actingUserUuid: null,
            eventDate,
          }),
        )
      }
      for (const ns of syncedNamespaces.values()) {
        auditStatements.push(
          namespaceAuditStatement(db, {
            organizationUuid: claimedTarget.organizationUuid,
            namespaceUuid: ns.uuid,
            namespace: ns.namespace,
            repository: ns.repository,
            action: 'secret_sync',
            operation: 'read',
            actorId: principal,
            principal,
            threadId: INTERNAL_NAMESPACE_THREAD_ID,
            parentThreadId: null,
            delegationDepth: 0,
            grantGeneration: ns.grantGeneration,
            bootstrapApprovalId: ns.bootstrapApprovalId,
            sharedRef: null,
            targetAppId: claimedTarget.uuid,
            outcome: 'allowed',
            reason: INTERNAL_NAMESPACE_REASON,
            leaseId: internalLease?.leaseUuid ?? null,
            leaseExpiresAt: internalLease?.expiresAt ?? null,
            timestamp: eventDate,
          }),
        )
      }
      for (const { ns, reasonCode } of deniedAudits) {
        auditStatements.push(
          namespaceAuditStatement(db, {
            organizationUuid: claimedTarget.organizationUuid,
            namespaceUuid: ns.uuid,
            namespace: ns.namespace,
            repository: ns.repository,
            action: 'access_denied',
            operation: 'read',
            actorId: principal,
            principal,
            threadId: INTERNAL_NAMESPACE_THREAD_ID,
            parentThreadId: null,
            delegationDepth: 0,
            grantGeneration: ns.grantGeneration,
            bootstrapApprovalId: ns.bootstrapApprovalId,
            sharedRef: null,
            targetAppId: claimedTarget.uuid,
            outcome: 'denied',
            reason: reasonCode,
            leaseId: internalLease?.leaseUuid ?? null,
            leaseExpiresAt: internalLease?.expiresAt ?? null,
            timestamp: eventDate,
          }),
        )
      }
      await runBatch(db, auditStatements as never)
    }

    const needsPublicKey = resolved.some((r) => r.mapping.kind === 'secret' && r.secret)
    let publicKey: ActionsPublicKey | null = null
    if (needsPublicKey) {
      if (clock() >= runDeadline) {
        throw new GithubSyncError(RUN_TIMEOUT_MESSAGE)
      }
      if (!(await verifyAndRenewLease())) {
        throw new GithubSyncError(LEASE_LOST_MESSAGE)
      }
      publicKey = await fetchActionsPublicKey(fetcher, dest, creds.githubToken, requestOpts)
    }

    for (let idx = 0; idx < resolved.length; idx++) {
      const entry = resolved[idx]
      if (!entry) continue
      const { mapping, secret, error } = entry
      if (!secret) {
        failedCount++
        items.push({
          targetName: mapping.targetName,
          kind: mapping.kind,
          action: 'failed',
          error: error ?? 'Secrets Manager secret could not be resolved.',
        })
        continue
      }

      if (clock() >= runDeadline) {
        for (let rest = idx; rest < resolved.length; rest++) {
          const rem = resolved[rest]
          if (!rem) continue
          failedCount++
          items.push({
            targetName: rem.mapping.targetName,
            kind: rem.mapping.kind,
            action: 'failed',
            error: rem.secret
              ? RUN_TIMEOUT_MESSAGE
              : (rem.error ?? 'Secrets Manager secret could not be resolved.'),
          })
        }
        break
      }

      if (!(await verifyAndRenewLease())) {
        for (let rest = idx; rest < resolved.length; rest++) {
          const rem = resolved[rest]
          if (!rem) continue
          failedCount++
          items.push({
            targetName: rem.mapping.targetName,
            kind: rem.mapping.kind,
            action: 'failed',
            error: rem.secret
              ? LEASE_LOST_MESSAGE
              : (rem.error ?? 'Secrets Manager secret could not be resolved.'),
          })
        }
        break
      }

      if (
        internalLease &&
        (entry.namespaces?.length ?? 0) > 0 &&
        !(await verifyActiveInternalNamespaceLease(
          db,
          claimedTarget,
          smSession.serviceAccountUuid,
          internalLease,
          clock(),
        ))
      ) {
        for (let rest = idx; rest < resolved.length; rest++) {
          const rem = resolved[rest]
          if (!rem) continue
          failedCount++
          items.push({
            targetName: rem.mapping.targetName,
            kind: rem.mapping.kind,
            action: 'failed',
            error: rem.secret
              ? NAMESPACE_REVOKED_MESSAGE
              : (rem.error ?? 'Secrets Manager secret could not be resolved.'),
          })
        }
        break
      }

      const visibility =
        dest.scope === 'organization'
          ? ((mapping.visibility ?? claimedTarget.defaultVisibility ?? 'private') as OrgVisibility)
          : null
      const selectedRepositoryIds =
        dest.scope === 'organization' && visibility === 'selected'
          ? (mapping.selectedRepositoryIds ?? defaultSelectedIds ?? [])
          : null

      try {
        if (mapping.kind === 'secret') {
          if (!publicKey) throw new GithubSyncError('GitHub public key was not loaded.')
          await upsertActionsSecret(
            fetcher,
            dest,
            creds.githubToken,
            publicKey,
            {
              name: mapping.targetName,
              value: secret.value,
              visibility,
              selectedRepositoryIds,
            },
            requestOpts,
          )
          secretsSynced++
        } else {
          await upsertActionsVariable(
            fetcher,
            dest,
            creds.githubToken,
            {
              name: mapping.targetName,
              value: secret.value,
              visibility,
              selectedRepositoryIds,
            },
            requestOpts,
          )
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
  } finally {
    if (internalLease) {
      try {
        await db
          .update(schema.smNamespaceLeases)
          .set({ revokedAt: clock() })
          .where(
            and(
              eq(schema.smNamespaceLeases.uuid, internalLease.leaseUuid),
              isNull(schema.smNamespaceLeases.revokedAt),
            ),
          )
      } catch (err) {
        log(
          'error',
          'gh_actions_sync.lease_revoke_failed',
          { target: claimedTarget.uuid, errorKind: errorKind(err) },
          env,
        )
      }
    }
  }

  const finishedAt = clock()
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

  const nextFailures = status === 'succeeded' ? 0 : claimedTarget.failureCount + 1
  const nextRunAt =
    status === 'succeeded'
      ? claimedTarget.scheduleCron
        ? nextRun(claimedTarget.scheduleCron, finishedAt)
        : null
      : claimedTarget.scheduleCron || claimedTarget.syncOnChange
        ? finishedAt + syncBackoffMs(nextFailures)
        : null

  const itemsJson = items.length > 0 ? JSON.stringify(items) : null
  const runRow: SyncRunRow = {
    uuid: runUuid,
    organizationUuid: claimedTarget.organizationUuid,
    targetUuid: claimedTarget.uuid,
    trigger,
    actorUuid,
    status,
    secretsSynced,
    variablesSynced,
    failedCount,
    items: itemsJson,
    destination: destAuditJson,
    changedFields: null,
    error: summaryError,
    startedAt,
    finishedAt,
  }

  const statements = [
    // Update target status and release lease ONLY when both leaseToken and configRevision match.
    db
      .update(schema.ghActionsSyncTargets)
      .set({
        leaseUntil: 0,
        leaseToken: null,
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
      .where(
        and(
          eq(schema.ghActionsSyncTargets.uuid, claimedTarget.uuid),
          eq(schema.ghActionsSyncTargets.leaseToken, leaseToken),
          eq(schema.ghActionsSyncTargets.configRevision, claimedTarget.configRevision),
        ),
      ),
    // If a concurrent PUT bumped configRevision while this run still held leaseToken, release the
    // lease without overwriting the updated target fields. Never touches another runner's lease.
    db
      .update(schema.ghActionsSyncTargets)
      .set({ leaseUntil: 0, leaseToken: null })
      .where(
        and(
          eq(schema.ghActionsSyncTargets.uuid, claimedTarget.uuid),
          eq(schema.ghActionsSyncTargets.leaseToken, leaseToken),
        ),
      ),
    // Finalize the pre-written `started` run audit row.
    db
      .update(schema.ghActionsSyncRuns)
      .set({
        status,
        secretsSynced,
        variablesSynced,
        failedCount,
        items: itemsJson,
        error: summaryError,
        finishedAt,
      })
      .where(eq(schema.ghActionsSyncRuns.uuid, runUuid)),
    // Bound run history per target so `gh_actions_sync_runs` cannot grow unbounded.
    pruneTargetRunsStatement(db, claimedTarget.uuid, options.maxRunsPerTarget),
  ]

  await runBatch(db, statements as never)

  if (status !== 'succeeded') {
    log(
      'warn',
      'gh_actions_sync.run_failed',
      {
        target: claimedTarget.uuid,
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
 * Closes abandoned `started` runs whose lease has expired, recording a failure and backoff
 * on the owning target so a killed Worker invocation cannot loop every 5 minutes without backoff.
 */
async function closeStaleStartedRuns(db: Db, now: number): Promise<number> {
  const staleCutoff = now - LEASE_MS
  const staleRuns = await db
    .select({
      runUuid: schema.ghActionsSyncRuns.uuid,
      targetUuid: schema.ghActionsSyncRuns.targetUuid,
    })
    .from(schema.ghActionsSyncRuns)
    .where(
      and(
        eq(schema.ghActionsSyncRuns.status, 'started'),
        lte(schema.ghActionsSyncRuns.startedAt, staleCutoff),
      ),
    )
    .orderBy(asc(schema.ghActionsSyncRuns.startedAt))
    .limit(50)

  let closed = 0
  for (const run of staleRuns) {
    const [target] = await db
      .select()
      .from(schema.ghActionsSyncTargets)
      .where(eq(schema.ghActionsSyncTargets.uuid, run.targetUuid))
      .limit(1)
    // Skip runs whose target still holds an active (renewed) lease.
    if (target && target.leaseUntil > now) continue

    const statements: unknown[] = [
      db
        .update(schema.ghActionsSyncRuns)
        .set({
          status: 'failed',
          error: STALE_RUN_MESSAGE,
          finishedAt: now,
        })
        .where(
          and(
            eq(schema.ghActionsSyncRuns.uuid, run.runUuid),
            eq(schema.ghActionsSyncRuns.status, 'started'),
          ),
        ),
    ]
    if (target && target.leaseToken !== null && target.leaseUntil <= now) {
      const nextFailures = target.failureCount + 1
      const nextRunAt =
        target.scheduleCron || target.syncOnChange ? now + syncBackoffMs(nextFailures) : null
      statements.push(
        db
          .update(schema.ghActionsSyncTargets)
          .set({
            leaseUntil: 0,
            leaseToken: null,
            lastRunAt: now,
            lastStatus: 'failed',
            lastError: STALE_RUN_MESSAGE,
            failureCount: nextFailures,
            nextRunAt,
            updatedAt: now,
          })
          .where(
            and(
              eq(schema.ghActionsSyncTargets.uuid, target.uuid),
              eq(schema.ghActionsSyncTargets.leaseToken, target.leaseToken),
              lte(schema.ghActionsSyncTargets.leaseUntil, now),
            ),
          ),
      )
    }
    await runBatch(db, statements as never)
    closed++
  }
  return closed
}

/**
 * Minute-cron sweep: runs enabled GitHub Actions sync targets whose cron/retry time is due
 * or whose `syncOnChange` flag detects an advanced `organizations.secretsRevisionDate`.
 */
export async function sweepGithubActionsSync(
  env: Bindings,
  options: {
    fetcher?: Fetcher
    resolve?: Resolver
    now?: number
    clock?: () => number
    deadline?: number
  } = {},
): Promise<number> {
  const clock =
    options.clock ?? (options.now !== undefined ? () => options.now as number : Date.now)
  const now = clock()
  const deadline = options.deadline ?? clock() + RUN_BUDGET_MS
  const db = createDb(env.DB_PRIMARY ?? env.DB)

  await closeStaleStartedRuns(db, now)
  if (deadline - clock() < MIN_SYNC_BUDGET_MS) return 0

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
    .orderBy(
      sql`case when ${schema.ghActionsSyncTargets.nextRunAt} is null then 1 else 0 end`,
      asc(schema.ghActionsSyncTargets.nextRunAt),
      asc(schema.ghActionsSyncTargets.lastRunAt),
      asc(schema.ghActionsSyncTargets.uuid),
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
      const remainingMs = deadline - clock()
      if (remainingMs < MIN_SYNC_BUDGET_MS) return
      try {
        const res = await executeTargetSync(env, next.target, next.trigger, null, {
          fetcher: options.fetcher,
          resolve: options.resolve,
          now: options.now,
          clock: options.clock,
          runBudgetMs: remainingMs,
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
