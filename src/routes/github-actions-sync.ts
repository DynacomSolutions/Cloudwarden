// Admin API for outbound GitHub Actions secret and variable sync (mo-5pc8yw).
// Owners and admins with Secrets Manager access configure sync targets, trigger manual syncs,
// and inspect sync audit runs. Credentials are stored sealed under DATA_ENCRYPTION_KEY and never returned.
import { and, desc, eq, sql } from 'drizzle-orm'
import type { Context } from 'hono'
import { Hono } from 'hono'
import { createDb, type Db, runBatch, schema } from '../db'
import type { Env } from '../env'
import { ApiError } from '../errors'
import { isStandInUser } from '../federation/standin'
import {
  configAuditStatement,
  destinationAudit,
  executeTargetSync,
  openTargetCredentials,
  parseMappings,
  parseSelectedRepoIds,
  pruneTargetRunsStatement,
  requireDataEncryptionKey,
  type SyncDestinationAudit,
  type SyncItemOutcome,
  type SyncRunRow,
  type SyncTargetRow,
  sealTargetCredentials,
} from '../github-sync/engine'
import { SmDecryptError, verifySmAccessToken } from '../github-sync/sm-decrypt'
import {
  createTargetSchema,
  isGithubTargetRetargeted,
  type TargetCredentials,
  updateTargetSchema,
  type ValidatedTargetConfig,
  validateCredentials,
  validateTargetConfig,
} from '../github-sync/validation'
import { isAdminRole, requireMember } from '../orgs/access'
import { authOnce } from '../orgs/util'
import { nextRun } from '../pam/cron'
import { overLimit, tooManyRequests } from '../ratelimit'
import { parseBody } from '../validation'

export const githubActionsSync = new Hono<Env>()
githubActionsSync.use('/api/organizations/*', authOnce)

type Ctx = Context<Env>
const org = (c: Ctx) => c.req.param('orgId') ?? ''
const iso = (ms: number | null) => (ms !== null ? new Date(ms).toISOString() : null)

const SYNC_AFFECTING_FIELDS = new Set([
  'enabled',
  'scope',
  'owner',
  'repo',
  'apiBaseUrl',
  'defaultVisibility',
  'defaultSelectedRepositoryIds',
  'mappings',
  'syncOnChange',
  'allowAppNamespaceSync',
  'credentials.githubToken',
  'credentials.smAccessToken',
])

function createdFieldNames(cfg: ValidatedTargetConfig): string[] {
  const fields = ['name', 'enabled', 'scope', 'owner']
  if (cfg.repo) fields.push('repo')
  fields.push('apiBaseUrl')
  if (cfg.defaultVisibility) fields.push('defaultVisibility')
  if (cfg.defaultSelectedRepositoryIds) fields.push('defaultSelectedRepositoryIds')
  fields.push('mappings')
  if (cfg.scheduleCron) fields.push('scheduleCron')
  fields.push('syncOnChange')
  if (cfg.allowAppNamespaceSync) fields.push('allowAppNamespaceSync')
  fields.push('credentials.githubToken', 'credentials.smAccessToken')
  return fields
}

function diffTargetFields(
  prev: SyncTargetRow,
  next: ValidatedTargetConfig,
  nextSelectedJson: string | null,
  nextMappingsJson: string,
  rotatedGithub: boolean,
  rotatedSm: boolean,
): string[] {
  const changed: string[] = []
  if (prev.name !== next.name) changed.push('name')
  if (prev.enabled !== next.enabled) changed.push('enabled')
  if (prev.scope !== next.scope) changed.push('scope')
  if (prev.owner !== next.owner) changed.push('owner')
  if ((prev.repo ?? null) !== (next.repo ?? null)) changed.push('repo')
  if (prev.apiBaseUrl !== next.apiBaseUrl) changed.push('apiBaseUrl')
  if ((prev.defaultVisibility ?? null) !== (next.defaultVisibility ?? null)) {
    changed.push('defaultVisibility')
  }
  if ((prev.defaultSelectedRepositoryIds ?? null) !== nextSelectedJson) {
    changed.push('defaultSelectedRepositoryIds')
  }
  if (prev.mappings !== nextMappingsJson) changed.push('mappings')
  if ((prev.scheduleCron ?? null) !== (next.scheduleCron ?? null)) changed.push('scheduleCron')
  if (prev.syncOnChange !== next.syncOnChange) changed.push('syncOnChange')
  if (prev.allowAppNamespaceSync !== next.allowAppNamespaceSync) {
    changed.push('allowAppNamespaceSync')
  }
  if (rotatedGithub) changed.push('credentials.githubToken')
  if (rotatedSm) changed.push('credentials.smAccessToken')
  return changed
}

/** Owners and admins with Secrets Manager access may manage GitHub Actions sync targets. */
async function requireSyncAdmin(c: Ctx) {
  if (isStandInUser(c.var.user)) {
    throw new ApiError(403, 'You do not have permission to do this.')
  }
  const db = createDb(c.env.DB_PRIMARY ?? c.env.DB)
  const m = await requireMember(db, c.var.user.uuid, org(c))
  if (!isAdminRole(m)) {
    throw new ApiError(403, 'Only owners and admins can manage GitHub Actions sync.')
  }
  if (!m.accessSecretsManager) {
    throw new ApiError(403, 'Secrets Manager access is required to manage GitHub Actions sync.')
  }
  return { db, member: m }
}

async function loadTarget(db: Db, orgUuid: string, id: string): Promise<SyncTargetRow> {
  const [row] = await db
    .select()
    .from(schema.ghActionsSyncTargets)
    .where(
      and(
        eq(schema.ghActionsSyncTargets.uuid, id),
        eq(schema.ghActionsSyncTargets.organizationUuid, orgUuid),
      ),
    )
    .limit(1)
  if (!row) throw new ApiError(404, 'GitHub Actions sync target not found.')
  return row
}

function targetJson(row: SyncTargetRow) {
  return {
    object: 'githubActionsSyncTarget',
    id: row.uuid,
    organizationId: row.organizationUuid,
    name: row.name,
    enabled: row.enabled,
    scope: row.scope,
    owner: row.owner,
    repo: row.repo,
    apiBaseUrl: row.apiBaseUrl,
    defaultVisibility: row.defaultVisibility,
    defaultSelectedRepositoryIds: parseSelectedRepoIds(row.defaultSelectedRepositoryIds),
    mappings: parseMappings(row.mappings),
    scheduleCron: row.scheduleCron,
    syncOnChange: row.syncOnChange,
    allowAppNamespaceSync: row.allowAppNamespaceSync,
    hasGithubToken: true,
    hasSmAccessToken: true,
    status: {
      lastRunDate: iso(row.lastRunAt),
      lastSuccessDate: iso(row.lastSuccessAt),
      lastStatus: row.lastStatus,
      lastError: row.lastError,
      failureCount: row.failureCount,
      nextRunDate: iso(row.nextRunAt),
    },
    creationDate: new Date(row.createdAt).toISOString(),
    revisionDate: new Date(row.updatedAt).toISOString(),
  }
}

function runJson(row: SyncRunRow) {
  return {
    object: 'githubActionsSyncRun',
    id: row.uuid,
    organizationId: row.organizationUuid,
    targetId: row.targetUuid,
    trigger: row.trigger,
    actorId: row.actorUuid,
    status: row.status,
    secretsSynced: row.secretsSynced,
    variablesSynced: row.variablesSynced,
    failedCount: row.failedCount,
    items: row.items ? (JSON.parse(row.items) as SyncItemOutcome[]) : [],
    destination: row.destination ? (JSON.parse(row.destination) as SyncDestinationAudit) : null,
    changedFields: row.changedFields ? (JSON.parse(row.changedFields) as string[]) : null,
    error: row.error,
    startedDate: new Date(row.startedAt).toISOString(),
    finishedDate: iso(row.finishedAt),
  }
}

function parseLimit(raw: string | undefined): number {
  if (!raw) return 20
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1 || n > 100) {
    throw new ApiError(400, 'The request is invalid.', {
      limit: ['Enter a whole number between 1 and 100.'],
    })
  }
  return n
}

async function assertValidSmToken(db: Db, orgUuid: string, rawToken: string, now: number) {
  try {
    await verifySmAccessToken(db, orgUuid, rawToken, now)
  } catch (err) {
    const message =
      err instanceof SmDecryptError ? err.message : 'Secrets Manager access token is invalid.'
    throw new ApiError(400, 'The request is invalid.', {
      'credentials.smAccessToken': [message],
    })
  }
}

githubActionsSync.get('/api/organizations/:orgId/github-actions-sync', async (c) => {
  const { db } = await requireSyncAdmin(c)
  const rows = await db
    .select()
    .from(schema.ghActionsSyncTargets)
    .where(eq(schema.ghActionsSyncTargets.organizationUuid, org(c)))
    .orderBy(desc(schema.ghActionsSyncTargets.createdAt))
  return c.json({
    object: 'list',
    data: rows.map(targetJson),
    continuationToken: null,
  })
})

githubActionsSync.post('/api/organizations/:orgId/github-actions-sync', async (c) => {
  const body = await parseBody(c, createTargetSchema)
  const { db } = await requireSyncAdmin(c)
  requireDataEncryptionKey(c.env)
  const cfg = validateTargetConfig(body)
  const creds = validateCredentials(body.credentials)
  const now = Date.now()
  await assertValidSmToken(db, org(c), creds.smAccessToken, now)

  const uuid = crypto.randomUUID()
  const sealed = await sealTargetCredentials(c.env, uuid, creds)
  const scheduledNext = cfg.enabled && cfg.scheduleCron ? nextRun(cfg.scheduleCron, now) : null

  await runBatch(db, [
    db.insert(schema.ghActionsSyncTargets).values({
      uuid,
      organizationUuid: org(c),
      name: cfg.name,
      enabled: cfg.enabled,
      scope: cfg.scope,
      owner: cfg.owner,
      repo: cfg.repo,
      apiBaseUrl: cfg.apiBaseUrl,
      defaultVisibility: cfg.defaultVisibility,
      defaultSelectedRepositoryIds: cfg.defaultSelectedRepositoryIds
        ? JSON.stringify(cfg.defaultSelectedRepositoryIds)
        : null,
      mappings: JSON.stringify(cfg.mappings),
      sealedCredentials: sealed,
      scheduleCron: cfg.scheduleCron,
      syncOnChange: cfg.syncOnChange,
      allowAppNamespaceSync: cfg.allowAppNamespaceSync,
      nextRunAt: scheduledNext,
      leaseUntil: 0,
      leaseToken: null,
      configRevision: 1,
      createdAt: now,
      updatedAt: now,
    }),
    configAuditStatement(
      db,
      org(c),
      uuid,
      'config_created',
      c.var.user.uuid,
      now,
      destinationAudit(cfg),
      createdFieldNames(cfg),
    ),
  ] as never)

  return c.json(targetJson(await loadTarget(db, org(c), uuid)))
})

// Literal `/runs` route must come before `/:id`.
githubActionsSync.get('/api/organizations/:orgId/github-actions-sync/runs', async (c) => {
  const { db } = await requireSyncAdmin(c)
  const limit = parseLimit(c.req.query('limit'))
  const rows = await db
    .select()
    .from(schema.ghActionsSyncRuns)
    .where(eq(schema.ghActionsSyncRuns.organizationUuid, org(c)))
    .orderBy(desc(schema.ghActionsSyncRuns.startedAt), desc(schema.ghActionsSyncRuns.uuid))
    .limit(limit)
  return c.json({
    object: 'list',
    data: rows.map(runJson),
    continuationToken: null,
  })
})

githubActionsSync.get('/api/organizations/:orgId/github-actions-sync/:id', async (c) => {
  const { db } = await requireSyncAdmin(c)
  const row = await loadTarget(db, org(c), c.req.param('id'))
  return c.json(targetJson(row))
})

githubActionsSync.put('/api/organizations/:orgId/github-actions-sync/:id', async (c) => {
  const body = await parseBody(c, updateTargetSchema)
  const { db } = await requireSyncAdmin(c)
  requireDataEncryptionKey(c.env)
  const row = await loadTarget(db, org(c), c.req.param('id'))
  const cfg = validateTargetConfig(body)
  const now = Date.now()

  const retargeted = isGithubTargetRetargeted(row, cfg)
  const givenGithub = body.credentials?.githubToken?.trim()
  const givenSm = body.credentials?.smAccessToken?.trim()

  const needsStoredGithub = !givenGithub && !retargeted
  const needsStoredSm = !givenSm

  // Only unseal existing credentials when the caller relies on them; supplying replacement
  // credentials repairs a target even if the previously sealed blob is unreadable.
  let stored: TargetCredentials | null = null
  if (needsStoredGithub || needsStoredSm) {
    try {
      stored = await openTargetCredentials(c.env, row)
    } catch (err) {
      if (err instanceof ApiError) throw err
      const missingFields: Record<string, string[]> = {}
      if (needsStoredGithub) {
        missingFields['credentials.githubToken'] = [
          'Stored credentials could not be decrypted; supply a replacement GitHub token.',
        ]
      }
      if (needsStoredSm) {
        missingFields['credentials.smAccessToken'] = [
          'Stored credentials could not be decrypted; supply a replacement Secrets Manager access token.',
        ]
      }
      throw new ApiError(
        400,
        'Stored credentials could not be decrypted. Provide replacement credentials to repair this target.',
        missingFields,
      )
    }
  }

  // Changing apiBaseUrl, scope, owner or repo drops the stored GitHub token so it cannot be
  // reused against a different destination.
  const merged = validateCredentials({
    githubToken: givenGithub || (retargeted ? '' : stored?.githubToken),
    smAccessToken: givenSm || stored?.smAccessToken,
  })

  if (givenSm) {
    await assertValidSmToken(db, org(c), merged.smAccessToken, now)
  }

  const sealed = await sealTargetCredentials(c.env, row.uuid, merged)
  const scheduledNext = cfg.enabled && cfg.scheduleCron ? nextRun(cfg.scheduleCron, now) : null
  const nextSelectedJson = cfg.defaultSelectedRepositoryIds
    ? JSON.stringify(cfg.defaultSelectedRepositoryIds)
    : null
  const nextMappingsJson = JSON.stringify(cfg.mappings)
  const changedFields = diffTargetFields(
    row,
    cfg,
    nextSelectedJson,
    nextMappingsJson,
    Boolean(givenGithub),
    Boolean(givenSm),
  )
  const resetLastSynced = changedFields.some((f) => SYNC_AFFECTING_FIELDS.has(f))

  await runBatch(db, [
    db
      .update(schema.ghActionsSyncTargets)
      .set({
        name: cfg.name,
        enabled: cfg.enabled,
        scope: cfg.scope,
        owner: cfg.owner,
        repo: cfg.repo,
        apiBaseUrl: cfg.apiBaseUrl,
        defaultVisibility: cfg.defaultVisibility,
        defaultSelectedRepositoryIds: nextSelectedJson,
        mappings: nextMappingsJson,
        sealedCredentials: sealed,
        scheduleCron: cfg.scheduleCron,
        syncOnChange: cfg.syncOnChange,
        allowAppNamespaceSync: cfg.allowAppNamespaceSync,
        nextRunAt: scheduledNext,
        ...(resetLastSynced ? { lastSyncedRevision: null } : {}),
        configRevision: sql`${schema.ghActionsSyncTargets.configRevision} + 1`,
        failureCount: 0,
        lastError: null,
        updatedAt: now,
      })
      .where(eq(schema.ghActionsSyncTargets.uuid, row.uuid)),
    configAuditStatement(
      db,
      org(c),
      row.uuid,
      'config_updated',
      c.var.user.uuid,
      now,
      destinationAudit(cfg),
      changedFields,
    ),
    pruneTargetRunsStatement(db, row.uuid),
  ] as never)

  return c.json(targetJson(await loadTarget(db, org(c), row.uuid)))
})

githubActionsSync.delete('/api/organizations/:orgId/github-actions-sync/:id', async (c) => {
  const { db } = await requireSyncAdmin(c)
  const row = await loadTarget(db, org(c), c.req.param('id'))
  const now = Date.now()
  await runBatch(db, [
    db.delete(schema.ghActionsSyncTargets).where(eq(schema.ghActionsSyncTargets.uuid, row.uuid)),
    configAuditStatement(
      db,
      org(c),
      row.uuid,
      'config_deleted',
      c.var.user.uuid,
      now,
      destinationAudit(row),
      null,
    ),
  ] as never)
  return c.body(null, 200)
})

githubActionsSync.post('/api/organizations/:orgId/github-actions-sync/:id/sync', async (c) => {
  const { db } = await requireSyncAdmin(c)
  requireDataEncryptionKey(c.env)
  if (await overLimit(c, 'gh-actions-sync', `${c.var.user.uuid}:${org(c)}`)) {
    return tooManyRequests(c)
  }
  const row = await loadTarget(db, org(c), c.req.param('id'))
  const run = await executeTargetSync(c.env, row, 'manual', c.var.user.uuid, {
    conflictOnLease: true,
  })
  if (!run) throw new ApiError(409, 'A sync is already running for this target.')
  return c.json(runJson(run))
})

githubActionsSync.get('/api/organizations/:orgId/github-actions-sync/:id/runs', async (c) => {
  const { db } = await requireSyncAdmin(c)
  const row = await loadTarget(db, org(c), c.req.param('id'))
  const limit = parseLimit(c.req.query('limit'))
  const rows = await db
    .select()
    .from(schema.ghActionsSyncRuns)
    .where(
      and(
        eq(schema.ghActionsSyncRuns.organizationUuid, org(c)),
        eq(schema.ghActionsSyncRuns.targetUuid, row.uuid),
      ),
    )
    .orderBy(desc(schema.ghActionsSyncRuns.startedAt), desc(schema.ghActionsSyncRuns.uuid))
    .limit(limit)
  return c.json({
    object: 'list',
    data: rows.map(runJson),
    continuationToken: null,
  })
})
