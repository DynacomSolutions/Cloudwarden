// Admin API for outbound GitHub Actions secret and variable sync (mo-5pc8yw).
// Owners and admins with Secrets Manager access configure sync targets, trigger manual syncs,
// and inspect sync audit runs. Credentials are stored sealed and never returned.
import { and, desc, eq } from 'drizzle-orm'
import type { Context } from 'hono'
import { Hono } from 'hono'
import { createDb, type Db, runBatch, schema } from '../db'
import type { Env } from '../env'
import { ApiError } from '../errors'
import { isStandInUser } from '../federation/standin'
import {
  configAuditStatement,
  executeTargetSync,
  openTargetCredentials,
  parseMappings,
  parseSelectedRepoIds,
  type SyncItemOutcome,
  type SyncRunRow,
  type SyncTargetRow,
  sealTargetCredentials,
} from '../github-sync/engine'
import { SmDecryptError, verifySmAccessToken } from '../github-sync/sm-decrypt'
import {
  createTargetSchema,
  isApiBaseRetargeted,
  updateTargetSchema,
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
const iso = (ms: number | null) => (ms ? new Date(ms).toISOString() : null)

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
    error: row.error,
    startedDate: new Date(row.startedAt).toISOString(),
    finishedDate: new Date(row.finishedAt).toISOString(),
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
      nextRunAt: scheduledNext,
      leaseUntil: 0,
      createdAt: now,
      updatedAt: now,
    }),
    configAuditStatement(db, org(c), uuid, 'config_created', c.var.user.uuid, now),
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
  const row = await loadTarget(db, org(c), c.req.param('id'))
  const cfg = validateTargetConfig(body)
  const now = Date.now()

  const stored = await openTargetCredentials(c.env, row)
  const retargeted = isApiBaseRetargeted(row.apiBaseUrl, cfg.apiBaseUrl)
  const givenGithub = body.credentials?.githubToken?.trim()
  const givenSm = body.credentials?.smAccessToken?.trim()

  // Changing apiBaseUrl drops the stored GitHub token so it cannot be redirected to another host.
  const merged = validateCredentials({
    githubToken: givenGithub || (retargeted ? '' : stored.githubToken),
    smAccessToken: givenSm || stored.smAccessToken,
  })

  if (givenSm) {
    await assertValidSmToken(db, org(c), merged.smAccessToken, now)
  }

  const sealed = await sealTargetCredentials(c.env, row.uuid, merged)
  const scheduledNext = cfg.enabled && cfg.scheduleCron ? nextRun(cfg.scheduleCron, now) : null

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
        defaultSelectedRepositoryIds: cfg.defaultSelectedRepositoryIds
          ? JSON.stringify(cfg.defaultSelectedRepositoryIds)
          : null,
        mappings: JSON.stringify(cfg.mappings),
        sealedCredentials: sealed,
        scheduleCron: cfg.scheduleCron,
        syncOnChange: cfg.syncOnChange,
        nextRunAt: scheduledNext,
        failureCount: 0,
        lastError: null,
        updatedAt: now,
      })
      .where(eq(schema.ghActionsSyncTargets.uuid, row.uuid)),
    configAuditStatement(db, org(c), row.uuid, 'config_updated', c.var.user.uuid, now),
  ] as never)

  return c.json(targetJson(await loadTarget(db, org(c), row.uuid)))
})

githubActionsSync.delete('/api/organizations/:orgId/github-actions-sync/:id', async (c) => {
  const { db } = await requireSyncAdmin(c)
  const row = await loadTarget(db, org(c), c.req.param('id'))
  const now = Date.now()
  await runBatch(db, [
    db.delete(schema.ghActionsSyncTargets).where(eq(schema.ghActionsSyncTargets.uuid, row.uuid)),
    configAuditStatement(db, org(c), row.uuid, 'config_deleted', c.var.user.uuid, now),
  ] as never)
  return c.body(null, 200)
})

githubActionsSync.post('/api/organizations/:orgId/github-actions-sync/:id/sync', async (c) => {
  const { db } = await requireSyncAdmin(c)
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
