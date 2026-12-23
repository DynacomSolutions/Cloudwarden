// Doppler inbound sync API for Secrets Manager (mo-fd4hu9).
// Confirmed organisation owners with Secrets Manager access configure sync pairs and credentials;
// owners and admins with Secrets Manager access inspect status, edit non-credential settings,
// trigger syncs and review conflict/divergence reports.
import { and, eq } from 'drizzle-orm'
import type { Context } from 'hono'
import { Hono } from 'hono'
import { z } from 'zod'
import { createDb, type Db, runBatch, schema } from '../db'
import type { Bindings, Env } from '../env'
import { ApiError } from '../errors'
import { isStandInUser } from '../federation/standin'
import { isAdminRole, requireMember } from '../orgs/access'
import { DopplerSyncEventType, Role } from '../orgs/constants'
import { eventStatement } from '../orgs/events'
import { assertDataEncryptionKey, MissingDataEncryptionKeyError } from '../orgs/sealed'
import { authOnce } from '../orgs/util'
import { overLimit, tooManyRequests } from '../ratelimit'
import { isUuid } from '../sm/auth'
import { list } from '../sm/data'
import {
  configJson,
  DopplerConfigDeletedError,
  type DopplerSealedSecrets,
  DopplerSyncBusyError,
  dopplerServiceTokenSchema,
  dopplerSlugSchema,
  listSyncItems,
  listSyncRuns,
  nextScheduledSync,
  openDopplerSecrets,
  organizationKeySchema,
  scheduleCronSchema,
  sealDopplerSecrets,
  syncDopplerConfig,
  verifyOrgKeyForProject,
} from '../sm/doppler'
import { parseOrgKey } from '../sm/encstring'
import { parseBody } from '../validation'

export const smDopplerSync = new Hono<Env>()

const BASE = '/api/organizations/:orgId/sm/doppler-syncs'
smDopplerSync.use(BASE, authOnce)
smDopplerSync.use(`${BASE}/*`, authOnce)

type Ctx = Context<Env>

const uuidParam = (c: Ctx, name: string) => {
  const v = c.req.param(name) ?? ''
  if (!isUuid(v)) throw new ApiError(404, 'Not found.')
  return v.toLowerCase()
}

/** Confirmed owners and admins with Secrets Manager access; outsiders get 404, others get 403. */
async function requireSmAdmin(c: Ctx) {
  if (isStandInUser(c.var.user)) {
    throw new ApiError(403, 'You do not have permission to do this.')
  }
  const orgUuid = uuidParam(c, 'orgId')
  const primaryDb = createDb(c.env.DB_PRIMARY ?? c.env.DB)
  const member = await requireMember(primaryDb, c.var.user.uuid, orgUuid)
  if (!isAdminRole(member) || !member.accessSecretsManager) {
    throw new ApiError(
      403,
      'Only owners and admins with Secrets Manager access can manage Doppler sync.',
    )
  }
  return { orgUuid, member }
}

/** Confirmed organisation owners with Secrets Manager access (required for credential setup). */
async function requireSmOwner(c: Ctx) {
  const ctx = await requireSmAdmin(c)
  if (ctx.member.atype !== Role.Owner) {
    throw new ApiError(
      403,
      'Only organisation owners with Secrets Manager access can configure Doppler sync credentials.',
    )
  }
  return ctx
}

function requireDek(env: Bindings) {
  try {
    assertDataEncryptionKey(env)
  } catch (err) {
    if (err instanceof MissingDataEncryptionKeyError) {
      throw new ApiError(
        503,
        'Doppler sync requires DATA_ENCRYPTION_KEY (at least 32 characters) to be configured.',
      )
    }
    throw err
  }
}

async function assertProjectInOrg(
  db: Db,
  orgUuid: string,
  projectId: string,
): Promise<{ uuid: string; name: string }> {
  if (!isUuid(projectId)) {
    throw new ApiError(400, 'The request is invalid.', { projectId: ['Invalid project id.'] })
  }
  const uuid = projectId.toLowerCase()
  const [project] = await db
    .select({ uuid: schema.smProjects.uuid, name: schema.smProjects.name })
    .from(schema.smProjects)
    .where(and(eq(schema.smProjects.uuid, uuid), eq(schema.smProjects.organizationUuid, orgUuid)))
    .limit(1)
  if (!project) throw new ApiError(404, 'Project not found.')
  return project
}

async function assertValidOrgKeyForProject(projectNameEnc: string, orgKeyB64: string) {
  const orgKey = parseOrgKey(orgKeyB64)
  if (!orgKey || !(await verifyOrgKeyForProject(projectNameEnc, orgKey))) {
    throw new ApiError(400, 'The request is invalid.', {
      organizationKey: ['Organisation key does not match the target project.'],
    })
  }
}

async function loadConfig(db: Db, orgUuid: string, id: string) {
  const [row] = await db
    .select()
    .from(schema.smDopplerSyncConfigs)
    .where(
      and(
        eq(schema.smDopplerSyncConfigs.uuid, id),
        eq(schema.smDopplerSyncConfigs.organizationUuid, orgUuid),
      ),
    )
    .limit(1)
  if (!row) throw new ApiError(404, 'Doppler sync configuration not found.')
  return row
}

const optionalTrimmed = (schema_: z.ZodType<string>) =>
  z.preprocess((v) => (v === '' || v === null || v === undefined ? null : v), schema_.nullable())

/** Preserves `undefined` for omitted fields on PUT, while mapping explicit `null` or `""` to `null`. */
const nullableTrimmed = (schema_: z.ZodType<string>) =>
  z.preprocess(
    (v) => (v === undefined ? undefined : v === '' || v === null ? null : v),
    schema_.nullable().optional(),
  )

const createSchema = z.object({
  name: z.string().trim().min(1).max(100),
  projectId: z.string().trim().min(1),
  dopplerProject: dopplerSlugSchema,
  dopplerConfig: dopplerSlugSchema,
  serviceToken: dopplerServiceTokenSchema,
  organizationKey: organizationKeySchema,
  keyAllowlist: z.array(z.string().trim().min(1).max(256)).max(500).nullish(),
  keyPrefix: optionalTrimmed(z.string().trim().min(1).max(128)).optional(),
  includeDopplerMeta: z.boolean().nullish(),
  enabled: z.boolean().nullish(),
  scheduleCron: optionalTrimmed(scheduleCronSchema).optional(),
})

const updateSchema = z.object({
  name: z.string().trim().min(1).max(100),
  projectId: z.string().trim().min(1).optional(),
  dopplerProject: dopplerSlugSchema,
  dopplerConfig: dopplerSlugSchema,
  serviceToken: nullableTrimmed(dopplerServiceTokenSchema),
  organizationKey: nullableTrimmed(organizationKeySchema),
  keyAllowlist: z.array(z.string().trim().min(1).max(256)).max(500).nullable().optional(),
  keyPrefix: nullableTrimmed(z.string().trim().min(1).max(128)),
  includeDopplerMeta: z.boolean().nullable().optional(),
  enabled: z.boolean().nullable().optional(),
  scheduleCron: nullableTrimmed(scheduleCronSchema),
})

const triggerSchema = z.object({
  forceOverwriteKeys: z.array(z.string().trim().min(1).max(256)).max(500).nullish(),
  forceOverwriteAll: z.boolean().nullish(),
})

function normalizeAllowlist(items: string[] | null | undefined): string | null {
  if (!items || items.length === 0) return null
  return JSON.stringify([...new Set(items)].sort())
}

function isUniqueConflict(err: unknown): boolean {
  for (let e: unknown = err, depth = 0; e && depth < 5; depth++) {
    const text = e instanceof Error ? e.message : String(e)
    if (/sm_doppler_sync_configs_unique|UNIQUE constraint failed/i.test(text)) return true
    e = e instanceof Error ? e.cause : undefined
  }
  return false
}

smDopplerSync.get(BASE, async (c) => {
  const { orgUuid } = await requireSmAdmin(c)
  const db = createDb(c.env.DB)
  const rows = await db
    .select()
    .from(schema.smDopplerSyncConfigs)
    .where(eq(schema.smDopplerSyncConfigs.organizationUuid, orgUuid))
    .orderBy(schema.smDopplerSyncConfigs.name)
  return c.json(list(rows.map(configJson)))
})

smDopplerSync.post(BASE, async (c) => {
  const { orgUuid, member } = await requireSmOwner(c)
  requireDek(c.env)
  const body = await parseBody(c, createSchema)
  const db = createDb(c.env.DB)
  const project = await assertProjectInOrg(db, orgUuid, body.projectId)
  await assertValidOrgKeyForProject(project.name, body.organizationKey)

  const uuid = crypto.randomUUID()
  const now = Date.now()
  const enabled = body.enabled !== false
  const scheduleCron = body.scheduleCron ?? null
  const nextSyncAt = nextScheduledSync(enabled, scheduleCron, now)
  const sealedSecrets = await sealDopplerSecrets(c.env, uuid, {
    serviceToken: body.serviceToken,
    organizationKey: body.organizationKey,
  })

  try {
    await runBatch(db, [
      db.insert(schema.smDopplerSyncConfigs).values({
        uuid,
        organizationUuid: orgUuid,
        projectUuid: project.uuid,
        name: body.name,
        dopplerProject: body.dopplerProject,
        dopplerConfig: body.dopplerConfig,
        sealedSecrets,
        keyAllowlist: normalizeAllowlist(body.keyAllowlist),
        keyPrefix: body.keyPrefix ?? null,
        includeDopplerMeta: body.includeDopplerMeta === true,
        enabled,
        scheduleCron,
        nextSyncAt,
        createdAt: now,
        updatedAt: now,
      }),
      eventStatement(db, c, {
        type: DopplerSyncEventType.ConfigCreated,
        organizationUuid: orgUuid,
        projectUuid: project.uuid,
        organizationUserUuid: member.uuid,
        date: now,
      }),
    ])
  } catch (err) {
    if (isUniqueConflict(err)) {
      throw new ApiError(
        409,
        'A Doppler sync configuration for this project and Doppler config already exists.',
      )
    }
    throw err
  }
  return c.json(configJson(await loadConfig(db, orgUuid, uuid)))
})

smDopplerSync.get(`${BASE}/:id`, async (c) => {
  const { orgUuid } = await requireSmAdmin(c)
  const db = createDb(c.env.DB)
  const row = await loadConfig(db, orgUuid, uuidParam(c, 'id'))
  return c.json(configJson(row))
})

smDopplerSync.put(`${BASE}/:id`, async (c) => {
  const { orgUuid, member } = await requireSmAdmin(c)
  requireDek(c.env)
  const body = await parseBody(c, updateSchema)
  const db = createDb(c.env.DB)
  const row = await loadConfig(db, orgUuid, uuidParam(c, 'id'))

  const targetProject = await assertProjectInOrg(db, orgUuid, body.projectId ?? row.projectUuid)
  const retargeted =
    body.dopplerProject !== row.dopplerProject || body.dopplerConfig !== row.dopplerConfig
  const credentialsReplaced = body.serviceToken != null || body.organizationKey != null

  if ((credentialsReplaced || retargeted) && member.atype !== Role.Owner) {
    throw new ApiError(
      403,
      'Only organisation owners with Secrets Manager access can change Doppler sync credentials or target.',
    )
  }

  if (targetProject.uuid !== row.projectUuid) {
    const [tracked] = await db
      .select({ uuid: schema.smDopplerSyncItems.uuid })
      .from(schema.smDopplerSyncItems)
      .where(eq(schema.smDopplerSyncItems.syncConfigUuid, row.uuid))
      .limit(1)
    if (tracked) {
      throw new ApiError(409, 'Cannot change the target project after secrets have been synced.')
    }
  }

  if (retargeted && !body.serviceToken) {
    throw new ApiError(400, 'The request is invalid.', {
      serviceToken: [
        'Enter a Doppler service token again when changing the Doppler project or config.',
      ],
    })
  }

  const needsStoredServiceToken = !body.serviceToken
  const needsStoredOrgKey = !body.organizationKey
  let stored: (DopplerSealedSecrets & { stale: boolean }) | null = null
  if (needsStoredServiceToken || needsStoredOrgKey) {
    try {
      stored = await openDopplerSecrets(c.env, row.uuid, row.sealedSecrets)
    } catch (err) {
      if (err instanceof ApiError) throw err
      const missingFields: Record<string, string[]> = {}
      if (needsStoredServiceToken) {
        missingFields.serviceToken = [
          'Stored credentials could not be decrypted; supply a replacement Doppler service token.',
        ]
      }
      if (needsStoredOrgKey) {
        missingFields.organizationKey = [
          'Stored credentials could not be decrypted; supply a replacement organisation key.',
        ]
      }
      throw new ApiError(
        400,
        'Stored credentials could not be decrypted. Provide replacement credentials to repair this sync configuration.',
        missingFields,
      )
    }
  }
  const nextSecrets = {
    serviceToken: body.serviceToken ?? (stored?.serviceToken as string),
    organizationKey: body.organizationKey ?? (stored?.organizationKey as string),
  }
  await assertValidOrgKeyForProject(targetProject.name, nextSecrets.organizationKey)

  const now = Date.now()
  const enabled = body.enabled ?? row.enabled
  const scheduleCron = body.scheduleCron === undefined ? row.scheduleCron : body.scheduleCron
  const keyAllowlist =
    body.keyAllowlist === undefined ? row.keyAllowlist : normalizeAllowlist(body.keyAllowlist)
  const keyPrefix = body.keyPrefix === undefined ? row.keyPrefix : body.keyPrefix
  const includeDopplerMeta = body.includeDopplerMeta ?? row.includeDopplerMeta

  const scheduleChanged =
    enabled !== row.enabled ||
    scheduleCron !== row.scheduleCron ||
    retargeted ||
    credentialsReplaced
  const nextSyncAt =
    !enabled || !scheduleCron
      ? null
      : scheduleChanged || row.nextSyncAt === null
        ? nextScheduledSync(enabled, scheduleCron, now)
        : row.nextSyncAt

  const sealedSecrets =
    credentialsReplaced || stored?.stale
      ? await sealDopplerSecrets(c.env, row.uuid, nextSecrets)
      : row.sealedSecrets

  try {
    await runBatch(db, [
      db
        .update(schema.smDopplerSyncConfigs)
        .set({
          projectUuid: targetProject.uuid,
          name: body.name,
          dopplerProject: body.dopplerProject,
          dopplerConfig: body.dopplerConfig,
          sealedSecrets,
          keyAllowlist,
          keyPrefix,
          includeDopplerMeta,
          enabled,
          scheduleCron,
          nextSyncAt,
          failureCount: 0,
          lastSyncError: null,
          updatedAt: now,
        })
        .where(eq(schema.smDopplerSyncConfigs.uuid, row.uuid)),
      eventStatement(db, c, {
        type: DopplerSyncEventType.ConfigUpdated,
        organizationUuid: orgUuid,
        projectUuid: targetProject.uuid,
        organizationUserUuid: member.uuid,
        date: now,
      }),
    ])
  } catch (err) {
    if (isUniqueConflict(err)) {
      throw new ApiError(
        409,
        'A Doppler sync configuration for this project and Doppler config already exists.',
      )
    }
    throw err
  }
  return c.json(configJson(await loadConfig(db, orgUuid, row.uuid)))
})

smDopplerSync.delete(`${BASE}/:id`, async (c) => {
  const { orgUuid, member } = await requireSmAdmin(c)
  const db = createDb(c.env.DB)
  const row = await loadConfig(db, orgUuid, uuidParam(c, 'id'))
  const now = Date.now()
  await runBatch(db, [
    db.delete(schema.smDopplerSyncConfigs).where(eq(schema.smDopplerSyncConfigs.uuid, row.uuid)),
    eventStatement(db, c, {
      type: DopplerSyncEventType.ConfigDeleted,
      organizationUuid: orgUuid,
      projectUuid: row.projectUuid,
      organizationUserUuid: member.uuid,
      date: now,
    }),
  ])
  return c.body(null, 200)
})

smDopplerSync.post(`${BASE}/:id/sync`, async (c) => {
  const { orgUuid, member } = await requireSmAdmin(c)
  if (await overLimit(c, 'doppler-sync', `${c.var.user.uuid}:${orgUuid}`)) {
    return tooManyRequests(c)
  }
  const db = createDb(c.env.DB)
  const row = await loadConfig(db, orgUuid, uuidParam(c, 'id'))

  // Allow an empty body (default safe sync without force-overwrite) or an explicit JSON body.
  const text = await c.req.text()
  let parsed: z.infer<typeof triggerSchema> = {}
  if (text.trim().length > 0) {
    let raw: unknown
    try {
      raw = JSON.parse(text)
    } catch {
      throw new ApiError(400, 'Invalid JSON body')
    }
    const res = triggerSchema.safeParse(raw)
    if (!res.success) {
      const errors: Record<string, string[]> = {}
      for (const issue of res.error.issues) {
        const key = issue.path.join('.') || 'body'
        errors[key] = [...(errors[key] ?? []), issue.message]
      }
      throw new ApiError(400, 'The request is invalid.', errors)
    }
    parsed = res.data
  }

  try {
    const result = await syncDopplerConfig(c.env, row, {
      trigger: 'manual',
      triggeredByUserUuid: c.var.user.uuid,
      triggeredByMemberUuid: member.uuid,
      forceOverwriteKeys: parsed.forceOverwriteKeys ?? [],
      forceOverwriteAll: parsed.forceOverwriteAll === true,
    })
    return c.json(result)
  } catch (err) {
    if (err instanceof DopplerSyncBusyError) throw new ApiError(409, err.message)
    if (err instanceof DopplerConfigDeletedError) {
      throw new ApiError(404, 'Doppler sync configuration not found.')
    }
    throw err
  }
})

smDopplerSync.get(`${BASE}/:id/runs`, async (c) => {
  const { orgUuid } = await requireSmAdmin(c)
  const db = createDb(c.env.DB)
  const row = await loadConfig(db, orgUuid, uuidParam(c, 'id'))
  const rawLimit = Number.parseInt(c.req.query('limit') ?? '20', 10)
  const limit = Number.isFinite(rawLimit) ? rawLimit : 20
  return c.json(list(await listSyncRuns(db, row.uuid, limit)))
})

smDopplerSync.get(`${BASE}/:id/items`, async (c) => {
  const { orgUuid } = await requireSmAdmin(c)
  const db = createDb(c.env.DB)
  const row = await loadConfig(db, orgUuid, uuidParam(c, 'id'))
  return c.json(list(await listSyncItems(db, row.uuid)))
})
