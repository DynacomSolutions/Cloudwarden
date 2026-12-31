// Project-scoped secret namespace routes (mo-955iys).
// Handles bootstrap grant creation, listing, generation bumps, instant revocation,
// short-lived standing lease issuance with fail-closed provenance enforcement, and audit logs.
import { and, desc, eq } from 'drizzle-orm'
import type { Context } from 'hono'
import { Hono } from 'hono'
import { z } from 'zod'
import { createDb, type Db, schema } from '../db'
import type { Env } from '../env'
import { ApiError } from '../errors'
import { batch } from '../orgs/util'
import { actorOf, forbidden, loadContext, notFound, requireUser } from '../sm/access'
import { isUuid, requireSmAuth } from '../sm/auth'
import { list } from '../sm/data'
import {
  auditLogJson,
  bumpGenerationSql,
  evaluateNamespaceAccess,
  leaseRequestSchema,
  loadSharedRefs,
  type NamespaceRow,
  namespaceAuditStatement,
  namespaceJson,
  projectSecretNamespaceSchema,
} from '../sm/project-namespace'
import { parseBody } from '../validation'

export const projectNamespaces = new Hono<Env>()

type Ctx = Context<Env>

const BASE = '/api/organizations/:orgId/project-namespaces'
projectNamespaces.use(BASE, requireSmAuth)
projectNamespaces.use(`${BASE}/*`, requireSmAuth)

// Always read/write project namespace grants on the primary so revocation and generation bumps
// take effect immediately with zero replica lag.
const db_ = (c: Ctx) => createDb(c.env.DB_PRIMARY ?? c.env.DB)

const uuidParam = (c: Ctx, name: string) => {
  const v = c.req.param(name) ?? ''
  if (!isUuid(v)) throw notFound()
  return v.toLowerCase()
}

async function requireAdmin(c: Ctx, db: Db) {
  const orgUuid = uuidParam(c, 'orgId')
  const ctx = await loadContext(db, actorOf(c), orgUuid)
  requireUser(ctx)
  if (!ctx.admin) throw forbidden()
  return ctx
}

async function findNamespace(db: Db, orgUuid: string, nsUuid: string): Promise<NamespaceRow> {
  const [row] = await db
    .select()
    .from(schema.smProjectNamespaces)
    .where(
      and(
        eq(schema.smProjectNamespaces.uuid, nsUuid),
        eq(schema.smProjectNamespaces.organizationUuid, orgUuid),
      ),
    )
    .limit(1)
  if (!row) throw notFound('Project namespace')
  return row
}

const revokeSchema = z
  .object({
    reason: z.string().trim().max(500).nullish(),
  })
  .nullish()

projectNamespaces.post(BASE, async (c) => {
  const db = db_(c)
  const ctx = await requireAdmin(c, db)
  const body = await parseBody(c, projectSecretNamespaceSchema)
  const projectUuid = body.projectId ? body.projectId.toLowerCase() : null

  if (projectUuid) {
    const [proj] = await db
      .select({ uuid: schema.smProjects.uuid })
      .from(schema.smProjects)
      .where(
        and(
          eq(schema.smProjects.uuid, projectUuid),
          eq(schema.smProjects.organizationUuid, ctx.orgUuid),
        ),
      )
      .limit(1)
    if (!proj) throw notFound('Project')
  }

  const [existing] = await db
    .select({ uuid: schema.smProjectNamespaces.uuid })
    .from(schema.smProjectNamespaces)
    .where(
      and(
        eq(schema.smProjectNamespaces.organizationUuid, ctx.orgUuid),
        eq(schema.smProjectNamespaces.namespace, body.namespace),
      ),
    )
    .limit(1)
  if (existing) {
    throw new ApiError(409, `Namespace ${body.namespace} already exists in this organisation.`)
  }

  const now = Date.now()
  const uuid = crypto.randomUUID()
  const actorUuid = ctx.actor.kind === 'user' ? ctx.actor.user.uuid : 'machine'
  const row: NamespaceRow = {
    uuid,
    organizationUuid: ctx.orgUuid,
    projectUuid,
    namespace: body.namespace,
    kind: 'app',
    repository: body.repository,
    accessPolicy: body.accessPolicy,
    orchestratorProject: body.allowedPrincipals.orchestratorProject,
    inheritToDelegatedWorkers: body.allowedPrincipals.inheritToDelegatedWorkers,
    maxDelegationDepth: body.allowedPrincipals.maxDelegationDepth,
    grantGeneration: body.grantGeneration,
    bootstrapApprovalId: body.bootstrapApprovalId,
    status: 'active',
    revokedAt: null,
    revokedByUserUuid: null,
    revocationReason: null,
    createdAt: now,
    updatedAt: now,
  }

  await batch(db, [
    db.insert(schema.smProjectNamespaces).values(row),
    ...body.sharedReadOnlyRefs.map((sharedRef) =>
      db.insert(schema.smNamespaceSharedRefs).values({
        namespaceUuid: uuid,
        sharedRef,
        accessMode: 'read_only',
        createdAt: now,
      }),
    ),
    namespaceAuditStatement(db, {
      organizationUuid: ctx.orgUuid,
      namespaceUuid: uuid,
      namespace: row.namespace,
      repository: row.repository,
      action: 'grant_created',
      operation: 'admin',
      principal: actorUuid,
      threadId: body.bootstrapApprovalId,
      grantGeneration: row.grantGeneration,
      outcome: 'allowed',
      reason: 'bootstrap_grant_created',
      timestamp: now,
    }),
  ])

  return c.json(namespaceJson(row, body.sharedReadOnlyRefs), 201)
})

projectNamespaces.get(BASE, async (c) => {
  const db = db_(c)
  const ctx = await requireAdmin(c, db)
  const rows = await db
    .select()
    .from(schema.smProjectNamespaces)
    .where(eq(schema.smProjectNamespaces.organizationUuid, ctx.orgUuid))
    .orderBy(schema.smProjectNamespaces.namespace)
  const out = await Promise.all(
    rows.map(async (r) => namespaceJson(r, await loadSharedRefs(db, r.uuid))),
  )
  return c.json(list(out))
})

projectNamespaces.get(`${BASE}/:nsId`, async (c) => {
  const db = db_(c)
  const ctx = await requireAdmin(c, db)
  const row = await findNamespace(db, ctx.orgUuid, uuidParam(c, 'nsId'))
  return c.json(namespaceJson(row, await loadSharedRefs(db, row.uuid)))
})

projectNamespaces.post(`${BASE}/:nsId/bump-generation`, async (c) => {
  const db = db_(c)
  const ctx = await requireAdmin(c, db)
  const row = await findNamespace(db, ctx.orgUuid, uuidParam(c, 'nsId'))
  const now = Date.now()
  const actorUuid = ctx.actor.kind === 'user' ? ctx.actor.user.uuid : 'machine'
  const nextGeneration = row.grantGeneration + 1

  await batch(db, [
    db
      .update(schema.smProjectNamespaces)
      .set({
        grantGeneration: bumpGenerationSql(),
        updatedAt: now,
      })
      .where(eq(schema.smProjectNamespaces.uuid, row.uuid)),
    namespaceAuditStatement(db, {
      organizationUuid: ctx.orgUuid,
      namespaceUuid: row.uuid,
      namespace: row.namespace,
      repository: row.repository,
      action: 'generation_bumped',
      operation: 'admin',
      principal: actorUuid,
      threadId: 'admin',
      grantGeneration: nextGeneration,
      outcome: 'allowed',
      reason: 'generation_incremented',
      timestamp: now,
    }),
  ])

  const updated = await findNamespace(db, ctx.orgUuid, row.uuid)
  return c.json(namespaceJson(updated, await loadSharedRefs(db, updated.uuid)))
})

projectNamespaces.post(`${BASE}/:nsId/revoke`, async (c) => {
  const db = db_(c)
  const ctx = await requireAdmin(c, db)
  const row = await findNamespace(db, ctx.orgUuid, uuidParam(c, 'nsId'))
  const raw = await c.req.json().catch(() => null)
  const parsed = revokeSchema.safeParse(raw)
  if (!parsed.success) {
    throw new ApiError(400, 'The request is invalid.', { reason: ['Invalid revocation reason.'] })
  }
  const reason = parsed.data?.reason ?? null
  const now = Date.now()
  const actorUuid = ctx.actor.kind === 'user' ? ctx.actor.user.uuid : 'machine'
  const nextGeneration = row.grantGeneration + 1

  await batch(db, [
    db
      .update(schema.smProjectNamespaces)
      .set({
        status: 'revoked',
        grantGeneration: bumpGenerationSql(),
        revokedAt: now,
        revokedByUserUuid: actorUuid,
        revocationReason: reason,
        updatedAt: now,
      })
      .where(eq(schema.smProjectNamespaces.uuid, row.uuid)),
    namespaceAuditStatement(db, {
      organizationUuid: ctx.orgUuid,
      namespaceUuid: row.uuid,
      namespace: row.namespace,
      repository: row.repository,
      action: 'grant_revoked',
      operation: 'admin',
      principal: actorUuid,
      threadId: 'admin',
      grantGeneration: nextGeneration,
      outcome: 'allowed',
      reason: reason ?? 'revoked_by_admin',
      timestamp: now,
    }),
  ])

  const updated = await findNamespace(db, ctx.orgUuid, row.uuid)
  return c.json(namespaceJson(updated, await loadSharedRefs(db, updated.uuid)))
})

projectNamespaces.post(`${BASE}/:nsId/leases`, async (c) => {
  const db = db_(c)
  const orgUuid = uuidParam(c, 'orgId')
  const ctx = await loadContext(db, actorOf(c), orgUuid)
  const row = await findNamespace(db, ctx.orgUuid, uuidParam(c, 'nsId'))
  const body = await parseBody(c, leaseRequestSchema)
  const sharedRefs = await loadSharedRefs(db, row.uuid)
  const now = Date.now()

  const decision = evaluateNamespaceAccess(
    row,
    sharedRefs,
    body.provenance,
    body.operation,
    body.sharedRef,
    now,
  )

  const principal = body.provenance?.principal ?? 'unknown'
  const threadId = body.provenance?.threadId ?? 'missing'
  const parentThreadId = body.provenance?.parentThreadId ?? null
  const delegationDepth = body.provenance?.delegationDepth ?? 0

  if (!decision.allowed) {
    await batch(db, [
      namespaceAuditStatement(db, {
        organizationUuid: ctx.orgUuid,
        namespaceUuid: row.uuid,
        namespace: row.namespace,
        repository: row.repository,
        action: 'access_denied',
        operation: body.operation,
        principal,
        threadId,
        parentThreadId,
        delegationDepth,
        grantGeneration: row.grantGeneration,
        sharedRef: body.sharedRef ?? null,
        outcome: 'denied',
        reason: decision.reason,
        timestamp: now,
      }),
    ])
    throw new ApiError(403, decision.reason)
  }

  const leaseId = crypto.randomUUID()
  const expiresAt = now + body.ttlSeconds * 1000

  await batch(db, [
    namespaceAuditStatement(db, {
      organizationUuid: ctx.orgUuid,
      namespaceUuid: row.uuid,
      namespace: row.namespace,
      repository: row.repository,
      action: 'lease_issued',
      operation: body.operation,
      principal,
      threadId,
      parentThreadId,
      delegationDepth,
      grantGeneration: row.grantGeneration,
      sharedRef: body.sharedRef ?? null,
      outcome: 'allowed',
      reason: 'standing_project_access',
      leaseId,
      leaseExpiresAt: expiresAt,
      timestamp: now,
    }),
  ])

  return c.json(
    {
      object: 'namespaceLease',
      leaseId,
      namespace: row.namespace,
      targetNamespace: decision.targetNamespace,
      repository: row.repository,
      operation: body.operation,
      accessMode: decision.accessMode,
      sharedRef: body.sharedRef ?? null,
      principal,
      thread_id: threadId,
      parent_thread_id: parentThreadId,
      delegation_depth: delegationDepth,
      grant_generation: row.grantGeneration,
      issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(expiresAt).toISOString(),
    },
    201,
  )
})

projectNamespaces.get(`${BASE}/:nsId/audit`, async (c) => {
  const db = db_(c)
  const ctx = await requireAdmin(c, db)
  const row = await findNamespace(db, ctx.orgUuid, uuidParam(c, 'nsId'))
  const rows = await db
    .select()
    .from(schema.smNamespaceAuditLogs)
    .where(eq(schema.smNamespaceAuditLogs.namespaceUuid, row.uuid))
    .orderBy(desc(schema.smNamespaceAuditLogs.timestamp))
    .limit(200)
  return c.json(list(rows.map(auditLogJson)))
})
