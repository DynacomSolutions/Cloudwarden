// Project-scoped secret namespace routes (mo-955iys).
// Handles bootstrap grant creation (with re-bootstrap after revocation), real org namespace
// creation/rotation, incremental sharedReadOnlyRefs additions, listing, generation bumps,
// instant revocation (marking active leases revoked atomically), short-lived standing lease
// issuance with cryptographically verified broker provenance, and non-forgeable audit logs.
import { and, desc, eq, inArray, isNull, ne } from 'drizzle-orm'
import type { Context } from 'hono'
import { Hono } from 'hono'
import { z } from 'zod'
import { createDb, type Db, schema } from '../db'
import type { Env } from '../env'
import { ApiError } from '../errors'
import { batch } from '../orgs/util'
import {
  actorOf,
  bumpSecretsRevision,
  forbidden,
  loadContext,
  notFound,
  requireUser,
} from '../sm/access'
import { isUuid, requireSmAuth } from '../sm/auth'
import { list } from '../sm/data'
import {
  actorIdOf,
  actorUuidOf,
  addSharedRefsSchema,
  auditLogJson,
  bumpGenerationSql,
  evaluateNamespaceAccess,
  leaseRequestSchema,
  loadSharedRefs,
  type NamespaceRow,
  namespaceAuditStatement,
  namespaceJson,
  orgNamespaceCreateSchema,
  orgOfSlug,
  projectSecretNamespaceSchema,
  REVOCATION_REASON_RE,
  verifyBrokerProvenanceToken,
} from '../sm/project-namespace'
import { parseBody } from '../validation'

export const projectNamespaces = new Hono<Env>()

type Ctx = Context<Env>

const BASE = '/api/organizations/:orgId/project-namespaces'
projectNamespaces.use(BASE, requireSmAuth)
projectNamespaces.use(`${BASE}/*`, requireSmAuth)

// Always read/write project namespace grants and leases on the primary so revocation and
// generation bumps take effect immediately with zero replica lag.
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

async function assertProjectUnbound(
  db: Db,
  orgUuid: string,
  projectUuid: string,
  excludeNamespaceUuid?: string,
): Promise<void> {
  const conds = [
    eq(schema.smProjectNamespaces.organizationUuid, orgUuid),
    eq(schema.smProjectNamespaces.projectUuid, projectUuid),
  ]
  if (excludeNamespaceUuid) {
    conds.push(ne(schema.smProjectNamespaces.uuid, excludeNamespaceUuid))
  }
  const [bound] = await db
    .select({
      uuid: schema.smProjectNamespaces.uuid,
      namespace: schema.smProjectNamespaces.namespace,
      kind: schema.smProjectNamespaces.kind,
      status: schema.smProjectNamespaces.status,
    })
    .from(schema.smProjectNamespaces)
    .where(and(...conds))
    .limit(1)
  if (bound) {
    throw new ApiError(
      409,
      `Project is already bound to namespace ${bound.namespace} (${bound.kind}, ${bound.status}).`,
    )
  }
}

function isProjectUniqueError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err)
  return (
    msg.includes('sm_project_namespaces_project_unique') ||
    msg.includes('sm_project_namespaces.project_uuid')
  )
}

async function verifyOrgRefsExist(
  db: Db,
  orgUuid: string,
  expectedOrgSlug: string,
  refs: readonly string[],
): Promise<Map<string, NamespaceRow>> {
  const found = new Map<string, NamespaceRow>()
  if (refs.length === 0) return found
  for (const ref of refs) {
    if (orgOfSlug(ref.slice(4)) !== expectedOrgSlug) {
      throw new ApiError(400, `Cross-org shared ref is not allowed: ${ref}.`)
    }
  }
  const rows = await db
    .select()
    .from(schema.smProjectNamespaces)
    .where(
      and(
        eq(schema.smProjectNamespaces.organizationUuid, orgUuid),
        eq(schema.smProjectNamespaces.kind, 'org'),
        eq(schema.smProjectNamespaces.status, 'active'),
        inArray(schema.smProjectNamespaces.namespace, [...refs]),
      ),
    )
  for (const r of rows) found.set(r.namespace, r)
  const missing = refs.filter((r) => !found.has(r))
  if (missing.length > 0) {
    throw new ApiError(400, `Shared org namespace not found or revoked: ${missing.join(', ')}.`)
  }
  return found
}

const revokeSchema = z
  .object({
    reason: z.string().trim().regex(REVOCATION_REASON_RE, 'Invalid revocation reason.').nullish(),
  })
  .strict()
  .nullish()

const ADMIN_THREAD_ID = 'thread-admin'
const UNVERIFIED_PRINCIPAL = 'user:unverified'
const UNVERIFIED_THREAD_ID = 'thread-unverified'

// ----- Org namespaces (B6): admin-only create & rotate -----

projectNamespaces.post(`${BASE}/org`, async (c) => {
  const db = db_(c)
  const ctx = await requireAdmin(c, db)
  const body = await parseBody(c, orgNamespaceCreateSchema)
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
    .select()
    .from(schema.smProjectNamespaces)
    .where(
      and(
        eq(schema.smProjectNamespaces.organizationUuid, ctx.orgUuid),
        eq(schema.smProjectNamespaces.namespace, body.namespace),
      ),
    )
    .limit(1)
  if (existing && existing.status === 'active') {
    throw new ApiError(409, `Org namespace ${body.namespace} already exists in this organisation.`)
  }

  const now = Date.now()
  const actorId = actorIdOf(ctx)
  const slug = body.namespace.slice(4)

  if (existing && existing.status === 'revoked') {
    // F1: A revoked namespace may only be reactivated on its original projectUuid.
    if (projectUuid !== null && projectUuid !== existing.projectUuid) {
      throw new ApiError(
        409,
        'A revoked org namespace can only be reactivated on its original project.',
      )
    }
    const targetProjectUuid = existing.projectUuid
    if (targetProjectUuid) {
      await assertProjectUnbound(db, ctx.orgUuid, targetProjectUuid, existing.uuid)
    }
    // Allow re-activating a revoked org namespace with incremented generation (M6).
    const nextGeneration = existing.grantGeneration + 1
    try {
      await batch(db, [
        db
          .update(schema.smProjectNamespaces)
          .set({
            projectUuid: targetProjectUuid,
            custodyMode: body.custodyMode ?? existing.custodyMode,
            status: 'active',
            grantGeneration: bumpGenerationSql(),
            bootstrapApprovalId: body.bootstrapApprovalId,
            revokedAt: null,
            revokedByUserUuid: null,
            revocationReason: null,
            updatedAt: now,
          })
          .where(eq(schema.smProjectNamespaces.uuid, existing.uuid)),
        bumpSecretsRevision(db, ctx.orgUuid, now),
        namespaceAuditStatement(db, {
          organizationUuid: ctx.orgUuid,
          namespaceUuid: existing.uuid,
          namespace: existing.namespace,
          repository: existing.repository,
          action: 'grant_created',
          operation: 'admin',
          actorId,
          principal: actorId,
          threadId: ADMIN_THREAD_ID,
          grantGeneration: nextGeneration,
          bootstrapApprovalId: body.bootstrapApprovalId,
          outcome: 'allowed',
          reason: 'org_namespace_recreated',
          timestamp: now,
        }),
      ])
    } catch (err) {
      if (isProjectUniqueError(err)) {
        throw new ApiError(409, 'Project is already bound to another namespace.')
      }
      throw err
    }
    const updated = await findNamespace(db, ctx.orgUuid, existing.uuid)
    return c.json(namespaceJson(updated, []), 201)
  }

  if (projectUuid) {
    await assertProjectUnbound(db, ctx.orgUuid, projectUuid)
  }

  const uuid = crypto.randomUUID()
  const row: NamespaceRow = {
    uuid,
    organizationUuid: ctx.orgUuid,
    projectUuid,
    namespace: body.namespace,
    kind: 'org',
    repository: slug,
    accessPolicy: 'bootstrap_once_standing_project_access',
    orchestratorProject: slug,
    inheritToDelegatedWorkers: false,
    maxDelegationDepth: 0,
    grantGeneration: 1,
    bootstrapApprovalId: body.bootstrapApprovalId,
    status: 'active',
    custodyMode: body.custodyMode ?? 'short_lived_lease',
    revokedAt: null,
    revokedByUserUuid: null,
    revocationReason: null,
    createdAt: now,
    updatedAt: now,
  }

  try {
    await batch(db, [
      db.insert(schema.smProjectNamespaces).values(row),
      bumpSecretsRevision(db, ctx.orgUuid, now),
      namespaceAuditStatement(db, {
        organizationUuid: ctx.orgUuid,
        namespaceUuid: uuid,
        namespace: row.namespace,
        repository: row.repository,
        action: 'grant_created',
        operation: 'admin',
        actorId,
        principal: actorId,
        threadId: ADMIN_THREAD_ID,
        grantGeneration: 1,
        bootstrapApprovalId: body.bootstrapApprovalId,
        outcome: 'allowed',
        reason: 'org_namespace_created',
        timestamp: now,
      }),
    ])
  } catch (err) {
    if (isProjectUniqueError(err)) {
      throw new ApiError(409, 'Project is already bound to another namespace.')
    }
    throw err
  }

  return c.json(namespaceJson(row, []), 201)
})

// ----- App namespaces: bootstrap, re-bootstrap after revoke (M6), list, detail -----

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

  // Require real, active, same-org `org:` namespaces for every sharedReadOnlyRef (B6).
  await verifyOrgRefsExist(db, ctx.orgUuid, orgOfSlug(body.repository), body.sharedReadOnlyRefs)

  const [existing] = await db
    .select()
    .from(schema.smProjectNamespaces)
    .where(
      and(
        eq(schema.smProjectNamespaces.organizationUuid, ctx.orgUuid),
        eq(schema.smProjectNamespaces.namespace, body.namespace),
      ),
    )
    .limit(1)

  if (existing && existing.status === 'active') {
    throw new ApiError(409, `Namespace ${body.namespace} already exists in this organisation.`)
  }

  const now = Date.now()
  const actorId = actorIdOf(ctx)

  // M6: Allow re-bootstrapping a previously revoked namespace with a strictly higher generation.
  if (existing && existing.status === 'revoked') {
    // F1: A revoked namespace may only be reactivated on its original projectUuid.
    if (projectUuid !== null && projectUuid !== existing.projectUuid) {
      throw new ApiError(
        409,
        'A revoked app namespace can only be reactivated on its original project.',
      )
    }
    const targetProjectUuid = existing.projectUuid
    if (targetProjectUuid) {
      await assertProjectUnbound(db, ctx.orgUuid, targetProjectUuid, existing.uuid)
    }
    const nextGeneration = existing.grantGeneration + 1
    try {
      await batch(db, [
        db
          .update(schema.smProjectNamespaces)
          .set({
            projectUuid: targetProjectUuid,
            accessPolicy: body.accessPolicy,
            orchestratorProject: body.allowedPrincipals.orchestratorProject,
            inheritToDelegatedWorkers: body.allowedPrincipals.inheritToDelegatedWorkers,
            maxDelegationDepth: body.allowedPrincipals.maxDelegationDepth,
            grantGeneration: bumpGenerationSql(),
            bootstrapApprovalId: body.bootstrapApprovalId,
            custodyMode: body.custodyMode ?? existing.custodyMode,
            status: 'active',
            revokedAt: null,
            revokedByUserUuid: null,
            revocationReason: null,
            updatedAt: now,
          })
          .where(eq(schema.smProjectNamespaces.uuid, existing.uuid)),
        db
          .delete(schema.smNamespaceSharedRefs)
          .where(eq(schema.smNamespaceSharedRefs.namespaceUuid, existing.uuid)),
        ...body.sharedReadOnlyRefs.map((sharedRef) =>
          db.insert(schema.smNamespaceSharedRefs).values({
            namespaceUuid: existing.uuid,
            sharedRef,
            accessMode: 'read_only',
            createdAt: now,
          }),
        ),
        bumpSecretsRevision(db, ctx.orgUuid, now),
        namespaceAuditStatement(db, {
          organizationUuid: ctx.orgUuid,
          namespaceUuid: existing.uuid,
          namespace: existing.namespace,
          repository: existing.repository,
          action: 'grant_created',
          operation: 'admin',
          actorId,
          principal: actorId,
          threadId: ADMIN_THREAD_ID,
          grantGeneration: nextGeneration,
          bootstrapApprovalId: body.bootstrapApprovalId,
          outcome: 'allowed',
          reason: 'bootstrap_grant_recreated',
          timestamp: now,
        }),
      ])
    } catch (err) {
      if (isProjectUniqueError(err)) {
        throw new ApiError(409, 'Project is already bound to another namespace.')
      }
      throw err
    }
    const updated = await findNamespace(db, ctx.orgUuid, existing.uuid)
    return c.json(namespaceJson(updated, await loadSharedRefs(db, updated.uuid)), 201)
  }

  if (projectUuid) {
    await assertProjectUnbound(db, ctx.orgUuid, projectUuid)
  }

  const uuid = crypto.randomUUID()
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
    custodyMode: body.custodyMode ?? 'short_lived_lease',
    revokedAt: null,
    revokedByUserUuid: null,
    revocationReason: null,
    createdAt: now,
    updatedAt: now,
  }

  try {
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
      bumpSecretsRevision(db, ctx.orgUuid, now),
      namespaceAuditStatement(db, {
        organizationUuid: ctx.orgUuid,
        namespaceUuid: uuid,
        namespace: row.namespace,
        repository: row.repository,
        action: 'grant_created',
        operation: 'admin',
        actorId,
        principal: actorId,
        threadId: ADMIN_THREAD_ID,
        grantGeneration: row.grantGeneration,
        bootstrapApprovalId: body.bootstrapApprovalId,
        outcome: 'allowed',
        reason: 'bootstrap_grant_created',
        timestamp: now,
      }),
    ])
  } catch (err) {
    if (isProjectUniqueError(err)) {
      throw new ApiError(409, 'Project is already bound to another namespace.')
    }
    throw err
  }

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

// M6: Add new sharedReadOnlyRefs incrementally (e.g., adding platform signing certs later).
projectNamespaces.post(`${BASE}/:nsId/shared-refs`, async (c) => {
  const db = db_(c)
  const ctx = await requireAdmin(c, db)
  const row = await findNamespace(db, ctx.orgUuid, uuidParam(c, 'nsId'))
  if (row.kind !== 'app') {
    throw new ApiError(400, 'Shared read-only refs can only be bound to app namespaces.')
  }
  const body = await parseBody(c, addSharedRefsSchema)
  await verifyOrgRefsExist(db, ctx.orgUuid, orgOfSlug(row.repository), body.sharedReadOnlyRefs)

  const existing = new Set(await loadSharedRefs(db, row.uuid))
  const toAdd = [...new Set(body.sharedReadOnlyRefs)].filter((ref) => !existing.has(ref))
  const now = Date.now()
  const actorId = actorIdOf(ctx)

  if (toAdd.length > 0) {
    await batch(db, [
      ...toAdd.map((sharedRef) =>
        db.insert(schema.smNamespaceSharedRefs).values({
          namespaceUuid: row.uuid,
          sharedRef,
          accessMode: 'read_only',
          createdAt: now,
        }),
      ),
      db
        .update(schema.smProjectNamespaces)
        .set({ updatedAt: now })
        .where(eq(schema.smProjectNamespaces.uuid, row.uuid)),
      bumpSecretsRevision(db, ctx.orgUuid, now),
      namespaceAuditStatement(db, {
        organizationUuid: ctx.orgUuid,
        namespaceUuid: row.uuid,
        namespace: row.namespace,
        repository: row.repository,
        action: 'shared_refs_added',
        operation: 'admin',
        actorId,
        principal: actorId,
        threadId: ADMIN_THREAD_ID,
        grantGeneration: row.grantGeneration,
        outcome: 'allowed',
        reason: 'shared_refs_added',
        timestamp: now,
      }),
    ])
  }

  const updated = await findNamespace(db, ctx.orgUuid, row.uuid)
  return c.json(namespaceJson(updated, await loadSharedRefs(db, updated.uuid)))
})

projectNamespaces.post(`${BASE}/:nsId/bump-generation`, async (c) => {
  const db = db_(c)
  const ctx = await requireAdmin(c, db)
  const row = await findNamespace(db, ctx.orgUuid, uuidParam(c, 'nsId'))
  const now = Date.now()
  const actorId = actorIdOf(ctx)
  const nextGeneration = row.grantGeneration + 1

  const revokeLeaseStmt =
    row.kind === 'org'
      ? db
          .update(schema.smNamespaceLeases)
          .set({ revokedAt: now })
          .where(
            and(
              eq(schema.smNamespaceLeases.sharedRefNamespaceUuid, row.uuid),
              isNull(schema.smNamespaceLeases.revokedAt),
            ),
          )
      : db
          .update(schema.smNamespaceLeases)
          .set({ revokedAt: now })
          .where(
            and(
              eq(schema.smNamespaceLeases.namespaceUuid, row.uuid),
              isNull(schema.smNamespaceLeases.revokedAt),
            ),
          )

  await batch(db, [
    db
      .update(schema.smProjectNamespaces)
      .set({
        grantGeneration: bumpGenerationSql(),
        updatedAt: now,
      })
      .where(eq(schema.smProjectNamespaces.uuid, row.uuid)),
    revokeLeaseStmt,
    bumpSecretsRevision(db, ctx.orgUuid, now),
    namespaceAuditStatement(db, {
      organizationUuid: ctx.orgUuid,
      namespaceUuid: row.uuid,
      namespace: row.namespace,
      repository: row.repository,
      action: 'generation_bumped',
      operation: 'admin',
      actorId,
      principal: actorId,
      threadId: ADMIN_THREAD_ID,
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
  const actorId = actorIdOf(ctx)
  const actorUuid = actorUuidOf(ctx)
  const nextGeneration = row.grantGeneration + 1

  const revokeLeaseStmt =
    row.kind === 'org'
      ? db
          .update(schema.smNamespaceLeases)
          .set({ revokedAt: now })
          .where(
            and(
              eq(schema.smNamespaceLeases.sharedRefNamespaceUuid, row.uuid),
              isNull(schema.smNamespaceLeases.revokedAt),
            ),
          )
      : db
          .update(schema.smNamespaceLeases)
          .set({ revokedAt: now })
          .where(
            and(
              eq(schema.smNamespaceLeases.namespaceUuid, row.uuid),
              isNull(schema.smNamespaceLeases.revokedAt),
            ),
          )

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
    revokeLeaseStmt,
    bumpSecretsRevision(db, ctx.orgUuid, now),
    namespaceAuditStatement(db, {
      organizationUuid: ctx.orgUuid,
      namespaceUuid: row.uuid,
      namespace: row.namespace,
      repository: row.repository,
      action: 'grant_revoked',
      operation: 'admin',
      actorId,
      principal: actorId,
      threadId: ADMIN_THREAD_ID,
      grantGeneration: nextGeneration,
      outcome: 'allowed',
      reason: 'revoked_by_admin',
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
  const now = Date.now()
  const actorId = actorIdOf(ctx)
  const actorUuid = actorUuidOf(ctx)

  // M1: Missing or malformed provenance MUST return 403 and write an audit row (never 400).
  const rawBody = await c.req.json().catch(() => null)
  const parsed = leaseRequestSchema.safeParse(rawBody)
  if (!parsed.success) {
    await batch(db, [
      namespaceAuditStatement(db, {
        organizationUuid: ctx.orgUuid,
        namespaceUuid: row.uuid,
        namespace: row.namespace,
        repository: row.repository,
        action: 'access_denied',
        operation: 'read',
        actorId,
        principal: UNVERIFIED_PRINCIPAL,
        threadId: UNVERIFIED_THREAD_ID,
        grantGeneration: row.grantGeneration,
        outcome: 'denied',
        reason: 'provenance_missing_or_malformed',
        timestamp: now,
      }),
    ])
    throw new ApiError(403, 'Caller provenance is missing or malformed.')
  }
  const body = parsed.data

  // B1 & B3: Cryptographically verify broker-signed provenance token.
  const verified = await verifyBrokerProvenanceToken(
    body.provenanceToken,
    c.env,
    { actorUuid, orgUuid: ctx.orgUuid },
    now,
  )
  if (!verified.ok) {
    await batch(db, [
      namespaceAuditStatement(db, {
        organizationUuid: ctx.orgUuid,
        namespaceUuid: row.uuid,
        namespace: row.namespace,
        repository: row.repository,
        action: 'access_denied',
        operation: body.operation,
        actorId,
        principal: UNVERIFIED_PRINCIPAL,
        threadId: UNVERIFIED_THREAD_ID,
        grantGeneration: row.grantGeneration,
        sharedRef: body.sharedRef ?? null,
        outcome: 'denied',
        reason: verified.reasonCode,
        timestamp: now,
      }),
    ])
    throw new ApiError(403, verified.message)
  }

  const prov = verified.provenance
  const sharedRefs = await loadSharedRefs(db, row.uuid)
  const decision = evaluateNamespaceAccess(
    row,
    sharedRefs,
    prov,
    body.operation,
    body.sharedRef,
    now,
  )

  if (!decision.allowed) {
    await batch(db, [
      namespaceAuditStatement(db, {
        organizationUuid: ctx.orgUuid,
        namespaceUuid: row.uuid,
        namespace: row.namespace,
        repository: row.repository,
        action: 'access_denied',
        operation: body.operation,
        actorId,
        principal: prov.principal,
        threadId: prov.threadId,
        parentThreadId: prov.parentThreadId,
        delegationDepth: prov.delegationDepth,
        grantGeneration: row.grantGeneration,
        sharedRef: body.sharedRef ?? null,
        targetAppId: prov.targetAppId,
        outcome: 'denied',
        reason: decision.reasonCode,
        timestamp: now,
      }),
    ])
    throw new ApiError(403, decision.reason)
  }

  // B6: Verify backing org namespace exists and is active when requesting a sharedRef lease.
  let orgNs: NamespaceRow | null = null
  if (body.sharedRef) {
    const [foundOrg] = await db
      .select()
      .from(schema.smProjectNamespaces)
      .where(
        and(
          eq(schema.smProjectNamespaces.organizationUuid, ctx.orgUuid),
          eq(schema.smProjectNamespaces.namespace, body.sharedRef),
          eq(schema.smProjectNamespaces.kind, 'org'),
          eq(schema.smProjectNamespaces.status, 'active'),
        ),
      )
      .limit(1)
    if (!foundOrg) {
      await batch(db, [
        namespaceAuditStatement(db, {
          organizationUuid: ctx.orgUuid,
          namespaceUuid: row.uuid,
          namespace: row.namespace,
          repository: row.repository,
          action: 'access_denied',
          operation: body.operation,
          actorId,
          principal: prov.principal,
          threadId: prov.threadId,
          parentThreadId: prov.parentThreadId,
          delegationDepth: prov.delegationDepth,
          grantGeneration: row.grantGeneration,
          sharedRef: body.sharedRef,
          targetAppId: prov.targetAppId,
          outcome: 'denied',
          reason: 'org_namespace_not_active',
          timestamp: now,
        }),
      ])
      throw new ApiError(403, 'Backing org namespace is missing or revoked.')
    }
    orgNs = foundOrg
  }

  // B4: Re-check grant status & generation atomically right before issuing to narrow TOCTOU.
  const [freshNs] = await db
    .select()
    .from(schema.smProjectNamespaces)
    .where(
      and(
        eq(schema.smProjectNamespaces.uuid, row.uuid),
        eq(schema.smProjectNamespaces.status, 'active'),
        eq(schema.smProjectNamespaces.grantGeneration, prov.grantGeneration),
      ),
    )
    .limit(1)
  if (!freshNs) {
    await batch(db, [
      namespaceAuditStatement(db, {
        organizationUuid: ctx.orgUuid,
        namespaceUuid: row.uuid,
        namespace: row.namespace,
        repository: row.repository,
        action: 'access_denied',
        operation: body.operation,
        actorId,
        principal: prov.principal,
        threadId: prov.threadId,
        parentThreadId: prov.parentThreadId,
        delegationDepth: prov.delegationDepth,
        grantGeneration: row.grantGeneration,
        sharedRef: body.sharedRef ?? null,
        targetAppId: prov.targetAppId,
        outcome: 'denied',
        reason: 'grant_changed_concurrently',
        timestamp: now,
      }),
    ])
    throw new ApiError(403, 'Namespace grant changed or was revoked.')
  }

  const leaseId = crypto.randomUUID()
  const expiresAt = Math.min(now + body.ttlSeconds * 1000, prov.expiresAt)

  await batch(db, [
    db.insert(schema.smNamespaceLeases).values({
      uuid: leaseId,
      organizationUuid: ctx.orgUuid,
      namespaceUuid: freshNs.uuid,
      sharedRefNamespaceUuid: orgNs?.uuid ?? null,
      sharedRef: body.sharedRef ?? null,
      targetAppId: prov.targetAppId,
      operation: body.operation,
      accessMode: decision.accessMode,
      actorUserUuid: ctx.actor.kind === 'user' ? ctx.actor.user.uuid : null,
      actorServiceAccountUuid: ctx.actor.kind === 'machine' ? ctx.actor.serviceAccountUuid : null,
      principal: prov.principal,
      threadId: prov.threadId,
      parentThreadId: prov.parentThreadId,
      delegationDepth: prov.delegationDepth,
      grantGeneration: freshNs.grantGeneration,
      orgGrantGeneration: orgNs?.grantGeneration ?? null,
      issuedAt: now,
      expiresAt,
      revokedAt: null,
    }),
    namespaceAuditStatement(db, {
      organizationUuid: ctx.orgUuid,
      namespaceUuid: freshNs.uuid,
      namespace: freshNs.namespace,
      repository: freshNs.repository,
      action: 'lease_issued',
      operation: body.operation,
      actorId,
      principal: prov.principal,
      threadId: prov.threadId,
      parentThreadId: prov.parentThreadId,
      delegationDepth: prov.delegationDepth,
      grantGeneration: freshNs.grantGeneration,
      sharedRef: body.sharedRef ?? null,
      targetAppId: prov.targetAppId,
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
      namespace: freshNs.namespace,
      targetNamespace: decision.targetNamespace,
      repository: freshNs.repository,
      operation: body.operation,
      accessMode: decision.accessMode,
      sharedRef: body.sharedRef ?? null,
      target_app_id: prov.targetAppId,
      actor_id: actorId,
      principal: prov.principal,
      thread_id: prov.threadId,
      parent_thread_id: prov.parentThreadId,
      delegation_depth: prov.delegationDepth,
      grant_generation: freshNs.grantGeneration,
      org_grant_generation: orgNs?.grantGeneration ?? null,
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
