// Secrets Manager API (TASKS #220): projects, secrets, machine accounts, access tokens, access
// policies, counts and events. Paths and shapes are documented under the `secrets-manager` tag in
// docs/api/openapi.yaml; the access model is in docs/secrets-manager.md.
import { and, count, desc, eq, inArray, isNotNull, isNull, or, sql } from 'drizzle-orm'
import type { Context } from 'hono'
import { Hono } from 'hono'
import { z } from 'zod'
import { sha256B64u } from '../auth/crypto'
import { createDb, type Db, schema } from '../db'
import type { Env } from '../env'
import { ApiError } from '../errors'
import { MAX_IMPORT_BODY } from '../limits'
import { EventType, Status } from '../orgs/constants'
import { eventStatement, listEvents } from '../orgs/events'
import { batch } from '../orgs/util'
import {
  actorEventFields,
  actorOf,
  assertNamespaceAccessAudited,
  assertProxyOnlyAccessAudited,
  bumpSecretsRevision,
  creatorPolicy,
  forbidden,
  hasBoundNamespace,
  loadContext,
  memberGroups,
  namespaceSecretAuditStatements,
  namespacesForProjects,
  notFound,
  type Policy,
  projectAccess,
  type Rw,
  recordDeniedBoundProjects,
  recordNamespaceSecretAudit,
  requireUser,
  type SmContext,
  secretAccess,
  serviceAccountAccess,
} from '../sm/access'
import { isUuid, newClientSecret, requireSmAuth } from '../sm/auth'
import {
  accessTokenJson,
  baseSecretJson,
  findProject,
  findSecret,
  findServiceAccount,
  inChunks,
  list,
  type ProjectRef,
  projectJson,
  projectsOfSecrets,
  type Secret,
  secretJson,
  secretListJson,
  serviceAccountJson,
} from '../sm/data'
import { privateEtag } from '../sm/etag'
import {
  evaluateProxyOnlyAccess,
  isProxyOnlySecret,
  NAMESPACE_LEASE_HEADER,
} from '../sm/project-namespace'
import { parseBody } from '../validation'
import { chunk } from '../vault/ciphers'

export const secretsManager = new Hono<Env>()
type Ctx = Context<Env>

for (const path of [
  '/api/organizations/:orgId/projects',
  '/api/organizations/:orgId/secrets',
  '/api/organizations/:orgId/secrets/*',
  '/api/organizations/:orgId/service-accounts',
  '/api/organizations/:orgId/sm-counts',
  '/api/organizations/:orgId/access-policies/*',
  '/api/organization/:orgId/*',
  '/api/projects/*',
  '/api/secrets/*',
  '/api/secret-versions/*',
  '/api/service-accounts/*',
  '/api/sm/*',
]) {
  secretsManager.use(path, requireSmAuth)
}

const MAX_BULK = 500
const enc = (max: number) => z.string().min(1).max(max)
const nameSchema = z.object({ name: enc(1000) })
const idList = z.array(z.string()).min(1).max(MAX_BULK)
const policyRequest = z.object({ granteeId: z.string(), read: z.boolean(), write: z.boolean() })
const policyList = z.array(policyRequest).max(MAX_BULK).nullish()

// A validator read from the primary must never describe an older replica body.
const db_ = (c: Ctx) => createDb(c.env.DB_PRIMARY ?? c.env.DB)
const param = (c: Ctx, name: string) => {
  const v = c.req.param(name) ?? ''
  if (!isUuid(v)) throw notFound()
  return v.toLowerCase()
}
const ctxFor = (c: Ctx, db: Db, orgUuid: string) =>
  loadContext(db, actorOf(c), orgUuid, c.req.header(NAMESPACE_LEASE_HEADER))

/** Only these two lists are available to every live machine in its own organisation, even
 * with zero grants. Always load context so machine ETags vary by namespace lease and revoked
 * leases are audited even when `If-None-Match` would otherwise return 304 (F2 Case 4a). */
async function listContext(
  c: Ctx,
  db: Db,
  resource: 'organization-projects' | 'organization-secrets',
) {
  const orgUuid = param(c, 'orgId')
  const actor = actorOf(c)
  const leaseId = c.req.header(NAMESPACE_LEASE_HEADER)
  const ctx = await loadContext(db, actor, orgUuid, leaseId)
  const notModified = await privateEtag(c, ctx, resource)
  if (notModified) {
    if (
      resource === 'organization-secrets' &&
      ctx.namespaces.size > 0 &&
      (!ctx.admin || ctx.namespaceLease)
    ) {
      await recordProxyOnlyAuditFor304(db, ctx)
      const readableBoundProjects = [...ctx.namespaces.keys()].filter(
        (p) => projectAccess(ctx, p).read,
      )
      if (readableBoundProjects.length > 0) {
        await recordNamespaceSecretAudit(
          db,
          ctx,
          readableBoundProjects,
          'secret_read',
          'read',
          'allowed',
          'secrets_listed',
        )
      }
    }
    await recordDeniedBoundProjects(db, ctx)
    return notModified
  }
  return ctx
}

/** Read access or 404; write access or 403 (the caller can see it but not change it). */
function check(rw: Rw, need: 'read' | 'write', what: string) {
  if (!rw.read && !rw.write) throw notFound(what)
  if (need === 'write' && !rw.write) throw forbidden()
}

// ----- projects -----

secretsManager.post('/api/organizations/:orgId/projects', async (c) => {
  const body = await parseBody(c, nameSchema)
  const db = db_(c)
  const ctx = await ctxFor(c, db, param(c, 'orgId'))
  const now = Date.now()
  const uuid = crypto.randomUUID()
  await batch(db, [
    db.insert(schema.smProjects).values({
      uuid,
      organizationUuid: ctx.orgUuid,
      name: body.name,
      createdAt: now,
      updatedAt: now,
    }),
    ...creatorPolicy(db, ctx, { project: uuid }, now),
    bumpSecretsRevision(db, ctx.orgUuid, now),
    eventStatement(db, c, {
      type: EventType.ProjectCreated,
      organizationUuid: ctx.orgUuid,
      projectUuid: uuid,
      ...actorEventFields(ctx),
    }),
  ])
  return c.json(projectJson(await findProject(db, uuid), { read: true, write: true }))
})

secretsManager.get('/api/organizations/:orgId/projects', async (c) => {
  const db = db_(c)
  const ctx = await listContext(c, db, 'organization-projects')
  if (ctx instanceof Response) return ctx
  const rows = await db
    .select()
    .from(schema.smProjects)
    .where(eq(schema.smProjects.organizationUuid, ctx.orgUuid))
  await recordDeniedBoundProjects(db, ctx)
  return c.json(
    list(
      rows
        .map((p) => ({ p, rw: projectAccess(ctx, p.uuid) }))
        .filter((x) => x.rw.read)
        .map((x) => projectJson(x.p, x.rw)),
    ),
  )
})

secretsManager.get('/api/projects/:id', async (c) => {
  const db = db_(c)
  const id = param(c, 'id')
  const [scope] = await db
    .select({ organizationUuid: schema.smProjects.organizationUuid })
    .from(schema.smProjects)
    .where(eq(schema.smProjects.uuid, id))
  if (!scope) throw notFound('Project')
  const ctx = await ctxFor(c, db, scope.organizationUuid)
  await assertNamespaceAccessAudited(db, ctx, [id], 'read', 'read')
  const rw = projectAccess(ctx, id)
  if (!rw.read && !rw.write) {
    await recordNamespaceSecretAudit(
      db,
      ctx,
      [id],
      'access_denied',
      'read',
      'denied',
      'base_policy_missing',
    )
  }
  check(rw, 'read', 'Project')
  const notModified = await privateEtag(c, ctx, `project:${id}`)
  // Machine accounts reading a project are recorded (event 2200), as for secrets.
  if (ctx.actor.kind === 'machine') {
    await batch(db, [
      eventStatement(db, c, {
        type: EventType.ProjectRetrieved,
        organizationUuid: ctx.orgUuid,
        projectUuid: id,
        ...actorEventFields(ctx),
      }),
    ])
  }
  await recordNamespaceSecretAudit(db, ctx, [id], 'secret_read', 'read', 'allowed', 'project_read')
  if (notModified) return notModified
  const p = await findProject(db, id)
  if (p.organizationUuid !== ctx.orgUuid) throw notFound('Project')
  return c.json(projectJson(p, rw))
})

secretsManager.put('/api/projects/:id', async (c) => {
  const body = await parseBody(c, nameSchema)
  const db = db_(c)
  const p = await findProject(db, param(c, 'id'))
  const ctx = await ctxFor(c, db, p.organizationUuid)
  await assertNamespaceAccessAudited(db, ctx, [p.uuid], 'write', 'update')
  const rw = projectAccess(ctx, p.uuid)
  if (!rw.write) {
    await recordNamespaceSecretAudit(
      db,
      ctx,
      [p.uuid],
      'access_denied',
      'update',
      'denied',
      !rw.read ? 'base_policy_missing' : 'project_write_denied',
    )
  }
  check(rw, 'write', 'Project')
  const now = Date.now()
  await batch(db, [
    db
      .update(schema.smProjects)
      .set({ name: body.name, updatedAt: now })
      .where(eq(schema.smProjects.uuid, p.uuid)),
    bumpSecretsRevision(db, ctx.orgUuid, now),
    eventStatement(db, c, {
      type: EventType.ProjectEdited,
      organizationUuid: ctx.orgUuid,
      projectUuid: p.uuid,
      ...actorEventFields(ctx),
    }),
    ...namespaceSecretAuditStatements(
      db,
      ctx,
      [p.uuid],
      'secret_write',
      'update',
      'allowed',
      'project_updated',
    ),
  ])
  return c.json(projectJson(await findProject(db, p.uuid), projectAccess(ctx, p.uuid)))
})

type Deletable = { uuid: string; organizationUuid: string }

/**
 * Shared bulk delete: every id gets a `bulkDeleteResponse` row, with `error` set when it does not
 * exist or the caller may not delete it. Allowed rows are deleted in one batch.
 */
async function bulkDelete<T extends Deletable>(
  c: Ctx,
  ids: string[],
  load: (db: Db, uuids: string[]) => Promise<T[]>,
  allowed: (ctx: SmContext, row: T) => Promise<boolean> | boolean,
  statements: (db: Db, ctx: SmContext, rows: T[], now: number) => unknown[],
) {
  const db = db_(c)
  const uuids = [...new Set(ids.filter(isUuid).map((s) => s.toLowerCase()))]
  const rows = new Map((await load(db, uuids)).map((r) => [r.uuid, r]))
  const contexts = new Map<string, SmContext | null>()
  const ok = new Map<string, T[]>()
  const out: { object: string; id: string; error: string | null }[] = []
  for (const id of ids) {
    const row = rows.get(id.toLowerCase())
    let ctx: SmContext | null = null
    if (row) {
      if (!contexts.has(row.organizationUuid)) {
        contexts.set(
          row.organizationUuid,
          await ctxFor(c, db, row.organizationUuid).catch((e) => {
            if (e instanceof ApiError) return null
            throw e
          }),
        )
      }
      ctx = contexts.get(row.organizationUuid) ?? null
    }
    const permitted = row && ctx ? await allowed(ctx, row) : false
    if (row && permitted && !(ok.get(row.organizationUuid) ?? []).includes(row)) {
      ok.set(row.organizationUuid, [...(ok.get(row.organizationUuid) ?? []), row])
    }
    out.push({ object: 'bulkDeleteResponse', id, error: permitted ? null : 'access denied' })
  }
  const now = Date.now()
  const all: unknown[] = []
  for (const [org, list_] of ok) {
    const ctx = contexts.get(org) as SmContext
    all.push(...statements(db, ctx, list_, now), bumpSecretsRevision(db, org, now))
  }
  await batch(db, all)
  return c.json(list(out))
}

secretsManager.post('/api/projects/delete', async (c) => {
  const db = db_(c)
  const ids = await parseBody(c, idList)
  const uuids = [...new Set(ids.filter(isUuid).map((s) => s.toLowerCase()))]
  // R2: Forbid deleting ANY project bound to an existing namespace (`app:` or `org:`, active or revoked).
  const boundRows =
    uuids.length === 0
      ? []
      : await inChunks(uuids, (part) =>
          db
            .select({ projectUuid: schema.smProjectNamespaces.projectUuid })
            .from(schema.smProjectNamespaces)
            .where(inArray(schema.smProjectNamespaces.projectUuid, part)),
        )
  const boundProjects = new Set(
    boundRows.map((r) => r.projectUuid).filter((x): x is string => x !== null),
  )
  return bulkDelete(
    c,
    ids,
    (d, targetIds) =>
      inChunks(targetIds, (part) =>
        d.select().from(schema.smProjects).where(inArray(schema.smProjects.uuid, part)),
      ),
    async (ctx, p) => {
      if (boundProjects.has(p.uuid)) {
        await recordNamespaceSecretAudit(
          db,
          ctx,
          [p.uuid],
          'access_denied',
          'delete',
          'denied',
          'bound_project_delete_forbidden',
        )
        return false
      }
      return projectAccess(ctx, p.uuid).write
    },
    (d, ctx, rows) =>
      rows.flatMap((p) => [
        d.delete(schema.smProjects).where(eq(schema.smProjects.uuid, p.uuid)),
        eventStatement(d, c, {
          type: EventType.ProjectDeleted,
          organizationUuid: ctx.orgUuid,
          projectUuid: p.uuid,
          ...actorEventFields(ctx),
        }),
      ]),
  )
})

// ----- secrets -----

const accessPoliciesRequests = z
  .object({
    userAccessPolicyRequests: policyList,
    groupAccessPolicyRequests: policyList,
    serviceAccountAccessPolicyRequests: policyList,
  })
  .nullish()

const secretSchema = z.object({
  key: enc(10_000),
  value: enc(100_000),
  note: z.string().max(100_000).nullish(),
  projectIds: z.array(z.string()).max(1, 'A secret can belong to one project.').nullish(),
  accessPoliciesRequests,
  valueChanged: z.boolean().nullish(),
  proxyOnly: z.boolean().optional(),
})

/** Validates that each project exists in the organisation and the caller may write to it. */
async function writableProjects(db: Db, ctx: SmContext, ids: string[]) {
  const uuids = [...new Set(ids.map((s) => s.toLowerCase()))]
  if (!uuids.every(isUuid)) throw new ApiError(400, 'Invalid project id.')
  const rows = await inChunks(uuids, (part) =>
    db.select().from(schema.smProjects).where(inArray(schema.smProjects.uuid, part)),
  )
  if (rows.length !== uuids.length || rows.some((p) => p.organizationUuid !== ctx.orgUuid)) {
    throw notFound('Project')
  }
  await assertNamespaceAccessAudited(db, ctx, uuids, 'write', 'write')
  for (const p of rows) {
    const rw = projectAccess(ctx, p.uuid)
    if (!rw.write) {
      await recordNamespaceSecretAudit(
        db,
        ctx,
        [p.uuid],
        'access_denied',
        'write',
        'denied',
        !rw.read ? 'base_policy_missing' : 'project_write_denied',
      )
    }
    check(rw, 'write', 'Project')
  }
  // Only owners and admins may keep secrets outside any project.
  if (uuids.length === 0 && !ctx.admin) throw forbidden()
  return uuids
}

type Grantee = 'user' | 'group' | 'serviceAccount'

/** Checks every grantee belongs to the organisation (members need Secrets Manager access). */
async function validateGrantees(db: Db, ctx: SmContext, kind: Grantee, ids: string[]) {
  const uuids = [...new Set(ids.map((s) => s.toLowerCase()))]
  if (uuids.length === 0) return uuids
  if (!uuids.every(isUuid)) throw new ApiError(400, `Invalid ${kind} id.`)
  let found: { uuid: string }[]
  if (kind === 'user') {
    const uo = schema.usersOrganizations
    found = await inChunks(uuids, (part) =>
      db
        .select({ uuid: uo.uuid })
        .from(uo)
        .where(
          and(
            inArray(uo.uuid, part),
            eq(uo.organizationUuid, ctx.orgUuid),
            eq(uo.accessSecretsManager, true),
            eq(uo.status, Status.Confirmed),
          ),
        ),
    )
  } else if (kind === 'group') {
    found = await inChunks(uuids, (part) =>
      db
        .select({ uuid: schema.groups.uuid })
        .from(schema.groups)
        .where(
          and(inArray(schema.groups.uuid, part), eq(schema.groups.organizationUuid, ctx.orgUuid)),
        ),
    )
  } else {
    found = await inChunks(uuids, (part) =>
      db
        .select({ uuid: schema.smServiceAccounts.uuid })
        .from(schema.smServiceAccounts)
        .where(
          and(
            inArray(schema.smServiceAccounts.uuid, part),
            eq(schema.smServiceAccounts.organizationUuid, ctx.orgUuid),
          ),
        ),
    )
    // Granting a machine account access needs access to that machine account.
    for (const id of uuids)
      if (!serviceAccountAccess(ctx, id).read) throw notFound('Service account')
  }
  if (found.length !== uuids.length) throw new ApiError(400, `Unknown ${kind} in access policies.`)
  return uuids
}

type Granted = { project?: string; secret?: string; serviceAccount?: string }
const grantedColumn = (g: Granted) =>
  g.project
    ? eq(schema.smAccessPolicies.grantedProjectUuid, g.project)
    : g.secret
      ? eq(schema.smAccessPolicies.grantedSecretUuid, g.secret)
      : eq(schema.smAccessPolicies.grantedServiceAccountUuid, g.serviceAccount ?? '')

/** Statements replacing the policies of `kind` on one granted object. */
async function replacePolicies(
  db: Db,
  ctx: SmContext,
  granted: Granted,
  kind: Grantee,
  requests: z.infer<typeof policyRequest>[],
  now: number,
) {
  const byId = new Map(requests.map((r) => [r.granteeId.toLowerCase(), r]))
  const ids = await validateGrantees(db, ctx, kind, [...byId.keys()])
  const granteeOf = (p: Policy) =>
    kind === 'user' ? p.organizationUserUuid : kind === 'group' ? p.groupUuid : p.serviceAccountUuid
  const before = (
    await db
      .select()
      .from(schema.smAccessPolicies)
      .where(and(grantedColumn(granted), eq(schema.smAccessPolicies.organizationUuid, ctx.orgUuid)))
  ).filter((p) => granteeOf(p) !== null)
  const statements: unknown[] = chunk(before.map((p) => p.uuid)).map((part) =>
    db.delete(schema.smAccessPolicies).where(inArray(schema.smAccessPolicies.uuid, part)),
  )
  for (const id of ids) {
    const r = byId.get(id) as z.infer<typeof policyRequest>
    if (!r.read && !r.write) continue
    statements.push(
      db.insert(schema.smAccessPolicies).values({
        uuid: crypto.randomUUID(),
        organizationUuid: ctx.orgUuid,
        organizationUserUuid: kind === 'user' ? id : null,
        groupUuid: kind === 'group' ? id : null,
        serviceAccountUuid: kind === 'serviceAccount' ? id : null,
        grantedProjectUuid: granted.project ?? null,
        grantedSecretUuid: granted.secret ?? null,
        grantedServiceAccountUuid: granted.serviceAccount ?? null,
        read: r.read || r.write,
        write: r.write,
        createdAt: now,
        updatedAt: now,
      }),
    )
  }
  const beforeIds = new Set(before.map(granteeOf))
  const afterIds = new Set(ids.filter((id) => byId.get(id)?.read || byId.get(id)?.write))
  return {
    statements,
    added: [...afterIds].filter((id) => !beforeIds.has(id)),
    removed: [...beforeIds].filter((id): id is string => id !== null && !afterIds.has(id)),
  }
}

async function secretPolicyStatements(
  db: Db,
  ctx: SmContext,
  secretUuid: string,
  req: z.infer<typeof accessPoliciesRequests>,
  now: number,
) {
  if (!req) return []
  if (ctx.actor.kind !== 'user') throw forbidden()
  const out: unknown[] = []
  const parts: [Grantee, z.infer<typeof policyList>][] = [
    ['user', req.userAccessPolicyRequests],
    ['group', req.groupAccessPolicyRequests],
    ['serviceAccount', req.serviceAccountAccessPolicyRequests],
  ]
  for (const [kind, requests] of parts) {
    if (requests == null) continue
    out.push(
      ...(await replacePolicies(db, ctx, { secret: secretUuid }, kind, requests, now)).statements,
    )
  }
  return out
}

const projectLinks = (db: Db, secretUuid: string, projectUuids: string[]) =>
  projectUuids.map((p) =>
    db.insert(schema.smSecretsProjects).values({ secretUuid, projectUuid: p }),
  )

secretsManager.post('/api/organizations/:orgId/secrets', async (c) => {
  const body = await parseBody(c, secretSchema)
  const db = db_(c)
  const ctx = await ctxFor(c, db, param(c, 'orgId'))
  const projects = await writableProjects(db, ctx, body.projectIds ?? [])
  const now = Date.now()
  const uuid = crypto.randomUUID()
  const policies = await secretPolicyStatements(db, ctx, uuid, body.accessPoliciesRequests, now)
  const proxyOnly =
    Boolean(body.proxyOnly) || isProxyOnlySecret(body.key, namespacesForProjects(ctx, projects))
  await batch(db, [
    db.insert(schema.smSecrets).values({
      uuid,
      organizationUuid: ctx.orgUuid,
      key: body.key,
      value: body.value,
      note: body.note ?? '',
      proxyOnly,
      createdAt: now,
      updatedAt: now,
    }),
    ...projectLinks(db, uuid, projects),
    ...policies,
    bumpSecretsRevision(db, ctx.orgUuid, now),
    eventStatement(db, c, {
      type: EventType.SecretCreated,
      organizationUuid: ctx.orgUuid,
      secretUuid: uuid,
      ...actorEventFields(ctx),
    }),
    ...namespaceSecretAuditStatements(
      db,
      ctx,
      projects,
      'secret_write',
      'write',
      'allowed',
      'secret_created',
    ),
  ])
  return c.json(await secretResponse(db, ctx, await findSecret(db, uuid)))
})

async function secretResponse(db: Db, ctx: SmContext, s: Secret) {
  const projects = (await projectsOfSecrets(db, [s.uuid])).get(s.uuid) ?? []
  const rw = secretAccess(
    ctx,
    s.uuid,
    projects.map((p) => p.id),
    s.key,
    s.proxyOnly,
  )
  const json = secretJson(s, projects, rw)
  // F3: Never return raw value when the caller cannot read the secret (e.g. write lease on proxy_only).
  return rw.read ? json : { ...json, value: '', note: '' }
}

const liveSecrets = (orgUuid: string) =>
  and(eq(schema.smSecrets.organizationUuid, orgUuid), isNull(schema.smSecrets.deletedAt))

function readableRows<
  T extends Pick<Secret, 'uuid' | 'organizationUuid' | 'deletedAt' | 'key' | 'proxyOnly'>,
>(ctx: SmContext, rows: T[], projects: Map<string, ProjectRef[]>) {
  return rows
    .filter((s) => s.organizationUuid === ctx.orgUuid && s.deletedAt === null)
    .map((s) => {
      const p = projects.get(s.uuid) ?? []
      return {
        s,
        projects: p,
        rw: secretAccess(
          ctx,
          s.uuid,
          p.map((x) => x.id),
          s.key,
          s.proxyOnly,
        ),
      }
    })
    .filter((x) => x.rw.read)
}

/** Records `access_denied` when `proxy_only` secrets are filtered out of list/sync/export. */
async function recordProxyOnlyFilteredAudit<
  T extends Pick<Secret, 'uuid' | 'organizationUuid' | 'deletedAt' | 'key' | 'proxyOnly'>,
>(db: Db, ctx: SmContext, rows: T[], projects: Map<string, ProjectRef[]>) {
  const deniedProjectIds: string[] = []
  for (const s of rows) {
    if (s.organizationUuid !== ctx.orgUuid || s.deletedAt !== null) continue
    const pIds = (projects.get(s.uuid) ?? []).map((p) => p.id)
    if (pIds.length === 0) continue
    const nsRows = namespacesForProjects(ctx, pIds)
    if (!isProxyOnlySecret(s.key, nsRows, s.proxyOnly)) continue
    if (!evaluateProxyOnlyAccess(ctx, s.key, nsRows, s.proxyOnly).allowed) {
      deniedProjectIds.push(...pIds)
    }
  }
  if (deniedProjectIds.length > 0) {
    await recordNamespaceSecretAudit(
      db,
      ctx,
      deniedProjectIds,
      'access_denied',
      'read',
      'denied',
      'proxy_only_operation_required',
    )
  }
}

/** Records `proxy_only` denial audits for bound projects on `304 Not Modified` responses.
 * Queries by organisation (or a single project subquery) so it never hits D1's 100-parameter
 * bind limit and matches the `200` path's coverage of unreadable bound projects. */
async function recordProxyOnlyAuditFor304(db: Db, ctx: SmContext, projectUuid?: string) {
  if (ctx.namespaces.size === 0 || (ctx.admin && !ctx.namespaceLease)) return
  const s = schema.smSecrets
  const links = schema.smSecretsProjects
  const selected = and(
    liveSecrets(ctx.orgUuid),
    projectUuid
      ? inArray(
          s.uuid,
          db.select({ id: links.secretUuid }).from(links).where(eq(links.projectUuid, projectUuid)),
        )
      : undefined,
  )
  const rows = await db
    .select({
      uuid: s.uuid,
      organizationUuid: s.organizationUuid,
      key: s.key,
      deletedAt: s.deletedAt,
      proxyOnly: s.proxyOnly,
      projectUuid: links.projectUuid,
    })
    .from(links)
    .innerJoin(s, eq(s.uuid, links.secretUuid))
    .where(selected)
  if (rows.length === 0) return
  const uniqueSecrets = new Map<
    string,
    Pick<Secret, 'uuid' | 'organizationUuid' | 'deletedAt' | 'key' | 'proxyOnly'>
  >()
  const refs = new Map<string, ProjectRef[]>()
  for (const r of rows) {
    if (!uniqueSecrets.has(r.uuid)) {
      uniqueSecrets.set(r.uuid, {
        uuid: r.uuid,
        organizationUuid: r.organizationUuid,
        deletedAt: r.deletedAt,
        key: r.key,
        proxyOnly: r.proxyOnly,
      })
    }
    const existing = refs.get(r.uuid)
    const ref = { id: r.projectUuid, name: '' }
    if (existing) existing.push(ref)
    else refs.set(r.uuid, [ref])
  }
  await recordProxyOnlyFilteredAudit(db, ctx, [...uniqueSecrets.values()], refs)
}

/** The full value is needed by sync and export only. */
async function readableSecrets(db: Db, ctx: SmContext) {
  const rows = await db.select().from(schema.smSecrets).where(liveSecrets(ctx.orgUuid))
  const projects = await projectsOfSecrets(
    db,
    rows.map((s) => s.uuid),
  )
  await recordProxyOnlyFilteredAudit(db, ctx, rows, projects)
  return readableRows(ctx, rows, projects)
}

/** Machine accounts reading secret values are recorded (event 2100). */
async function recordRetrieval(c: Ctx, db: Db, ctx: SmContext, secrets: { uuid: string }[]) {
  if (ctx.actor.kind !== 'machine' || secrets.length === 0) return
  await batch(
    db,
    secrets.map((s) =>
      eventStatement(db, c, {
        type: EventType.SecretRetrieved,
        organizationUuid: ctx.orgUuid,
        secretUuid: s.uuid,
        ...actorEventFields(ctx),
      }),
    ),
  )
}

secretsManager.get('/api/organizations/:orgId/secrets/sync', async (c) => {
  const db = db_(c)
  const ctx = await ctxFor(c, db, param(c, 'orgId'))
  const last = Date.parse(c.req.query('lastSyncedDate') ?? '')
  const leaseScoped = Boolean(ctx.presentedLeaseId) && ctx.namespaces.size > 0
  if (!leaseScoped && Number.isFinite(last) && ctx.revision !== undefined && ctx.revision <= last) {
    await recordDeniedBoundProjects(db, ctx)
    return c.json({ object: 'secretsSync', hasChanges: false, secrets: null })
  }
  const rows = await readableSecrets(db, ctx)
  await recordRetrieval(
    c,
    db,
    ctx,
    rows.map((r) => r.s),
  )
  await recordNamespaceSecretAudit(
    db,
    ctx,
    rows.flatMap((r) => r.projects.map((p) => p.id)),
    'secret_sync',
    'read',
    'allowed',
    'secrets_synced',
  )
  await recordDeniedBoundProjects(db, ctx)
  return c.json({
    object: 'secretsSync',
    hasChanges: true,
    secrets: list(rows.map((r) => baseSecretJson(r.s, r.projects))),
  })
})

/** `SecretWithProjectsListResponseModel`: secrets without values, plus the readable projects. */
async function secretsWithProjects(db: Db, ctx: SmContext, projectUuid?: string) {
  // Project names are returned once. The list never needs encrypted values or notes.
  const s = schema.smSecrets
  const links = schema.smSecretsProjects
  const p = schema.smProjects
  // Apply the same selection to the secrets and their links. Constrain secret IDs, not
  // the returned links, so a secret in several projects keeps all its project references.
  const selected = and(
    liveSecrets(ctx.orgUuid),
    projectUuid
      ? inArray(
          s.uuid,
          db.select({ id: links.secretUuid }).from(links).where(eq(links.projectUuid, projectUuid)),
        )
      : undefined,
  )
  const [secrets, projectLinks, projects] = await db.batch([
    db
      .select({
        uuid: s.uuid,
        organizationUuid: s.organizationUuid,
        key: s.key,
        createdAt: s.createdAt,
        updatedAt: s.updatedAt,
        deletedAt: s.deletedAt,
        proxyOnly: s.proxyOnly,
      })
      .from(s)
      .where(selected),
    db
      .select({ secret: links.secretUuid, project: links.projectUuid })
      .from(links)
      .innerJoin(s, eq(s.uuid, links.secretUuid))
      .where(selected),
    db.select({ uuid: p.uuid, name: p.name }).from(p).where(eq(p.organizationUuid, ctx.orgUuid)),
  ])
  const names = new Map(projects.map((p) => [p.uuid, p.name]))
  const refs = new Map<string, ProjectRef[]>()
  for (const { secret, project } of projectLinks) {
    const name = names.get(project)
    if (name === undefined) continue
    const ref = { id: project, name }
    const existing = refs.get(secret)
    if (existing) existing.push(ref)
    else refs.set(secret, [ref])
  }
  await recordProxyOnlyFilteredAudit(db, ctx, secrets, refs)
  const rows = readableRows(ctx, secrets, refs)
  return {
    object: 'SecretsWithProjectsList',
    secrets: rows.map((r) => secretListJson(r.s, r.projects, r.rw)),
    projects: projects
      .filter((p) => projectAccess(ctx, p.uuid).read)
      .map((p): ProjectRef => ({ id: p.uuid, name: p.name })),
  }
}

secretsManager.get('/api/organizations/:orgId/secrets', async (c) => {
  const db = db_(c)
  const ctx = await listContext(c, db, 'organization-secrets')
  if (ctx instanceof Response) return ctx
  const payload = await secretsWithProjects(db, ctx)
  await recordNamespaceSecretAudit(
    db,
    ctx,
    payload.projects.map((p) => p.id),
    'secret_read',
    'read',
    'allowed',
    'secrets_listed',
  )
  await recordDeniedBoundProjects(db, ctx)
  return c.json(payload)
})

secretsManager.get('/api/projects/:projectId/secrets', async (c) => {
  const db = db_(c)
  const p = await findProject(db, param(c, 'projectId'))
  const ctx = await ctxFor(c, db, p.organizationUuid)
  await assertNamespaceAccessAudited(db, ctx, [p.uuid], 'read', 'read')
  const rw = projectAccess(ctx, p.uuid)
  if (!rw.read && !rw.write) {
    await recordNamespaceSecretAudit(
      db,
      ctx,
      [p.uuid],
      'access_denied',
      'read',
      'denied',
      'base_policy_missing',
    )
  }
  check(rw, 'read', 'Project')
  const notModified = await privateEtag(c, ctx, `project-secrets:${p.uuid}`)
  if (notModified) {
    if (ctx.namespaces.size > 0 && (!ctx.admin || ctx.namespaceLease)) {
      await recordProxyOnlyAuditFor304(db, ctx, p.uuid)
      if (hasBoundNamespace(ctx, [p.uuid])) {
        await recordNamespaceSecretAudit(
          db,
          ctx,
          [p.uuid],
          'secret_read',
          'read',
          'allowed',
          'project_secrets_listed',
        )
      }
    }
    return notModified
  }
  const payload = await secretsWithProjects(db, ctx, p.uuid)
  await recordNamespaceSecretAudit(
    db,
    ctx,
    [p.uuid],
    'secret_read',
    'read',
    'allowed',
    'project_secrets_listed',
  )
  return c.json(payload)
})

secretsManager.post('/api/secrets/get-by-ids', async (c) => {
  const { ids } = await parseBody(c, z.object({ ids: idList }))
  const db = db_(c)
  const uuids = [...new Set(ids.map((s) => s.toLowerCase()))]
  if (!uuids.every(isUuid)) throw notFound('Secret')
  const rows = await inChunks(uuids, (part) =>
    db.select().from(schema.smSecrets).where(inArray(schema.smSecrets.uuid, part)),
  )
  const orgs = [...new Set(rows.map((s) => s.organizationUuid))]
  // One organisation per request, like the SDK sends; anything missing or unreadable is a 404.
  if (rows.length !== uuids.length || orgs.length !== 1) throw notFound('Secret')
  const ctx = await ctxFor(c, db, orgs[0] as string)
  const projectsMap = await projectsOfSecrets(db, uuids)
  for (const s of rows) {
    const pIds = (projectsMap.get(s.uuid) ?? []).map((p) => p.id)
    await assertNamespaceAccessAudited(db, ctx, pIds, 'read', 'read')
    await assertProxyOnlyAccessAudited(db, ctx, s.key, pIds, s.proxyOnly)
  }
  const readable = readableRows(ctx, rows, projectsMap)
  if (readable.length !== uuids.length) {
    const readableIds = new Set(readable.map((r) => r.s.uuid))
    const deniedProjectIds = rows
      .filter((s) => !readableIds.has(s.uuid))
      .flatMap((s) => (projectsMap.get(s.uuid) ?? []).map((p) => p.id))
    await recordNamespaceSecretAudit(
      db,
      ctx,
      deniedProjectIds,
      'access_denied',
      'read',
      'denied',
      'base_policy_missing',
    )
    throw notFound('Secret')
  }
  await recordRetrieval(
    c,
    db,
    ctx,
    readable.map((r) => r.s),
  )
  await recordNamespaceSecretAudit(
    db,
    ctx,
    readable.flatMap((r) => r.projects.map((p) => p.id)),
    'secret_read',
    'read',
    'allowed',
    'secrets_get_by_ids',
  )
  return c.json(list(readable.map((r) => baseSecretJson(r.s, r.projects))))
})

secretsManager.post('/api/secrets/delete', async (c) =>
  bulkDelete(
    c,
    await parseBody(c, idList),
    async (db, ids) => {
      const secrets = await inChunks(ids, (part) =>
        db
          .select()
          .from(schema.smSecrets)
          .where(and(inArray(schema.smSecrets.uuid, part), isNull(schema.smSecrets.deletedAt))),
      )
      const projects = await projectsOfSecrets(
        db,
        secrets.map((s) => s.uuid),
      )
      return secrets.map((s) => ({
        ...s,
        projectIds: (projects.get(s.uuid) ?? []).map((p) => p.id),
      }))
    },
    async (ctx, s) => {
      const db = db_(c)
      try {
        await assertNamespaceAccessAudited(db, ctx, s.projectIds, 'delete', 'delete')
      } catch (e) {
        if (e instanceof ApiError) return false
        throw e
      }
      const allowed = secretAccess(ctx, s.uuid, s.projectIds, s.key, s.proxyOnly).write
      if (!allowed) {
        await recordNamespaceSecretAudit(
          db,
          ctx,
          s.projectIds,
          'access_denied',
          'delete',
          'denied',
          'base_policy_missing',
        )
      }
      return allowed
    },
    (db, ctx, rows, now) =>
      // Deleting moves the secret to the trash; emptying the trash removes it for good.
      rows.flatMap((s) => [
        db
          .update(schema.smSecrets)
          .set({ deletedAt: now, updatedAt: now })
          .where(eq(schema.smSecrets.uuid, s.uuid)),
        eventStatement(db, c, {
          type: EventType.SecretDeleted,
          organizationUuid: ctx.orgUuid,
          secretUuid: s.uuid,
          ...actorEventFields(ctx),
        }),
        ...namespaceSecretAuditStatements(
          db,
          ctx,
          s.projectIds,
          'secret_delete',
          'delete',
          'allowed',
          'secret_deleted',
        ),
      ]),
  ),
)

secretsManager.get('/api/secrets/:id', async (c) => {
  const db = db_(c)
  const s = await findSecret(db, param(c, 'id'))
  const ctx = await ctxFor(c, db, s.organizationUuid)
  const projects = (await projectsOfSecrets(db, [s.uuid])).get(s.uuid) ?? []
  const existingProjectIds = projects.map((p) => p.id)
  await assertNamespaceAccessAudited(db, ctx, existingProjectIds, 'read', 'read')
  await assertProxyOnlyAccessAudited(db, ctx, s.key, existingProjectIds, s.proxyOnly)
  const rw = secretAccess(ctx, s.uuid, existingProjectIds, s.key, s.proxyOnly)
  if (!rw.read && !rw.write) {
    await recordNamespaceSecretAudit(
      db,
      ctx,
      existingProjectIds,
      'access_denied',
      'read',
      'denied',
      'base_policy_missing',
    )
    throw notFound('Secret')
  }
  const out = await secretResponse(db, ctx, s)
  check(rw, 'read', 'Secret')
  await recordRetrieval(c, db, ctx, [s])
  await recordNamespaceSecretAudit(
    db,
    ctx,
    existingProjectIds,
    'secret_read',
    'read',
    'allowed',
    'secret_read',
  )
  return c.json(out)
})

/** Versions kept per secret; older ones are dropped when a new one is recorded. */
const MAX_VERSIONS = 50

/**
 * Statements recording the value a change replaces, naming the editor. Nothing is recorded when
 * the value stays the same (the clients send `valueChanged`, but the stored value decides).
 */
function versionStatements(db: Db, ctx: SmContext, secret: Secret, newValue: string, now: number) {
  if (newValue === secret.value) return []
  return [
    db.insert(schema.smSecretVersions).values({
      uuid: crypto.randomUUID(),
      secretUuid: secret.uuid,
      value: secret.value,
      versionDate: now,
      editorServiceAccountUuid: ctx.actor.kind === 'machine' ? ctx.serviceAccountUuid : null,
      editorOrganizationUserUuid: ctx.actor.kind === 'user' ? ctx.memberUuid : null,
    }),
    db
      .delete(schema.smSecretVersions)
      .where(
        and(
          eq(schema.smSecretVersions.secretUuid, secret.uuid),
          sql`${schema.smSecretVersions.uuid} not in (select uuid from sm_secret_versions where secret_uuid = ${secret.uuid} order by version_date desc, rowid desc limit ${MAX_VERSIONS})`,
        ),
      ),
  ]
}

secretsManager.put('/api/secrets/:id', async (c) => {
  const body = await parseBody(c, secretSchema)
  const db = db_(c)
  const s = await findSecret(db, param(c, 'id'))
  const ctx = await ctxFor(c, db, s.organizationUuid)
  const existingProjects = (await projectsOfSecrets(db, [s.uuid])).get(s.uuid) ?? []
  const existingProjectIds = existingProjects.map((p) => p.id)
  await assertNamespaceAccessAudited(db, ctx, existingProjectIds, 'write', 'update')
  const rw = secretAccess(ctx, s.uuid, existingProjectIds, s.key, s.proxyOnly)
  if (!rw.write) {
    await recordNamespaceSecretAudit(
      db,
      ctx,
      existingProjectIds,
      'access_denied',
      'update',
      'denied',
      !rw.read ? 'base_policy_missing' : 'secret_write_denied',
    )
  }
  check(rw, 'write', 'Secret')
  const now = Date.now()
  // F3: Once marked proxy_only (flag, key suffix, or namespace custody_mode), non-admins cannot
  // clear proxy_only or bypass it by renaming the key.
  const wasProxyOnly = isProxyOnlySecret(
    s.key,
    namespacesForProjects(ctx, existingProjectIds),
    s.proxyOnly,
  )
  if (wasProxyOnly && body.proxyOnly === false && !ctx.admin) {
    await recordNamespaceSecretAudit(
      db,
      ctx,
      existingProjectIds,
      'access_denied',
      'update',
      'denied',
      'proxy_only_downgrade_forbidden',
    )
    throw new ApiError(403, 'Cannot clear proxy_only custody flag on a protected secret.')
  }
  // R2, F2 Case 6 & PR #166: Check and audit move/unlink attempts BEFORE writableProjects throws
  // 403 on []. Also block moving any proxy_only secret across projects so a non-admin cannot move
  // an unbound proxy_only secret into a project where they hold a proxy_operation lease.
  if (
    body.projectIds != null &&
    !ctx.admin &&
    (hasBoundNamespace(ctx, existingProjectIds) || wasProxyOnly)
  ) {
    const prevKey = [...new Set(existingProjectIds.map((id) => id.toLowerCase()))].sort().join(',')
    const nextKey = [...new Set(body.projectIds.map((id) => id.toLowerCase()))].sort().join(',')
    if (prevKey !== nextKey) {
      await recordNamespaceSecretAudit(
        db,
        ctx,
        [...new Set([...existingProjectIds, ...body.projectIds])],
        'access_denied',
        'update',
        'denied',
        'secret_project_move_forbidden',
      )
      throw new ApiError(
        403,
        'Secrets in a namespace-bound project or with proxy_only custody cannot be moved or unlinked from their project.',
      )
    }
  }
  const projects = body.projectIds == null ? null : await writableProjects(db, ctx, body.projectIds)
  const targetNsRows = namespacesForProjects(ctx, projects ?? existingProjectIds)
  const nextProxyOnly =
    body.proxyOnly !== undefined
      ? body.proxyOnly || (!ctx.admin && isProxyOnlySecret(body.key, targetNsRows))
      : wasProxyOnly || isProxyOnlySecret(body.key, targetNsRows)
  const policies = await secretPolicyStatements(db, ctx, s.uuid, body.accessPoliciesRequests, now)
  // F2 Case 1 & 8: Audit the union of old and new projectIds atomically inside the write batch.
  const auditProjectIds =
    projects === null ? existingProjectIds : [...new Set([...existingProjectIds, ...projects])]
  await batch(db, [
    ...versionStatements(db, ctx, s, body.value, now),
    db
      .update(schema.smSecrets)
      .set({
        key: body.key,
        value: body.value,
        note: body.note ?? '',
        proxyOnly: nextProxyOnly,
        updatedAt: now,
      })
      .where(eq(schema.smSecrets.uuid, s.uuid)),
    ...(projects === null
      ? []
      : [
          db
            .delete(schema.smSecretsProjects)
            .where(eq(schema.smSecretsProjects.secretUuid, s.uuid)),
          ...projectLinks(db, s.uuid, projects),
        ]),
    ...policies,
    bumpSecretsRevision(db, ctx.orgUuid, now),
    eventStatement(db, c, {
      type: EventType.SecretEdited,
      organizationUuid: ctx.orgUuid,
      secretUuid: s.uuid,
      ...actorEventFields(ctx),
    }),
    ...namespaceSecretAuditStatements(
      db,
      ctx,
      auditProjectIds,
      'secret_write',
      'update',
      'allowed',
      'secret_updated',
    ),
  ])
  return c.json(await secretResponse(db, ctx, await findSecret(db, s.uuid)))
})

// ----- machine accounts (service accounts) and access tokens -----

/** Number of secrets each machine account can read, through projects or direct grants. */
async function accessToSecrets(db: Db, orgUuid: string, saUuids: string[]) {
  const out = new Map<string, number>(saUuids.map((s) => [s, 0]))
  if (saUuids.length === 0) return out
  const policies = await inChunks(saUuids, (part) =>
    db
      .select()
      .from(schema.smAccessPolicies)
      .where(
        and(
          eq(schema.smAccessPolicies.organizationUuid, orgUuid),
          inArray(schema.smAccessPolicies.serviceAccountUuid, part),
        ),
      ),
  )
  const links = await db
    .select({ s: schema.smSecretsProjects.secretUuid, p: schema.smSecretsProjects.projectUuid })
    .from(schema.smSecretsProjects)
    .innerJoin(schema.smSecrets, eq(schema.smSecrets.uuid, schema.smSecretsProjects.secretUuid))
    .where(and(eq(schema.smSecrets.organizationUuid, orgUuid), isNull(schema.smSecrets.deletedAt)))
  for (const sa of saUuids) {
    const mine = policies.filter((p) => p.serviceAccountUuid === sa && p.read)
    const projects = new Set(
      mine.flatMap((p) => (p.grantedProjectUuid ? [p.grantedProjectUuid] : [])),
    )
    const secrets = new Set(mine.flatMap((p) => (p.grantedSecretUuid ? [p.grantedSecretUuid] : [])))
    for (const l of links) if (projects.has(l.p)) secrets.add(l.s)
    out.set(sa, secrets.size)
  }
  return out
}

secretsManager.post('/api/organizations/:orgId/service-accounts', async (c) => {
  const body = await parseBody(c, nameSchema)
  const db = db_(c)
  const ctx = await ctxFor(c, db, param(c, 'orgId'))
  requireUser(ctx)
  const now = Date.now()
  const uuid = crypto.randomUUID()
  await batch(db, [
    db.insert(schema.smServiceAccounts).values({
      uuid,
      organizationUuid: ctx.orgUuid,
      name: body.name,
      createdAt: now,
      updatedAt: now,
    }),
    ...creatorPolicy(db, ctx, { serviceAccount: uuid }, now),
    bumpSecretsRevision(db, ctx.orgUuid, now),
    eventStatement(db, c, {
      type: EventType.ServiceAccountCreated,
      organizationUuid: ctx.orgUuid,
      grantedServiceAccountUuid: uuid,
    }),
  ])
  return c.json(serviceAccountJson(await findServiceAccount(db, uuid)))
})

secretsManager.get('/api/organizations/:orgId/service-accounts', async (c) => {
  const db = db_(c)
  const ctx = await ctxFor(c, db, param(c, 'orgId'))
  requireUser(ctx)
  const include = c.req.query('includeAccessToSecrets') === 'true'
  const notModified = await privateEtag(c, ctx, `service-accounts:${include}`)
  if (notModified) return notModified
  const rows = (
    await db
      .select()
      .from(schema.smServiceAccounts)
      .where(eq(schema.smServiceAccounts.organizationUuid, ctx.orgUuid))
  ).filter((sa) => serviceAccountAccess(ctx, sa.uuid).read)
  const counts = include
    ? await accessToSecrets(
        db,
        ctx.orgUuid,
        rows.map((r) => r.uuid),
      )
    : new Map<string, number>()
  return c.json(
    list(
      rows.map((sa) => ({
        ...serviceAccountJson(sa),
        object: 'serviceAccountSecretsDetails',
        accessToSecrets: counts.get(sa.uuid) ?? 0,
      })),
    ),
  )
})

/** Loads a machine account and checks the caller (a member) has `need` on it. */
async function serviceAccountFor(c: Ctx, db: Db, need: 'read' | 'write', name = 'id') {
  const sa = await findServiceAccount(db, param(c, name))
  const ctx = await ctxFor(c, db, sa.organizationUuid)
  requireUser(ctx)
  check(serviceAccountAccess(ctx, sa.uuid), need, 'Service account')
  return { sa, ctx }
}

secretsManager.post('/api/service-accounts/delete', async (c) =>
  bulkDelete(
    c,
    await parseBody(c, idList),
    (db, ids) =>
      inChunks(ids, (part) =>
        db
          .select()
          .from(schema.smServiceAccounts)
          .where(inArray(schema.smServiceAccounts.uuid, part)),
      ),
    (ctx, sa) => serviceAccountAccess(ctx, sa.uuid).write,
    (db, ctx, rows) =>
      rows.flatMap((sa) => [
        db.delete(schema.smServiceAccounts).where(eq(schema.smServiceAccounts.uuid, sa.uuid)),
        eventStatement(db, c, {
          type: EventType.ServiceAccountDeleted,
          organizationUuid: ctx.orgUuid,
          grantedServiceAccountUuid: sa.uuid,
        }),
      ]),
  ),
)

secretsManager.get('/api/service-accounts/:id', async (c) => {
  const { sa } = await serviceAccountFor(c, db_(c), 'read')
  return c.json(serviceAccountJson(sa))
})

secretsManager.put('/api/service-accounts/:id', async (c) => {
  const body = await parseBody(c, nameSchema)
  const db = db_(c)
  const { sa, ctx } = await serviceAccountFor(c, db, 'write')
  const now = Date.now()
  await batch(db, [
    db
      .update(schema.smServiceAccounts)
      .set({ name: body.name, updatedAt: now })
      .where(eq(schema.smServiceAccounts.uuid, sa.uuid)),
    bumpSecretsRevision(db, ctx.orgUuid, now),
  ])
  return c.json(serviceAccountJson(await findServiceAccount(db, sa.uuid)))
})

secretsManager.get('/api/service-accounts/:id/access-tokens', async (c) => {
  const db = db_(c)
  const { sa, ctx } = await serviceAccountFor(c, db, 'write')
  const notModified = await privateEtag(c, ctx, `service-account-tokens:${sa.uuid}`)
  if (notModified) return notModified
  const t = schema.smAccessTokens
  const rows = await db
    .select({
      uuid: t.uuid,
      name: t.name,
      expiresAt: t.expiresAt,
      createdAt: t.createdAt,
      updatedAt: t.updatedAt,
    })
    .from(schema.smAccessTokens)
    .where(eq(schema.smAccessTokens.serviceAccountUuid, sa.uuid))
  return c.json(list(rows.map(accessTokenJson)))
})

/**
 * A token hands out everything the machine account can reach, so a non-admin may mint one only
 * when they hold at least the read or write access it has on every project and secret (TASKS #220, #409).
 */
async function assertCanReachEverything(db: Db, ctx: SmContext, saUuid: string) {
  if (ctx.admin) return
  const policies = await db
    .select()
    .from(schema.smAccessPolicies)
    .where(eq(schema.smAccessPolicies.serviceAccountUuid, saUuid))
  const secretIds = policies.flatMap((p) => (p.grantedSecretUuid ? [p.grantedSecretUuid] : []))
  const projectsOf = await projectsOfSecrets(db, secretIds)
  for (const p of policies) {
    const have = p.grantedProjectUuid
      ? projectAccess(ctx, p.grantedProjectUuid)
      : p.grantedSecretUuid
        ? secretAccess(
            ctx,
            p.grantedSecretUuid,
            (projectsOf.get(p.grantedSecretUuid) ?? []).map((x) => x.id),
          )
        : null
    // The token may never write where its creator cannot.
    if (have && !(have.read && (!p.write || have.write))) throw forbidden()
  }
}

const tokenSchema = z.object({
  name: enc(1000),
  encryptedPayload: enc(10_000),
  key: enc(10_000),
  expireAt: z.string().nullish(),
})

secretsManager.post('/api/service-accounts/:id/access-tokens', async (c) => {
  const body = await parseBody(c, tokenSchema)
  const db = db_(c)
  const { sa, ctx } = await serviceAccountFor(c, db, 'write')
  await assertCanReachEverything(db, ctx, sa.uuid)
  let expiresAt: number | null = null
  if (body.expireAt) {
    expiresAt = Date.parse(body.expireAt)
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
      throw new ApiError(400, 'The request is invalid.', {
        expireAt: ['Expiration must be in the future.'],
      })
    }
  }
  const now = Date.now()
  const uuid = crypto.randomUUID()
  const clientSecret = newClientSecret()
  await batch(db, [
    db.insert(schema.smAccessTokens).values({
      uuid,
      serviceAccountUuid: sa.uuid,
      name: body.name,
      clientSecretHash: await sha256B64u(clientSecret),
      encryptedPayload: body.encryptedPayload,
      key: body.key,
      expiresAt,
      createdAt: now,
      updatedAt: now,
    }),
    bumpSecretsRevision(db, ctx.orgUuid, now),
  ])
  const t = accessTokenJson({ uuid, name: body.name, expiresAt, createdAt: now, updatedAt: now })
  // The client secret is shown once; only its hash is stored.
  return c.json({
    object: 'accessTokenCreation',
    id: t.id,
    name: t.name,
    clientSecret,
    expireAt: t.expireAt,
    creationDate: t.creationDate,
    revisionDate: t.revisionDate,
  })
})

secretsManager.post('/api/service-accounts/:id/access-tokens/revoke', async (c) => {
  const { ids } = await parseBody(c, z.object({ ids: idList }))
  const db = db_(c)
  const { sa, ctx } = await serviceAccountFor(c, db, 'write')
  const uuids = [...new Set(ids.filter(isUuid).map((s) => s.toLowerCase()))]
  if (uuids.length) {
    await batch(db, [
      ...chunk(uuids).map((part) =>
        db
          .delete(schema.smAccessTokens)
          .where(
            and(
              eq(schema.smAccessTokens.serviceAccountUuid, sa.uuid),
              inArray(schema.smAccessTokens.uuid, part),
            ),
          ),
      ),
      bumpSecretsRevision(db, ctx.orgUuid, Date.now()),
    ])
  }
  return c.body(null, 200)
})

// ----- access policies -----

async function memberNames(db: Db, orgUuid: string) {
  const uo = schema.usersOrganizations
  const rows = await db
    .select({ m: uo, name: schema.users.name, email: schema.users.email })
    .from(uo)
    .leftJoin(schema.users, eq(schema.users.uuid, uo.userUuid))
    .where(eq(uo.organizationUuid, orgUuid))
  return new Map(rows.map((r) => [r.m.uuid, { ...r, label: r.name || r.email || r.m.email || '' }]))
}

async function groupNames(db: Db, orgUuid: string) {
  const rows = await db
    .select()
    .from(schema.groups)
    .where(eq(schema.groups.organizationUuid, orgUuid))
  return new Map(rows.map((g) => [g.uuid, g.name]))
}

async function policiesOn(db: Db, orgUuid: string, granted: Granted) {
  return db
    .select()
    .from(schema.smAccessPolicies)
    .where(and(grantedColumn(granted), eq(schema.smAccessPolicies.organizationUuid, orgUuid)))
}

async function peoplePoliciesJson(db: Db, ctx: SmContext, policies: Policy[], object: string) {
  const members = await memberNames(db, ctx.orgUuid)
  const groups = await groupNames(db, ctx.orgUuid)
  const mine = await callerGroups(db, ctx)
  return {
    object,
    userAccessPolicies: policies
      .filter((p) => p.organizationUserUuid)
      .map((p) => ({
        object: 'userAccessPolicy',
        read: p.read,
        write: p.write,
        organizationUserId: p.organizationUserUuid,
        organizationUserName: members.get(p.organizationUserUuid as string)?.label ?? null,
        currentUser: p.organizationUserUuid === ctx.memberUuid,
      })),
    groupAccessPolicies: policies
      .filter((p) => p.groupUuid)
      .map((p) => ({
        object: 'groupAccessPolicy',
        read: p.read,
        write: p.write,
        groupId: p.groupUuid,
        groupName: groups.get(p.groupUuid as string) ?? null,
        currentUserInGroup: mine.has(p.groupUuid as string),
      })),
  }
}

async function serviceAccountPoliciesJson(db: Db, ctx: SmContext, policies: Policy[]) {
  const sas = await db
    .select()
    .from(schema.smServiceAccounts)
    .where(eq(schema.smServiceAccounts.organizationUuid, ctx.orgUuid))
  const names = new Map(sas.map((s) => [s.uuid, s.name]))
  return policies
    .filter((p) => p.serviceAccountUuid)
    .map((p) => ({
      object: 'serviceAccountAccessPolicy',
      read: p.read,
      write: p.write,
      serviceAccountId: p.serviceAccountUuid,
      serviceAccountName: names.get(p.serviceAccountUuid as string) ?? null,
    }))
}

const peopleSchema = z.object({
  userAccessPolicyRequests: policyList,
  groupAccessPolicyRequests: policyList,
})

/** Loads a project for policy management: members only, read to view and write to change. */
async function projectFor(c: Ctx, db: Db, need: 'read' | 'write') {
  const p = await findProject(db, param(c, 'id'))
  const ctx = await ctxFor(c, db, p.organizationUuid)
  requireUser(ctx)
  // F2 Case 2: Audit denials on bound projects before returning 403/404.
  await assertNamespaceAccessAudited(db, ctx, [p.uuid], need, need === 'write' ? 'update' : 'read')
  const rw = projectAccess(ctx, p.uuid)
  if ((!rw.read && !rw.write) || (need === 'write' && !rw.write)) {
    await recordNamespaceSecretAudit(
      db,
      ctx,
      [p.uuid],
      'access_denied',
      need === 'write' ? 'update' : 'read',
      'denied',
      !rw.read && !rw.write ? 'base_policy_missing' : 'project_write_denied',
    )
  }
  check(rw, need, 'Project')
  return { p, ctx }
}

secretsManager.get('/api/projects/:id/access-policies/people', async (c) => {
  const db = db_(c)
  const { p, ctx } = await projectFor(c, db, 'read')
  const policies = await policiesOn(db, ctx.orgUuid, { project: p.uuid })
  return c.json(await peoplePoliciesJson(db, ctx, policies, 'projectPeopleAccessPolicies'))
})

secretsManager.put('/api/projects/:id/access-policies/people', async (c) => {
  const body = await parseBody(c, peopleSchema)
  const db = db_(c)
  const { p, ctx } = await projectFor(c, db, 'write')
  const now = Date.now()
  const users = await replacePolicies(
    db,
    ctx,
    { project: p.uuid },
    'user',
    body.userAccessPolicyRequests ?? [],
    now,
  )
  const groups = await replacePolicies(
    db,
    ctx,
    { project: p.uuid },
    'group',
    body.groupAccessPolicyRequests ?? [],
    now,
  )
  await batch(db, [
    ...users.statements,
    ...groups.statements,
    bumpSecretsRevision(db, ctx.orgUuid, now),
    ...namespaceSecretAuditStatements(
      db,
      ctx,
      [p.uuid],
      'secret_write',
      'update',
      'allowed',
      'project_people_policies_updated',
    ),
  ])
  const policies = await policiesOn(db, ctx.orgUuid, { project: p.uuid })
  return c.json(await peoplePoliciesJson(db, ctx, policies, 'projectPeopleAccessPolicies'))
})

secretsManager.get('/api/projects/:id/access-policies/service-accounts', async (c) => {
  const db = db_(c)
  const { p, ctx } = await projectFor(c, db, 'read')
  const policies = await policiesOn(db, ctx.orgUuid, { project: p.uuid })
  return c.json({
    object: 'projectServiceAccountsAccessPolicies',
    serviceAccountAccessPolicies: await serviceAccountPoliciesJson(db, ctx, policies),
  })
})

secretsManager.put('/api/projects/:id/access-policies/service-accounts', async (c) => {
  const body = await parseBody(c, z.object({ serviceAccountAccessPolicyRequests: policyList }))
  const db = db_(c)
  const { p, ctx } = await projectFor(c, db, 'write')
  const now = Date.now()
  const r = await replacePolicies(
    db,
    ctx,
    { project: p.uuid },
    'serviceAccount',
    body.serviceAccountAccessPolicyRequests ?? [],
    now,
  )
  await batch(db, [
    ...r.statements,
    bumpSecretsRevision(db, ctx.orgUuid, now),
    ...namespaceSecretAuditStatements(
      db,
      ctx,
      [p.uuid],
      'secret_write',
      'update',
      'allowed',
      'project_sa_policies_updated',
    ),
  ])
  const policies = await policiesOn(db, ctx.orgUuid, { project: p.uuid })
  return c.json({
    object: 'projectServiceAccountsAccessPolicies',
    serviceAccountAccessPolicies: await serviceAccountPoliciesJson(db, ctx, policies),
  })
})

secretsManager.get('/api/secrets/:secretId/access-policies', async (c) => {
  const db = db_(c)
  const s = await findSecret(db, param(c, 'secretId'))
  const ctx = await ctxFor(c, db, s.organizationUuid)
  requireUser(ctx)
  check(await secretResponse(db, ctx, s), 'read', 'Secret')
  const policies = await policiesOn(db, ctx.orgUuid, { secret: s.uuid })
  return c.json({
    ...(await peoplePoliciesJson(db, ctx, policies, 'secretAccessPolicies')),
    serviceAccountAccessPolicies: await serviceAccountPoliciesJson(db, ctx, policies),
  })
})

secretsManager.get('/api/service-accounts/:id/access-policies/people', async (c) => {
  const db = db_(c)
  const { sa, ctx } = await serviceAccountFor(c, db, 'read')
  const policies = await policiesOn(db, ctx.orgUuid, { serviceAccount: sa.uuid })
  return c.json(await peoplePoliciesJson(db, ctx, policies, 'serviceAccountPeopleAccessPolicies'))
})

secretsManager.put('/api/service-accounts/:id/access-policies/people', async (c) => {
  const body = await parseBody(c, peopleSchema)
  const db = db_(c)
  const { sa, ctx } = await serviceAccountFor(c, db, 'write')
  const now = Date.now()
  const users = await replacePolicies(
    db,
    ctx,
    { serviceAccount: sa.uuid },
    'user',
    body.userAccessPolicyRequests ?? [],
    now,
  )
  const groups = await replacePolicies(
    db,
    ctx,
    { serviceAccount: sa.uuid },
    'group',
    body.groupAccessPolicyRequests ?? [],
    now,
  )
  const ev = (type: number, field: 'organizationUserUuid' | 'groupUuid', id: string) =>
    eventStatement(db, c, {
      type,
      organizationUuid: ctx.orgUuid,
      grantedServiceAccountUuid: sa.uuid,
      [field]: id,
    })
  await batch(db, [
    ...users.statements,
    ...groups.statements,
    ...users.added.map((id) => ev(EventType.ServiceAccountUserAdded, 'organizationUserUuid', id)),
    ...users.removed.map((id) =>
      ev(EventType.ServiceAccountUserRemoved, 'organizationUserUuid', id),
    ),
    ...groups.added.map((id) => ev(EventType.ServiceAccountGroupAdded, 'groupUuid', id)),
    ...groups.removed.map((id) => ev(EventType.ServiceAccountGroupRemoved, 'groupUuid', id)),
    bumpSecretsRevision(db, ctx.orgUuid, now),
  ])
  const policies = await policiesOn(db, ctx.orgUuid, { serviceAccount: sa.uuid })
  return c.json(await peoplePoliciesJson(db, ctx, policies, 'serviceAccountPeopleAccessPolicies'))
})

async function grantedPoliciesJson(db: Db, ctx: SmContext, saUuid: string) {
  const policies = await db
    .select({ p: schema.smAccessPolicies, name: schema.smProjects.name })
    .from(schema.smAccessPolicies)
    .innerJoin(
      schema.smProjects,
      eq(schema.smProjects.uuid, schema.smAccessPolicies.grantedProjectUuid),
    )
    .where(eq(schema.smAccessPolicies.serviceAccountUuid, saUuid))
  return {
    object: 'serviceAccountGrantedPoliciesPermissionDetails',
    grantedProjectPolicies: policies.map(({ p, name }) => ({
      object: 'grantedProjectAccessPolicyPermissionDetails',
      accessPolicy: {
        object: 'grantedProjectAccessPolicy',
        read: p.read,
        write: p.write,
        grantedProjectId: p.grantedProjectUuid,
        grantedProjectName: name,
      },
      hasPermission: projectAccess(ctx, p.grantedProjectUuid as string).write,
    })),
  }
}

secretsManager.get('/api/service-accounts/:id/granted-policies', async (c) => {
  const db = db_(c)
  const { sa, ctx } = await serviceAccountFor(c, db, 'read')
  return c.json(await grantedPoliciesJson(db, ctx, sa.uuid))
})

/**
 * Replaces the projects granted to a machine account. Only projects the caller can write may be
 * added, changed or removed; grants on other projects are kept as they are.
 */
secretsManager.put('/api/service-accounts/:id/granted-policies', async (c) => {
  const body = await parseBody(
    c,
    z.object({
      projectGrantedPolicyRequests: z
        .array(z.object({ grantedId: z.string(), read: z.boolean(), write: z.boolean() }))
        .max(MAX_BULK)
        .nullish(),
    }),
  )
  const db = db_(c)
  const { sa, ctx } = await serviceAccountFor(c, db, 'write')
  const requests = new Map(
    (body.projectGrantedPolicyRequests ?? []).map((r) => [r.grantedId.toLowerCase(), r]),
  )
  const ids = [...requests.keys()]
  if (!ids.every(isUuid)) throw new ApiError(400, 'Invalid project id.')
  const projects = await inChunks(ids, (part) =>
    db.select().from(schema.smProjects).where(inArray(schema.smProjects.uuid, part)),
  )
  if (projects.length !== ids.length || projects.some((p) => p.organizationUuid !== ctx.orgUuid)) {
    throw notFound('Project')
  }
  await assertNamespaceAccessAudited(db, ctx, ids, 'write', 'update')
  for (const p of projects) {
    const rw = projectAccess(ctx, p.uuid)
    if (!rw.write) {
      await recordNamespaceSecretAudit(
        db,
        ctx,
        [p.uuid],
        'access_denied',
        'update',
        'denied',
        !rw.read ? 'base_policy_missing' : 'project_write_denied',
      )
    }
    check(rw, 'write', 'Project')
  }
  const existing = await db
    .select()
    .from(schema.smAccessPolicies)
    .where(eq(schema.smAccessPolicies.serviceAccountUuid, sa.uuid))
  const now = Date.now()
  const statements: unknown[] = []
  const touchedProjectIds = new Set<string>(ids)
  for (const p of existing) {
    if (!p.grantedProjectUuid || !projectAccess(ctx, p.grantedProjectUuid).write) continue
    touchedProjectIds.add(p.grantedProjectUuid)
    statements.push(
      db.delete(schema.smAccessPolicies).where(eq(schema.smAccessPolicies.uuid, p.uuid)),
    )
  }
  for (const [id, r] of requests) {
    if (!r.read && !r.write) continue
    statements.push(
      db.insert(schema.smAccessPolicies).values({
        uuid: crypto.randomUUID(),
        organizationUuid: ctx.orgUuid,
        serviceAccountUuid: sa.uuid,
        grantedProjectUuid: id,
        read: r.read || r.write,
        write: r.write,
        createdAt: now,
        updatedAt: now,
      }),
    )
  }
  await batch(db, [
    ...statements,
    bumpSecretsRevision(db, ctx.orgUuid, now),
    ...namespaceSecretAuditStatements(
      db,
      ctx,
      [...touchedProjectIds],
      'secret_write',
      'update',
      'allowed',
      'service_account_policies_updated',
    ),
  ])
  return c.json(await grantedPoliciesJson(db, ctx, sa.uuid))
})

// ----- potential grantees -----

async function callerGroups(db: Db, ctx: SmContext) {
  const rows = ctx.memberUuid ? await memberGroups(db, ctx.memberUuid) : []
  return new Set(rows.map((r) => r.id))
}

const grantee = (
  id: string,
  name: string | null,
  type: string,
  extra: { email?: string | null; currentUser?: boolean; currentUserInGroup?: boolean } = {},
) => ({
  object: 'potentialGrantee',
  id,
  name,
  type,
  email: extra.email ?? null,
  currentUserInGroup: extra.currentUserInGroup ?? null,
  currentUser: extra.currentUser ?? null,
})

secretsManager.get(
  '/api/organizations/:orgId/access-policies/people/potential-grantees',
  async (c) => {
    const db = db_(c)
    const ctx = await ctxFor(c, db, param(c, 'orgId'))
    requireUser(ctx)
    const members = [...(await memberNames(db, ctx.orgUuid)).values()].filter(
      (r) => r.m.accessSecretsManager && r.m.status === Status.Confirmed,
    )
    const groups = await groupNames(db, ctx.orgUuid)
    const mine = await callerGroups(db, ctx)
    return c.json(
      list([
        ...members.map((r) =>
          grantee(r.m.uuid, r.name ?? null, 'user', {
            email: r.email ?? r.m.email,
            currentUser: r.m.uuid === ctx.memberUuid,
          }),
        ),
        ...[...groups].map(([id, name]) =>
          grantee(id, name, 'group', { currentUserInGroup: mine.has(id) }),
        ),
      ]),
    )
  },
)

secretsManager.get(
  '/api/organizations/:orgId/access-policies/service-accounts/potential-grantees',
  async (c) => {
    const db = db_(c)
    const ctx = await ctxFor(c, db, param(c, 'orgId'))
    requireUser(ctx)
    const rows = await db
      .select()
      .from(schema.smServiceAccounts)
      .where(eq(schema.smServiceAccounts.organizationUuid, ctx.orgUuid))
    return c.json(
      list(
        rows
          .filter((sa) => serviceAccountAccess(ctx, sa.uuid).read)
          .map((sa) => grantee(sa.uuid, sa.name, 'serviceAccount')),
      ),
    )
  },
)

secretsManager.get(
  '/api/organizations/:orgId/access-policies/projects/potential-grantees',
  async (c) => {
    const db = db_(c)
    const ctx = await ctxFor(c, db, param(c, 'orgId'))
    requireUser(ctx)
    const rows = await db
      .select()
      .from(schema.smProjects)
      .where(eq(schema.smProjects.organizationUuid, ctx.orgUuid))
    return c.json(
      list(
        rows
          .filter((p) => projectAccess(ctx, p.uuid).write)
          .map((p) => grantee(p.uuid, p.name, 'project')),
      ),
    )
  },
)

// ----- counts -----

secretsManager.get('/api/organizations/:orgId/sm-counts', async (c) => {
  const db = db_(c)
  const orgUuid = param(c, 'orgId')
  const ctx = await ctxFor(c, db, orgUuid)
  requireUser(ctx)
  const notModified = await privateEtag(c, ctx, 'organization-counts')
  if (notModified) return notModified
  const p = schema.smProjects
  const sa = schema.smServiceAccounts
  const s = schema.smSecrets
  const links = schema.smSecretsProjects
  if (ctx.admin) {
    const [projects, secrets, accounts] = await db.batch([
      db.select({ n: count() }).from(p).where(eq(p.organizationUuid, orgUuid)),
      db.select({ n: count() }).from(s).where(liveSecrets(orgUuid)),
      db.select({ n: count() }).from(sa).where(eq(sa.organizationUuid, orgUuid)),
    ])
    return c.json({
      object: 'organizationCounts',
      projects: projects[0]?.n ?? 0,
      secrets: secrets[0]?.n ?? 0,
      serviceAccounts: accounts[0]?.n ?? 0,
    })
  }
  // Include unlinked direct grants. Count a secret once even when several grants apply.
  const [projects, sas, rows] = await db.batch([
    db.select({ uuid: p.uuid }).from(p).where(eq(p.organizationUuid, orgUuid)),
    db.select({ uuid: sa.uuid }).from(sa).where(eq(sa.organizationUuid, orgUuid)),
    db
      .select({ id: s.uuid, project: links.projectUuid })
      .from(s)
      .leftJoin(links, eq(links.secretUuid, s.uuid))
      .where(liveSecrets(orgUuid)),
  ])
  const visible = new Set<string>()
  for (const { id, project } of rows) {
    if (secretAccess(ctx, id, project ? [project] : []).read) visible.add(id)
  }
  return c.json({
    object: 'organizationCounts',
    projects: projects.filter((p) => projectAccess(ctx, p.uuid).read).length,
    secrets: visible.size,
    serviceAccounts: sas.filter((s) => serviceAccountAccess(ctx, s.uuid).read).length,
  })
})

// Directory, SCIM and account deletions can cascade to grants outside Secrets Manager.
// Bind the live grant counts to the tag, using the same indexed lookup as the resource.
async function grantCounts(db: Db, kind: 'project' | 'service-account', id: string) {
  const ap = schema.smAccessPolicies
  const target = kind === 'project' ? schema.smProjects : schema.smServiceAccounts
  const granted = kind === 'project' ? ap.grantedProjectUuid : ap.grantedServiceAccountUuid
  const [row] = await db
    .select({
      orgUuid: target.organizationUuid,
      people: count(sql`coalesce(${ap.organizationUserUuid}, ${ap.groupUuid})`),
      accounts: count(ap.serviceAccountUuid),
    })
    .from(target)
    .leftJoin(ap, and(eq(granted, target.uuid), eq(ap.organizationUuid, target.organizationUuid)))
    .where(eq(target.uuid, id))
    .groupBy(target.uuid)
  if (!row) throw notFound(kind === 'project' ? 'Project' : 'Service account')
  return row
}

secretsManager.get('/api/projects/:projectId/sm-counts', async (c) => {
  const db = db_(c)
  const id = param(c, 'projectId')
  const { orgUuid, people, accounts } = await grantCounts(db, 'project', id)
  const ctx = await ctxFor(c, db, orgUuid)
  requireUser(ctx)
  check(projectAccess(ctx, id), 'read', 'Project')
  const notModified = await privateEtag(c, ctx, `project-counts:${id}:${people}:${accounts}`)
  if (notModified) return notModified
  // Project read access includes every live secret linked to that project.
  const links = schema.smSecretsProjects
  const [secrets] = await db
    .select({ n: count() })
    .from(links)
    .innerJoin(schema.smSecrets, eq(schema.smSecrets.uuid, links.secretUuid))
    .where(and(eq(links.projectUuid, id), liveSecrets(ctx.orgUuid)))
  return c.json({
    object: 'projectCounts',
    secrets: secrets?.n ?? 0,
    people,
    serviceAccounts: accounts,
  })
})

secretsManager.get('/api/service-accounts/:serviceAccountId/sm-counts', async (c) => {
  const db = db_(c)
  const id = param(c, 'serviceAccountId')
  const { orgUuid, people } = await grantCounts(db, 'service-account', id)
  const ctx = await ctxFor(c, db, orgUuid)
  requireUser(ctx)
  check(serviceAccountAccess(ctx, id), 'read', 'Service account')
  const notModified = await privateEtag(c, ctx, `service-account-counts:${id}:${people}`)
  if (notModified) return notModified
  const ap = schema.smAccessPolicies
  const tokens = schema.smAccessTokens
  const [granted, keys] = await db.batch([
    db
      .select({ n: count() })
      .from(ap)
      .where(
        and(
          eq(ap.serviceAccountUuid, id),
          eq(ap.organizationUuid, ctx.orgUuid),
          isNotNull(ap.grantedProjectUuid),
        ),
      ),
    db.select({ n: count() }).from(tokens).where(eq(tokens.serviceAccountUuid, id)),
  ])
  return c.json({
    object: 'serviceAccountCounts',
    projects: granted[0]?.n ?? 0,
    people,
    accessTokens: keys[0]?.n ?? 0,
  })
})

// ----- events -----

secretsManager.get('/api/sm/events/service-accounts/:serviceAccountId', async (c) => {
  const db = db_(c)
  const { sa } = await serviceAccountFor(c, db, 'read', 'serviceAccountId')
  return c.json(
    await listEvents(
      db,
      c,
      or(
        eq(schema.events.serviceAccountUuid, sa.uuid),
        eq(schema.events.grantedServiceAccountUuid, sa.uuid),
      ),
    ),
  )
})

/** Events of one Secrets Manager object, scoped to the organisation in the path. */
async function objectEvents(c: Ctx, orgUuid: string, where: ReturnType<typeof eq>) {
  return c.json(
    await listEvents(db_(c), c, and(eq(schema.events.organizationUuid, orgUuid), where)),
  )
}

secretsManager.get('/api/organization/:orgId/projects/:id/events', async (c) => {
  const { p, ctx } = await projectFor(c, db_(c), 'read')
  if (p.organizationUuid !== param(c, 'orgId')) throw notFound('Project')
  return objectEvents(c, ctx.orgUuid, eq(schema.events.projectUuid, p.uuid))
})

secretsManager.get('/api/organization/:orgId/secrets/:id/events', async (c) => {
  const db = db_(c)
  // Trashed secrets keep their history, so this looks the row up directly.
  const [s] = await db
    .select()
    .from(schema.smSecrets)
    .where(
      and(
        eq(schema.smSecrets.uuid, param(c, 'id')),
        eq(schema.smSecrets.organizationUuid, param(c, 'orgId')),
      ),
    )
  if (!s) throw notFound('Secret')
  const ctx = await ctxFor(c, db, s.organizationUuid)
  requireUser(ctx)
  const projects = (await projectsOfSecrets(db, [s.uuid])).get(s.uuid) ?? []
  check(
    secretAccess(
      ctx,
      s.uuid,
      projects.map((p) => p.id),
    ),
    'read',
    'Secret',
  )
  return objectEvents(c, ctx.orgUuid, eq(schema.events.secretUuid, s.uuid))
})

secretsManager.get('/api/organization/:orgId/service-account/:id/events', async (c) => {
  const { sa, ctx } = await serviceAccountFor(c, db_(c), 'read')
  if (sa.organizationUuid !== param(c, 'orgId')) throw notFound('Service account')
  return objectEvents(
    c,
    ctx.orgUuid,
    or(
      eq(schema.events.serviceAccountUuid, sa.uuid),
      eq(schema.events.grantedServiceAccountUuid, sa.uuid),
    ) as ReturnType<typeof eq>,
  )
})

// ----- trash -----

/** Trashed secrets of the organisation the caller may change, with their projects. Members only. */
async function trashedSecrets(db: Db, ctx: SmContext) {
  if (ctx.actor.kind !== 'user') throw forbidden()
  const rows = await db
    .select()
    .from(schema.smSecrets)
    .where(
      and(
        eq(schema.smSecrets.organizationUuid, ctx.orgUuid),
        isNotNull(schema.smSecrets.deletedAt),
      ),
    )
  const projects = await projectsOfSecrets(
    db,
    rows.map((s) => s.uuid),
  )
  return rows
    .map((s) => {
      const p = projects.get(s.uuid) ?? []
      return {
        s,
        projects: p,
        rw: secretAccess(
          ctx,
          s.uuid,
          p.map((x) => x.id),
        ),
      }
    })
    .filter((x) => x.rw.write)
}

secretsManager.get('/api/secrets/:orgId/trash', async (c) => {
  const db = db_(c)
  const ctx = await ctxFor(c, db, param(c, 'orgId'))
  const rows = await trashedSecrets(db, ctx)
  return c.json({
    object: 'SecretsWithProjectsList',
    secrets: rows.map((r) => secretListJson(r.s, r.projects, r.rw)),
    projects: [
      ...new Map(rows.flatMap((r) => r.projects).map((p) => [p.id, p] as const)).values(),
    ].filter((p) => projectAccess(ctx, p.id).read),
  })
})

/** Resolves the requested ids to trashed secrets the caller may change; anything else is a 404. */
async function trashSelection(c: Ctx, need: 'write' | 'delete') {
  const ids = await parseBody(c, idList)
  const db = db_(c)
  const ctx = await ctxFor(c, db, param(c, 'orgId'))
  const uuids = [...new Set(ids.map((s) => s.toLowerCase()))]
  const trashedInOrg = await inChunks(uuids, (part) =>
    db
      .select({ uuid: schema.smSecrets.uuid })
      .from(schema.smSecrets)
      .where(
        and(
          inArray(schema.smSecrets.uuid, part),
          eq(schema.smSecrets.organizationUuid, ctx.orgUuid),
          isNotNull(schema.smSecrets.deletedAt),
        ),
      ),
  )
  const orgUuids = trashedInOrg.map((r) => r.uuid)
  const projectsMap = await projectsOfSecrets(db, orgUuids)
  // F2 Case 3: Audit namespace denials BEFORE throwing 404/403.
  for (const id of orgUuids) {
    await assertNamespaceAccessAudited(
      db,
      ctx,
      (projectsMap.get(id) ?? []).map((p) => p.id),
      need,
      need === 'delete' ? 'delete' : 'update',
    )
  }
  const byId = new Map((await trashedSecrets(db, ctx)).map((r) => [r.s.uuid, r.s]))
  if (!uuids.every((id) => byId.has(id))) {
    await recordNamespaceSecretAudit(
      db,
      ctx,
      orgUuids.flatMap((id) => (projectsMap.get(id) ?? []).map((p) => p.id)),
      'access_denied',
      need === 'delete' ? 'delete' : 'update',
      'denied',
      'trash_access_denied',
    )
    throw notFound('Secret')
  }
  return { db, ctx, uuids, projectsMap }
}

secretsManager.post('/api/secrets/:orgId/trash/empty', async (c) => {
  const { db, ctx, uuids, projectsMap } = await trashSelection(c, 'delete')
  const now = Date.now()
  await batch(db, [
    ...uuids.flatMap((id) => [
      db.delete(schema.smSecrets).where(eq(schema.smSecrets.uuid, id)),
      eventStatement(db, c, {
        type: EventType.SecretPermanentlyDeleted,
        organizationUuid: ctx.orgUuid,
        secretUuid: id,
        ...actorEventFields(ctx),
      }),
    ]),
    bumpSecretsRevision(db, ctx.orgUuid, now),
    ...namespaceSecretAuditStatements(
      db,
      ctx,
      uuids.flatMap((id) => (projectsMap.get(id) ?? []).map((p) => p.id)),
      'secret_delete',
      'delete',
      'allowed',
      'trash_emptied',
    ),
  ])
  return c.body(null, 200)
})

secretsManager.post('/api/secrets/:orgId/trash/restore', async (c) => {
  const { db, ctx, uuids, projectsMap } = await trashSelection(c, 'write')
  const now = Date.now()
  await batch(db, [
    ...uuids.flatMap((id) => [
      db
        .update(schema.smSecrets)
        .set({ deletedAt: null, updatedAt: now })
        .where(eq(schema.smSecrets.uuid, id)),
      eventStatement(db, c, {
        type: EventType.SecretRestored,
        organizationUuid: ctx.orgUuid,
        secretUuid: id,
        ...actorEventFields(ctx),
      }),
    ]),
    bumpSecretsRevision(db, ctx.orgUuid, now),
    ...namespaceSecretAuditStatements(
      db,
      ctx,
      uuids.flatMap((id) => (projectsMap.get(id) ?? []).map((p) => p.id)),
      'secret_write',
      'update',
      'allowed',
      'trash_restored',
    ),
  ])
  return c.body(null, 200)
})

// ----- secret versions (TASKS #224) -----

/** Ids per get-by-ids call; each distinct secret costs an access check. */
const MAX_VERSION_IDS = 100

const versionRows = (db: Db, where: ReturnType<typeof eq>) =>
  db
    .select({
      v: schema.smSecretVersions,
      userName: schema.users.name,
      accountName: schema.smServiceAccounts.name,
    })
    .from(schema.smSecretVersions)
    .leftJoin(
      schema.usersOrganizations,
      eq(schema.usersOrganizations.uuid, schema.smSecretVersions.editorOrganizationUserUuid),
    )
    .leftJoin(schema.users, eq(schema.users.uuid, schema.usersOrganizations.userUuid))
    .leftJoin(
      schema.smServiceAccounts,
      eq(schema.smServiceAccounts.uuid, schema.smSecretVersions.editorServiceAccountUuid),
    )
    .where(where)
    .orderBy(desc(schema.smSecretVersions.versionDate), desc(sql`${schema.smSecretVersions}.rowid`))

type VersionRow = Awaited<ReturnType<typeof versionRows>>[number]

const versionJson = (r: VersionRow) => ({
  object: 'secretVersion',
  id: r.v.uuid,
  secretId: r.v.secretUuid,
  value: r.v.value,
  versionDate: new Date(r.v.versionDate).toISOString(),
  editorServiceAccountId: r.v.editorServiceAccountUuid,
  editorOrganizationUserId: r.v.editorOrganizationUserUuid,
  editorOrganizationUserName: r.userName ?? null,
  editorServiceAccountName: r.accountName ?? null,
})

/** The caller's context for the secret's organisation, with 404 unless they hold `need` on it. */
async function secretFor(c: Ctx, db: Db, secretUuid: string, need: 'read' | 'write' | 'delete') {
  const s = await findSecret(db, secretUuid)
  const ctx = await ctxFor(c, db, s.organizationUuid)
  const projects = (await projectsOfSecrets(db, [s.uuid])).get(s.uuid) ?? []
  const projectIds = projects.map((p) => p.id)
  await assertNamespaceAccessAudited(db, ctx, projectIds, need, need)
  if (need === 'read') {
    await assertProxyOnlyAccessAudited(db, ctx, s.key, projectIds, s.proxyOnly)
  }
  const rw = secretAccess(ctx, s.uuid, projectIds, s.key, s.proxyOnly)
  const effNeed = need === 'delete' ? 'write' : need
  if ((!rw.read && !rw.write) || (effNeed === 'write' && !rw.write)) {
    await recordNamespaceSecretAudit(
      db,
      ctx,
      projectIds,
      'access_denied',
      need,
      'denied',
      !rw.read && !rw.write ? 'base_policy_missing' : 'secret_write_denied',
    )
  }
  check(rw, effNeed, 'Secret')
  return { s, ctx, projectIds }
}

secretsManager.get('/api/secrets/:id/versions', async (c) => {
  const db = db_(c)
  const { s, ctx, projectIds } = await secretFor(c, db, param(c, 'id'), 'read')
  const rows = await versionRows(db, eq(schema.smSecretVersions.secretUuid, s.uuid))
  await recordNamespaceSecretAudit(
    db,
    ctx,
    projectIds,
    'secret_version',
    'read',
    'allowed',
    'secret_versions_listed',
  )
  return c.json(list(rows.map(versionJson)))
})

/** Loads versions by id; every one must exist and be readable (or writable) by the caller. */
async function versionsByIds(
  c: Ctx,
  db: Db,
  ids: string[],
  need: 'read' | 'write' | 'delete',
  deferAudit = false,
) {
  const uuids = [...new Set(ids.map((i) => i.toLowerCase()))]
  if (!uuids.every(isUuid)) throw notFound('Secret version')
  const rows = await inChunks(uuids, (part) =>
    versionRows(db, inArray(schema.smSecretVersions.uuid, part)),
  )
  if (rows.length !== uuids.length) throw notFound('Secret version')
  const auditStmts: unknown[] = []
  for (const secretUuid of new Set(rows.map((r) => r.v.secretUuid))) {
    const { ctx, projectIds } = await secretFor(c, db, secretUuid, need) // throws 404 or 403
    if (deferAudit) {
      auditStmts.push(
        ...namespaceSecretAuditStatements(
          db,
          ctx,
          projectIds,
          need === 'delete' ? 'secret_delete' : 'secret_version',
          need,
          'allowed',
          need === 'delete' ? 'secret_version_deleted' : 'secret_version_read',
        ),
      )
    } else {
      await recordNamespaceSecretAudit(
        db,
        ctx,
        projectIds,
        need === 'delete' ? 'secret_delete' : 'secret_version',
        need,
        'allowed',
        need === 'delete' ? 'secret_version_deleted' : 'secret_version_read',
      )
    }
  }
  return { rows, auditStmts }
}

secretsManager.post('/api/secret-versions/get-by-ids', async (c) => {
  const ids = await parseBody(c, z.array(z.string()).min(1).max(MAX_VERSION_IDS))
  const { rows } = await versionsByIds(c, db_(c), ids, 'read')
  return c.json(list(rows.map(versionJson)))
})

secretsManager.get('/api/secret-versions/:id', async (c) => {
  const { rows } = await versionsByIds(c, db_(c), [param(c, 'id')], 'read')
  return c.json(versionJson(rows[0] as VersionRow))
})

secretsManager.post('/api/secret-versions/delete', async (c) => {
  const ids = await parseBody(c, idList)
  const db = db_(c)
  const { rows, auditStmts } = await versionsByIds(c, db, ids, 'delete', true)
  await batch(db, [
    ...chunk(rows.map((r) => r.v.uuid)).map((part) =>
      db.delete(schema.smSecretVersions).where(inArray(schema.smSecretVersions.uuid, part)),
    ),
    ...auditStmts,
  ])
  return c.body(null, 200)
})

secretsManager.put('/api/secrets/:id/versions/restore', async (c) => {
  const { versionId } = await parseBody(c, z.object({ versionId: z.string() }))
  const db = db_(c)
  const { s, ctx, projectIds } = await secretFor(c, db, param(c, 'id'), 'write')
  // F3: Restoring a version returns the restored value; enforce proxy_only custody so a write-only
  // lease cannot exfiltrate previous versions of a proxy_only secret.
  await assertProxyOnlyAccessAudited(db, ctx, s.key, projectIds, s.proxyOnly)
  if (!isUuid(versionId)) throw notFound('Secret version')
  const [row] = await versionRows(db, eq(schema.smSecretVersions.uuid, versionId.toLowerCase()))
  if (!row || row.v.secretUuid !== s.uuid) throw notFound('Secret version')
  const now = Date.now()
  await batch(db, [
    ...versionStatements(db, ctx, s, row.v.value, now),
    db
      .update(schema.smSecrets)
      .set({ value: row.v.value, updatedAt: now })
      .where(eq(schema.smSecrets.uuid, s.uuid)),
    bumpSecretsRevision(db, ctx.orgUuid, now),
    eventStatement(db, c, {
      type: EventType.SecretEdited,
      organizationUuid: ctx.orgUuid,
      secretUuid: s.uuid,
      ...actorEventFields(ctx),
    }),
    ...namespaceSecretAuditStatements(
      db,
      ctx,
      projectIds,
      'secret_write',
      'update',
      'allowed',
      'secret_version_restored',
    ),
  ])
  return c.json(await secretResponse(db, ctx, await findSecret(db, s.uuid)))
})

// ----- import and export (TASKS #224) -----

/** Export of everything the caller can read: projects and secrets with their encrypted fields. */
secretsManager.get('/api/sm/:orgId/export', async (c) => {
  const db = db_(c)
  const ctx = await ctxFor(c, db, param(c, 'orgId'))
  requireUser(ctx)
  const rows = await readableSecrets(db, ctx)
  const projects = (
    await db
      .select()
      .from(schema.smProjects)
      .where(eq(schema.smProjects.organizationUuid, ctx.orgUuid))
  ).filter((p) => projectAccess(ctx, p.uuid).read)
  await recordNamespaceSecretAudit(
    db,
    ctx,
    [...projects.map((p) => p.uuid), ...rows.flatMap((r) => r.projects.map((p) => p.id))],
    'secret_export',
    'read',
    'allowed',
    'secrets_exported',
  )
  await recordDeniedBoundProjects(db, ctx)
  return c.json({
    object: 'sm-export',
    projects: projects.map((p) => ({ id: p.uuid, name: p.name })),
    secrets: rows.map((r) => ({
      id: r.s.uuid,
      key: r.s.key,
      value: r.s.value,
      note: r.s.note,
      projectIds: r.projects.map((p) => p.id),
      proxyOnly: Boolean(r.s.proxyOnly),
    })),
  })
})

const MAX_IMPORT_ITEMS = 5000
const IMPORT_CHUNK = 400
const importSchema = z.object({
  projects: z
    .array(z.object({ id: z.string(), name: enc(1000) }))
    .max(MAX_IMPORT_ITEMS)
    .nullish(),
  secrets: z
    .array(
      z.object({
        id: z.string(),
        key: enc(10_000),
        value: enc(100_000),
        note: z.string().max(100_000).nullish(),
        projectIds: z.array(z.string()).max(1, 'A secret can belong to one project.').nullish(),
        proxyOnly: z.boolean().optional(),
      }),
    )
    .max(MAX_IMPORT_ITEMS)
    .nullish(),
})

/**
 * Creates the projects and secrets of an export under fresh ids (ids in the file only link secrets
 * to projects, so an import can never overwrite or claim existing data). Needs Secrets Manager
 * access; secrets without a project need an owner or admin, as everywhere else. Large imports are
 * written in several batches (D1 limit), projects first, never splitting a project from its
 * creator access policy. A failure part way keeps what was written (a partial import) and still
 * bumps the revision so clients resync.
 */
secretsManager.post('/api/sm/:orgId/import', async (c) => {
  const body = await parseBody(c, importSchema, MAX_IMPORT_BODY)
  const db = db_(c)
  const ctx = await ctxFor(c, db, param(c, 'orgId'))
  requireUser(ctx)
  const projects = body.projects ?? []
  const secrets = body.secrets ?? []
  const projectIds = new Map<string, string>()
  for (const p of projects) {
    if (!isUuid(p.id) || projectIds.has(p.id.toLowerCase())) {
      throw new ApiError(400, 'Invalid or repeated project id.')
    }
    projectIds.set(p.id.toLowerCase(), crypto.randomUUID())
  }
  const seen = new Set<string>()
  for (const s of secrets) {
    if (!isUuid(s.id) || seen.has(s.id.toLowerCase())) {
      throw new ApiError(400, 'Invalid or repeated secret id.')
    }
    seen.add(s.id.toLowerCase())
    const linked = s.projectIds ?? []
    if (linked.some((p) => !projectIds.has(p.toLowerCase()))) {
      throw new ApiError(400, 'A secret refers to a project that is not in the file.')
    }
    if (linked.length === 0 && !ctx.admin) throw forbidden()
  }
  const now = Date.now()
  // One group per project or secret, so an object and its access policy never split across batches.
  const groups: unknown[][] = []
  for (const p of projects) {
    const uuid = projectIds.get(p.id.toLowerCase()) as string
    groups.push([
      db.insert(schema.smProjects).values({
        uuid,
        organizationUuid: ctx.orgUuid,
        name: p.name,
        createdAt: now,
        updatedAt: now,
      }),
      ...creatorPolicy(db, ctx, { project: uuid }, now),
      eventStatement(db, c, {
        type: EventType.ProjectCreated,
        organizationUuid: ctx.orgUuid,
        projectUuid: uuid,
        ...actorEventFields(ctx),
      }),
    ])
  }
  for (const s of secrets) {
    const uuid = crypto.randomUUID()
    groups.push([
      db.insert(schema.smSecrets).values({
        uuid,
        organizationUuid: ctx.orgUuid,
        key: s.key,
        value: s.value,
        note: s.note ?? '',
        proxyOnly: Boolean(s.proxyOnly) || isProxyOnlySecret(s.key, undefined),
        createdAt: now,
        updatedAt: now,
      }),
      ...projectLinks(
        db,
        uuid,
        (s.projectIds ?? []).map((p) => projectIds.get(p.toLowerCase()) as string),
      ),
      eventStatement(db, c, {
        type: EventType.SecretCreated,
        organizationUuid: ctx.orgUuid,
        secretUuid: uuid,
        ...actorEventFields(ctx),
      }),
    ])
  }
  // Invalidate atomically with each committed chunk, even if a later chunk fails.
  let batchStatements: unknown[] = []
  for (const group of groups) {
    if (batchStatements.length && batchStatements.length + group.length + 1 > IMPORT_CHUNK) {
      await batch(db, [...batchStatements, bumpSecretsRevision(db, ctx.orgUuid, now)])
      batchStatements = []
    }
    batchStatements.push(...group)
  }
  if (batchStatements.length) {
    await batch(db, [...batchStatements, bumpSecretsRevision(db, ctx.orgUuid, now)])
  }
  return c.body(null, 200)
})
