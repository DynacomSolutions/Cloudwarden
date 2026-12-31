// Secrets Manager access decisions (TASKS #220). See docs/secrets-manager.md for the model.
import { and, eq, inArray, or, type SQL, sql } from 'drizzle-orm'
import type { Context } from 'hono'
import { type Db, schema } from '../db'
import type { Env, SmActor } from '../env'
import { ApiError } from '../errors'
import { Role, Status } from '../orgs/constants'
import {
  buildNamespaceSecretAuditStatements,
  evaluateBoundProjectListAccess,
  evaluateProxyOnlyAccess,
  isProxyOnlySecret,
  type LeaseOperation,
  loadValidLease,
  type NamespaceAuditAction,
  type NamespaceRow,
  type ValidatedLease,
} from './project-namespace'

export interface Rw {
  read: boolean
  write: boolean
}
export const NONE: Rw = { read: false, write: false }
const FULL: Rw = { read: true, write: true }
const merge = (a: Rw | undefined, b: Rw): Rw => ({
  read: (a?.read ?? false) || b.read || b.write,
  write: (a?.write ?? false) || b.write,
})

export type Policy = typeof schema.smAccessPolicies.$inferSelect

/** The caller inside one organisation, with every access policy that names them. */
export interface SmContext {
  orgUuid: string
  revision: number | undefined
  actor: SmActor
  /** Owners and admins with Secrets Manager access see and change everything. */
  admin: boolean
  /** The caller's membership (users only). */
  memberUuid: string | null
  serviceAccountUuid: string | null
  projects: Map<string, Rw>
  secrets: Map<string, Rw>
  serviceAccounts: Map<string, Rw>
  /** Project-namespace rows (`app:` and `org:`) linked to projects in this org (mo-955iys).
   * Stored as arrays so an `org:` binding can never be shadowed by an `app:` binding (R1). */
  namespaces: Map<string, NamespaceRow[]>
  /** Real-time verified lease from `x-cloudwarden-namespace-lease`, if supplied and valid. */
  namespaceLease: ValidatedLease | null
  /** Raw lease header value if supplied (even if invalid/revoked), for denial audits & ETags. */
  presentedLeaseId: string | null
}

export const notFound = (what = 'Resource') => new ApiError(404, `${what} not found.`)
export const forbidden = () => new ApiError(403, 'You do not have permission to do this.')

export const actorOf = (c: Context<Env>): SmActor => {
  const a = c.var.sm
  if (!a) throw new ApiError(401, 'Unauthorized')
  return a
}

/** Throws 404 unless the caller is a member (users only); machine accounts are refused. */
export function requireUser(ctx: SmContext) {
  if (ctx.actor.kind !== 'user') throw notFound()
}

/**
 * Loads the caller's context in `orgUuid`. Users must be confirmed members with
 * `accessSecretsManager`; machine accounts only reach their own organisation. Anything else is a
 * 404 so organisations stay invisible to outsiders.
 */
export async function loadContext(
  db: Db,
  actor: SmActor,
  orgUuid: string,
  leaseId?: string,
): Promise<SmContext> {
  const ctx: SmContext = {
    orgUuid,
    revision: actor.kind === 'machine' ? actor.revision : undefined,
    actor,
    admin: false,
    memberUuid: null,
    serviceAccountUuid: null,
    projects: new Map(),
    secrets: new Map(),
    serviceAccounts: new Map(),
    namespaces: new Map(),
    namespaceLease: null,
    presentedLeaseId: leaseId ?? null,
  }
  const grantees: SQL[] = []
  if (actor.kind === 'machine') {
    if (actor.organizationUuid !== orgUuid) throw notFound('Organization')
    ctx.serviceAccountUuid = actor.serviceAccountUuid
    grantees.push(eq(schema.smAccessPolicies.serviceAccountUuid, actor.serviceAccountUuid))
  } else {
    const uo = schema.usersOrganizations
    const [m] = await db
      .select({
        uuid: uo.uuid,
        status: uo.status,
        accessSecretsManager: uo.accessSecretsManager,
        atype: uo.atype,
        revision: schema.organizations.secretsRevisionDate,
        createdAt: schema.organizations.createdAt,
      })
      .from(uo)
      .innerJoin(schema.organizations, eq(schema.organizations.uuid, uo.organizationUuid))
      .where(and(eq(uo.userUuid, actor.user.uuid), eq(uo.organizationUuid, orgUuid)))
      .limit(1)
    if (!m || m.status !== Status.Confirmed || !m.accessSecretsManager) {
      throw notFound('Organization')
    }
    ctx.memberUuid = m.uuid
    ctx.revision = m.revision ?? m.createdAt
    ctx.admin = m.atype === Role.Owner || m.atype === Role.Admin
    grantees.push(eq(schema.smAccessPolicies.organizationUserUuid, m.uuid))
    // A subquery avoids one round trip and one bound parameter per membership.
    grantees.push(inArray(schema.smAccessPolicies.groupUuid, memberGroups(db, m.uuid)))
  }
  // F2 Case 7: Always load namespaces and any presented lease even for admins so
  // lease-backed admin reads/writes are audited and ETags vary by lease.
  const nsRows = await db
    .select()
    .from(schema.smProjectNamespaces)
    .where(eq(schema.smProjectNamespaces.organizationUuid, orgUuid))
  for (const ns of nsRows) {
    if (!ns.projectUuid) continue
    const list = ctx.namespaces.get(ns.projectUuid)
    if (list) list.push(ns)
    else ctx.namespaces.set(ns.projectUuid, [ns])
  }
  if (ctx.namespaces.size > 0 && leaseId) {
    ctx.namespaceLease = await loadValidLease(db, ctx, leaseId)
  }
  if (ctx.admin) return ctx
  const grants = schema.smAccessPolicies
  const rows = await db
    .select({
      grantedProjectUuid: grants.grantedProjectUuid,
      grantedSecretUuid: grants.grantedSecretUuid,
      grantedServiceAccountUuid: grants.grantedServiceAccountUuid,
      read: grants.read,
      write: grants.write,
    })
    .from(schema.smAccessPolicies)
    .where(and(eq(schema.smAccessPolicies.organizationUuid, orgUuid), or(...grantees)))
  for (const p of rows) {
    const rw = { read: p.read, write: p.write }
    if (p.grantedProjectUuid) {
      ctx.projects.set(p.grantedProjectUuid, merge(ctx.projects.get(p.grantedProjectUuid), rw))
    }
    if (p.grantedSecretUuid) {
      ctx.secrets.set(p.grantedSecretUuid, merge(ctx.secrets.get(p.grantedSecretUuid), rw))
    }
    if (p.grantedServiceAccountUuid) {
      const k = p.grantedServiceAccountUuid
      ctx.serviceAccounts.set(k, merge(ctx.serviceAccounts.get(k), rw))
    }
  }
  return ctx
}

export const memberGroups = (db: Db, memberUuid: string) =>
  db
    .select({ id: schema.groupsUsers.groupUuid })
    .from(schema.groupsUsers)
    .where(eq(schema.groupsUsers.organizationUserUuid, memberUuid))

export const projectAccess = (ctx: SmContext, projectUuid: string): Rw => {
  if (ctx.admin) return FULL
  const base = ctx.projects.get(projectUuid) ?? NONE
  const nsList = ctx.namespaces.get(projectUuid)
  if (!nsList || nsList.length === 0) return base
  const canRead = evaluateBoundProjectListAccess(ctx, nsList, ctx.namespaceLease, 'read').allowed
  const canWrite = evaluateBoundProjectListAccess(ctx, nsList, ctx.namespaceLease, 'write').allowed
  return {
    read: base.read && canRead,
    write: base.write && canWrite,
  }
}

/** Collects all unique namespace rows linked to `projectUuids`. */
export function namespacesForProjects(
  ctx: SmContext,
  projectUuids: readonly string[],
): NamespaceRow[] {
  const seen = new Set<string>()
  const out: NamespaceRow[] = []
  for (const p of projectUuids) {
    const nsList = ctx.namespaces.get(p)
    if (!nsList) continue
    for (const ns of nsList) {
      if (seen.has(ns.uuid)) continue
      seen.add(ns.uuid)
      out.push(ns)
    }
  }
  return out
}

/** Returns true if any project in `projectUuids` is bound to a namespace (`app:` or `org:`). */
export const hasBoundNamespace = (ctx: SmContext, projectUuids: readonly string[]): boolean =>
  projectUuids.some((p) => (ctx.namespaces.get(p)?.length ?? 0) > 0)

/** Builds namespace audit insert statements (for embedding atomically in mutation batches). */
export function namespaceSecretAuditStatements(
  db: Db,
  ctx: SmContext,
  projectUuids: readonly string[],
  action: NamespaceAuditAction,
  operation: LeaseOperation | 'admin',
  outcome: 'allowed' | 'denied',
  reason: string,
) {
  // F2 Case 7: Audit admins whenever they operate with a namespace lease.
  if (ctx.admin && !ctx.namespaceLease) return []
  const nsRows = namespacesForProjects(ctx, projectUuids)
  if (nsRows.length === 0) return []
  return buildNamespaceSecretAuditStatements(db, ctx, nsRows, {
    action,
    operation,
    outcome,
    reason,
  })
}

/** Records namespace audit rows for secret reads, writes, deletes, versions, sync, export, or denials (R3). */
export async function recordNamespaceSecretAudit(
  db: Db,
  ctx: SmContext,
  projectUuids: readonly string[],
  action: NamespaceAuditAction,
  operation: LeaseOperation | 'admin',
  outcome: 'allowed' | 'denied',
  reason: string,
): Promise<void> {
  const stmts = namespaceSecretAuditStatements(
    db,
    ctx,
    projectUuids,
    action,
    operation,
    outcome,
    reason,
  )
  if (stmts.length > 0) {
    await db.batch(stmts as [(typeof stmts)[number], ...(typeof stmts)[number][]])
  }
}

/**
 * F2 Case 4: Records `access_denied` audit rows for bound projects omitted from list/sync/export
 * because the caller presented a revoked/invalid lease or lacked a valid lease on a project they
 * have a base read policy on.
 */
export async function recordDeniedBoundProjects(
  db: Db,
  ctx: SmContext,
  reasonOverride?: string,
): Promise<void> {
  if (ctx.admin) return
  if (ctx.namespaces.size === 0) return
  const stmts: ReturnType<typeof buildNamespaceSecretAuditStatements>[number][] = []
  const seenNs = new Set<string>()
  const pushForNs = (nsList: readonly NamespaceRow[], reason: string) => {
    const fresh = nsList.filter((ns) => {
      if (seenNs.has(ns.uuid)) return false
      seenNs.add(ns.uuid)
      return true
    })
    if (fresh.length === 0) return
    stmts.push(
      ...buildNamespaceSecretAuditStatements(db, ctx, fresh, {
        action: 'access_denied',
        operation: 'read',
        outcome: 'denied',
        reason,
      }),
    )
  }

  for (const [projectUuid, nsList] of ctx.namespaces) {
    const decision = evaluateBoundProjectListAccess(ctx, nsList, ctx.namespaceLease, 'read')
    if (decision.allowed) continue
    const hasBaseRead = ctx.projects.get(projectUuid)?.read ?? false
    if (hasBaseRead || ctx.presentedLeaseId) {
      pushForNs(nsList, reasonOverride ?? decision.reasonCode)
    }
  }
  if (stmts.length > 0) {
    await db.batch(stmts as [(typeof stmts)[number], ...(typeof stmts)[number][]])
  }
}

/**
 * F3: Enforces deterministic `proxy_only` denial on secret read/version paths.
 * Throws 403 Forbidden and records an `access_denied` audit row when denied.
 */
export async function assertProxyOnlyAccessAudited(
  db: Db,
  ctx: SmContext,
  secretKey: string | null | undefined,
  projectUuids: readonly string[],
  proxyOnlyFlag?: boolean | null,
): Promise<void> {
  const nsRows = namespacesForProjects(ctx, projectUuids)
  if (!isProxyOnlySecret(secretKey, nsRows, proxyOnlyFlag)) return
  const decision = evaluateProxyOnlyAccess(ctx, secretKey, nsRows, proxyOnlyFlag)
  if (!decision.allowed) {
    await recordNamespaceSecretAudit(
      db,
      ctx,
      projectUuids,
      'access_denied',
      'read',
      'denied',
      decision.reasonCode,
    )
    throw new ApiError(403, decision.reason)
  }
}

/** Fails closed with 403 when any referenced project is bound to a namespace that denies `need`. */
export function assertNamespaceAccess(
  ctx: SmContext,
  projectUuids: readonly string[],
  need: 'read' | 'write' | 'delete',
): void {
  if (ctx.admin) return
  for (const p of projectUuids) {
    const nsList = ctx.namespaces.get(p)
    if (!nsList || nsList.length === 0) continue
    const decision = evaluateBoundProjectListAccess(ctx, nsList, ctx.namespaceLease, need)
    if (!decision.allowed) throw new ApiError(403, decision.reason)
  }
}

/** Like `assertNamespaceAccess`, but also records a structured `access_denied` audit row (R3). */
export async function assertNamespaceAccessAudited(
  db: Db,
  ctx: SmContext,
  projectUuids: readonly string[],
  need: 'read' | 'write' | 'delete',
  operation?: LeaseOperation,
): Promise<void> {
  if (ctx.admin) return
  for (const p of projectUuids) {
    const nsList = ctx.namespaces.get(p)
    if (!nsList || nsList.length === 0) continue
    const decision = evaluateBoundProjectListAccess(ctx, nsList, ctx.namespaceLease, need)
    if (!decision.allowed) {
      await recordNamespaceSecretAudit(
        db,
        ctx,
        [p],
        'access_denied',
        operation ?? need,
        'denied',
        decision.reasonCode,
      )
      throw new ApiError(403, decision.reason)
    }
  }
}

/** A secret is reachable through a direct policy or through any project it belongs to.
 * If any linked project is bound to a project/org namespace, EVERY bound namespace MUST also allow access. */
export function secretAccess(
  ctx: SmContext,
  secretUuid: string,
  projectUuids: string[],
  secretKey?: string | null,
  proxyOnlyFlag?: boolean | null,
): Rw {
  if (ctx.admin && !ctx.namespaceLease) return FULL
  if (ctx.admin) {
    const nsRows = namespacesForProjects(ctx, projectUuids)
    const proxyOk = evaluateProxyOnlyAccess(ctx, secretKey, nsRows, proxyOnlyFlag).allowed
    return { read: proxyOk, write: true }
  }
  let rw = ctx.secrets.get(secretUuid) ?? NONE
  for (const p of projectUuids) rw = merge(rw, ctx.projects.get(p) ?? NONE)
  for (const p of projectUuids) {
    const nsList = ctx.namespaces.get(p)
    if (!nsList || nsList.length === 0) continue
    const canRead = evaluateBoundProjectListAccess(ctx, nsList, ctx.namespaceLease, 'read').allowed
    const canWrite = evaluateBoundProjectListAccess(
      ctx,
      nsList,
      ctx.namespaceLease,
      'write',
    ).allowed
    rw = { read: rw.read && canRead, write: rw.write && canWrite }
  }
  if (rw.read && (secretKey !== undefined || proxyOnlyFlag !== undefined)) {
    const nsRows = namespacesForProjects(ctx, projectUuids)
    if (!evaluateProxyOnlyAccess(ctx, secretKey, nsRows, proxyOnlyFlag).allowed) {
      rw = { read: false, write: rw.write }
    }
  }
  return rw
}

/** Machine accounts never manage machine accounts. */
export const serviceAccountAccess = (ctx: SmContext, saUuid: string): Rw =>
  ctx.actor.kind !== 'user' ? NONE : ctx.admin ? FULL : (ctx.serviceAccounts.get(saUuid) ?? NONE)

/** Policy granting the caller full access to something it just created (non-admins only). */
export function creatorPolicy(
  db: Db,
  ctx: SmContext,
  granted: { project?: string; serviceAccount?: string },
  now: number,
) {
  if (ctx.admin) return []
  return [
    db.insert(schema.smAccessPolicies).values({
      uuid: crypto.randomUUID(),
      organizationUuid: ctx.orgUuid,
      organizationUserUuid: ctx.memberUuid,
      serviceAccountUuid: ctx.memberUuid ? null : ctx.serviceAccountUuid,
      grantedProjectUuid: granted.project ?? null,
      grantedServiceAccountUuid: granted.serviceAccount ?? null,
      read: true,
      write: true,
      createdAt: now,
      updatedAt: now,
    }),
  ]
}

/** Marks Secrets Manager data of the organisation as changed (drives `secrets/sync`). Never regresses. */
export const bumpSecretsRevision = (db: Db, orgUuid: string, now: number) =>
  db
    .update(schema.organizations)
    .set({
      // Date.now() can repeat inside one D1 batch. Advance at least one millisecond so every
      // committed write invalidates an earlier validator, even when two writes share a clock tick.
      secretsRevisionDate: sql`max(coalesce(${schema.organizations.secretsRevisionDate}, ${schema.organizations.createdAt}, 0) + 1, ${now})`,
    })
    .where(eq(schema.organizations.uuid, orgUuid))

/** Event fields naming the caller: acting user, or acting machine account. */
export const actorEventFields = (ctx: SmContext) =>
  ctx.actor.kind === 'machine'
    ? { actingUserUuid: null, serviceAccountUuid: ctx.actor.serviceAccountUuid }
    : {}
