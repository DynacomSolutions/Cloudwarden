// Secrets Manager access decisions (TASKS #220). See docs/secrets-manager.md for the model.
import { and, eq, inArray, or, type SQL, sql } from 'drizzle-orm'
import type { Context } from 'hono'
import { type Db, schema } from '../db'
import type { Env, SmActor } from '../env'
import { ApiError } from '../errors'
import { Role, Status } from '../orgs/constants'
import {
  evaluateBoundProjectAccess,
  loadValidLease,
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
  /** Project-namespace rows (`app:` and `org:`) linked to projects in this org (mo-955iys). */
  namespaces: Map<string, NamespaceRow>
  /** Real-time verified lease from `x-cloudwarden-namespace-lease`, if supplied and valid. */
  namespaceLease: ValidatedLease | null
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
  if (ctx.admin) return ctx
  const nsRows = await db
    .select()
    .from(schema.smProjectNamespaces)
    .where(eq(schema.smProjectNamespaces.organizationUuid, orgUuid))
  for (const ns of nsRows) {
    if (ns.projectUuid) ctx.namespaces.set(ns.projectUuid, ns)
  }
  if (ctx.namespaces.size > 0 && leaseId) {
    ctx.namespaceLease = await loadValidLease(db, ctx, leaseId)
  }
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
  const ns = ctx.namespaces.get(projectUuid)
  if (!ns) return base
  const canRead = evaluateBoundProjectAccess(ctx, ns, ctx.namespaceLease, 'read').allowed
  const canWrite = evaluateBoundProjectAccess(ctx, ns, ctx.namespaceLease, 'write').allowed
  return {
    read: base.read && canRead,
    write: base.write && canWrite,
  }
}

/** Fails closed with 403 when any referenced project is bound to a namespace that denies `need`. */
export function assertNamespaceAccess(
  ctx: SmContext,
  projectUuids: readonly string[],
  need: 'read' | 'write',
): void {
  if (ctx.admin) return
  for (const p of projectUuids) {
    const ns = ctx.namespaces.get(p)
    if (!ns) continue
    const decision = evaluateBoundProjectAccess(ctx, ns, ctx.namespaceLease, need)
    if (!decision.allowed) throw new ApiError(403, decision.reason)
  }
}

/** A secret is reachable through a direct policy or through any project it belongs to.
 * If any linked project is bound to a project/org namespace, that namespace MUST also allow access. */
export function secretAccess(ctx: SmContext, secretUuid: string, projectUuids: string[]): Rw {
  if (ctx.admin) return FULL
  let rw = ctx.secrets.get(secretUuid) ?? NONE
  for (const p of projectUuids) rw = merge(rw, ctx.projects.get(p) ?? NONE)
  for (const p of projectUuids) {
    const ns = ctx.namespaces.get(p)
    if (!ns) continue
    const canRead = evaluateBoundProjectAccess(ctx, ns, ctx.namespaceLease, 'read').allowed
    const canWrite = evaluateBoundProjectAccess(ctx, ns, ctx.namespaceLease, 'write').allowed
    rw = { read: rw.read && canRead, write: rw.write && canWrite }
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
