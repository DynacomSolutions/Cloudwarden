// Project-scoped secret namespace validation, RBAC evaluation, and audit helpers (mo-955iys).
import { eq, sql } from 'drizzle-orm'
import { z } from 'zod'
import { type Db, schema } from '../db'

export const PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION =
  'agent-foundry.project-secret-namespace.v1' as const

export const APP_NAMESPACE_RE = /^app:([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)$/
export const ORG_SHARED_REF_RE = /^org:([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)$/
export const REPOSITORY_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/

export const DEFAULT_MAX_DELEGATION_DEPTH = 2
export const DEFAULT_LEASE_TTL_SECONDS = 300
export const MAX_LEASE_TTL_SECONDS = 900

export const ACCESS_POLICIES = [
  'bootstrap_once_standing_project_access',
  'per_request_approval',
] as const
export type AccessPolicy = (typeof ACCESS_POLICIES)[number]

export const READ_OPERATIONS = ['read', 'sign'] as const
export const WRITE_OPERATIONS = ['write', 'update', 'delete', 'rotate'] as const
export const LEASE_OPERATIONS = [...READ_OPERATIONS, ...WRITE_OPERATIONS] as const
export type LeaseOperation = (typeof LEASE_OPERATIONS)[number]

export const isWriteOperation = (op: LeaseOperation): boolean =>
  (WRITE_OPERATIONS as readonly string[]).includes(op)

export const allowedPrincipalsSchema = z.object({
  orchestratorProject: z.string().regex(REPOSITORY_RE, 'Expected canonical <org>/<repo>.'),
  inheritToDelegatedWorkers: z.boolean().default(true),
  maxDelegationDepth: z.number().int().min(0).max(16).default(DEFAULT_MAX_DELEGATION_DEPTH),
})

export const projectSecretNamespaceSchema = z
  .object({
    schemaVersion: z.literal(PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION),
    namespace: z.string().regex(APP_NAMESPACE_RE, 'Expected app:<org>/<repo>.'),
    repository: z.string().regex(REPOSITORY_RE, 'Expected canonical <org>/<repo>.'),
    projectId: z.string().uuid().nullish(),
    accessPolicy: z.enum(ACCESS_POLICIES),
    allowedPrincipals: allowedPrincipalsSchema,
    sharedReadOnlyRefs: z
      .array(z.string().regex(ORG_SHARED_REF_RE, 'Expected org:<org>/<name>.'))
      .max(64)
      .default([]),
    grantGeneration: z.number().int().min(1).default(1),
    bootstrapApprovalId: z.string().trim().min(1).max(200),
  })
  .superRefine((data, ctx) => {
    const expectedNamespace = `app:${data.repository}`
    if (data.namespace !== expectedNamespace) {
      ctx.addIssue({
        code: 'custom',
        path: ['namespace'],
        message: `namespace must match ${expectedNamespace}.`,
      })
    }
    if (data.allowedPrincipals.orchestratorProject !== data.repository) {
      ctx.addIssue({
        code: 'custom',
        path: ['allowedPrincipals', 'orchestratorProject'],
        message: 'orchestratorProject must match repository.',
      })
    }
    const seen = new Set<string>()
    for (const ref of data.sharedReadOnlyRefs) {
      if (seen.has(ref)) {
        ctx.addIssue({
          code: 'custom',
          path: ['sharedReadOnlyRefs'],
          message: `Duplicate shared read-only ref: ${ref}.`,
        })
        break
      }
      seen.add(ref)
    }
  })

export type ProjectSecretNamespaceInput = z.infer<typeof projectSecretNamespaceSchema>

export const callerProvenanceSchema = z.object({
  principal: z.string().trim().min(1).max(256),
  orchestratorProject: z.string().regex(REPOSITORY_RE, 'Expected canonical <org>/<repo>.'),
  threadId: z.string().trim().min(1).max(256),
  parentThreadId: z.string().trim().min(1).max(256).nullish(),
  delegationDepth: z.number().int().min(0).max(32),
  /** Epoch ms when the caller provenance claim expires. */
  expiresAt: z.number().int().positive(),
  /** Optional grant generation presented by the caller (rejected if stale). */
  grantGeneration: z.number().int().min(1).nullish(),
})

export type CallerProvenance = z.infer<typeof callerProvenanceSchema>

export const leaseRequestSchema = z.object({
  operation: z.enum(LEASE_OPERATIONS).default('read'),
  /** Optional shared org signing ref (must be bound as read-only on this namespace). */
  sharedRef: z.string().regex(ORG_SHARED_REF_RE).nullish(),
  ttlSeconds: z
    .number()
    .int()
    .min(30)
    .max(MAX_LEASE_TTL_SECONDS)
    .default(DEFAULT_LEASE_TTL_SECONDS),
  provenance: callerProvenanceSchema.nullish(),
})

export type LeaseRequestInput = z.infer<typeof leaseRequestSchema>

export type NamespaceRow = typeof schema.smProjectNamespaces.$inferSelect
export type AuditLogRow = typeof schema.smNamespaceAuditLogs.$inferSelect

export interface AccessDecision {
  allowed: boolean
  status: 200 | 403
  reason: string
  targetNamespace: string
  accessMode: 'read_write' | 'read_only'
}

/**
 * Pure fail-closed RBAC evaluation for standing project-namespace access.
 * Any missing, expired, mismatched, revoked, stale-generation, depth-exceeded,
 * or disallowed write against a shared org cert returns `allowed: false, status: 403`.
 */
export function evaluateNamespaceAccess(
  ns: Pick<
    NamespaceRow,
    | 'namespace'
    | 'repository'
    | 'accessPolicy'
    | 'orchestratorProject'
    | 'inheritToDelegatedWorkers'
    | 'maxDelegationDepth'
    | 'grantGeneration'
    | 'status'
  >,
  sharedRefs: readonly string[],
  provenance: CallerProvenance | null | undefined,
  operation: LeaseOperation,
  sharedRef: string | null | undefined,
  now: number,
): AccessDecision {
  const targetNamespace = sharedRef ?? ns.namespace
  const accessMode: 'read_write' | 'read_only' = sharedRef ? 'read_only' : 'read_write'
  const deny = (reason: string): AccessDecision => ({
    allowed: false,
    status: 403,
    reason,
    targetNamespace,
    accessMode,
  })

  if (ns.status !== 'active') {
    return deny('Standing grant is revoked.')
  }
  if (ns.accessPolicy !== 'bootstrap_once_standing_project_access') {
    return deny('Namespace does not allow standing lease access.')
  }
  if (!provenance) {
    return deny('Caller provenance is missing.')
  }
  if (provenance.expiresAt <= now) {
    return deny('Caller provenance has expired.')
  }
  if (
    provenance.orchestratorProject !== ns.orchestratorProject ||
    provenance.orchestratorProject !== ns.repository
  ) {
    return deny('Caller project does not match namespace repository.')
  }
  if (provenance.grantGeneration != null && provenance.grantGeneration !== ns.grantGeneration) {
    return deny('Caller grant generation does not match current namespace generation.')
  }
  if (provenance.delegationDepth > 0) {
    if (!ns.inheritToDelegatedWorkers) {
      return deny('Namespace does not permit delegated worker inheritance.')
    }
    if (!provenance.parentThreadId) {
      return deny('Delegated worker provenance requires parentThreadId.')
    }
    if (provenance.delegationDepth > ns.maxDelegationDepth) {
      return deny('Delegation depth exceeds namespace maximum.')
    }
  }
  if (sharedRef) {
    if (!sharedRefs.includes(sharedRef)) {
      return deny('Shared signing reference is not bound to this namespace.')
    }
    if (isWriteOperation(operation)) {
      return deny('Shared org signing namespaces are strictly read-only.')
    }
  }

  return {
    allowed: true,
    status: 200,
    reason: 'allowed',
    targetNamespace,
    accessMode,
  }
}

const iso = (ms: number) => new Date(ms).toISOString()

export const namespaceJson = (ns: NamespaceRow, sharedRefs: string[]) => ({
  schemaVersion: PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION,
  id: ns.uuid,
  organizationId: ns.organizationUuid,
  projectId: ns.projectUuid,
  namespace: ns.namespace,
  repository: ns.repository,
  accessPolicy: ns.accessPolicy,
  allowedPrincipals: {
    orchestratorProject: ns.orchestratorProject,
    inheritToDelegatedWorkers: ns.inheritToDelegatedWorkers,
    maxDelegationDepth: ns.maxDelegationDepth,
  },
  sharedReadOnlyRefs: [...sharedRefs].sort(),
  grantGeneration: ns.grantGeneration,
  bootstrapApprovalId: ns.bootstrapApprovalId,
  status: ns.status,
  revokedAt: ns.revokedAt === null ? null : iso(ns.revokedAt),
  revocationReason: ns.revocationReason,
  creationDate: iso(ns.createdAt),
  revisionDate: iso(ns.updatedAt),
})

export const auditLogJson = (row: AuditLogRow) => ({
  id: row.uuid,
  organizationId: row.organizationUuid,
  namespaceId: row.namespaceUuid,
  namespace: row.namespace,
  repository: row.repository,
  action: row.action,
  operation: row.operation,
  principal: row.principal,
  thread_id: row.threadId,
  parent_thread_id: row.parentThreadId,
  delegation_depth: row.delegationDepth,
  grant_generation: row.grantGeneration,
  shared_ref: row.sharedRef,
  outcome: row.outcome,
  reason: row.reason,
  lease_id: row.leaseId,
  lease_expires_at: row.leaseExpiresAt === null ? null : iso(row.leaseExpiresAt),
  timestamp: iso(row.timestamp),
})

export function namespaceAuditStatement(
  db: Db,
  entry: {
    organizationUuid: string
    namespaceUuid: string
    namespace: string
    repository: string
    action:
      | 'lease_issued'
      | 'grant_created'
      | 'grant_revoked'
      | 'generation_bumped'
      | 'access_denied'
    operation: LeaseOperation | 'admin'
    principal: string
    threadId: string
    parentThreadId?: string | null
    delegationDepth?: number
    grantGeneration: number
    sharedRef?: string | null
    outcome: 'allowed' | 'denied'
    reason?: string | null
    leaseId?: string | null
    leaseExpiresAt?: number | null
    timestamp: number
  },
) {
  return db.insert(schema.smNamespaceAuditLogs).values({
    uuid: crypto.randomUUID(),
    organizationUuid: entry.organizationUuid,
    namespaceUuid: entry.namespaceUuid,
    namespace: entry.namespace,
    repository: entry.repository,
    action: entry.action,
    operation: entry.operation,
    principal: entry.principal,
    threadId: entry.threadId,
    parentThreadId: entry.parentThreadId ?? null,
    delegationDepth: entry.delegationDepth ?? 0,
    grantGeneration: entry.grantGeneration,
    sharedRef: entry.sharedRef ?? null,
    outcome: entry.outcome,
    reason: entry.reason ?? null,
    leaseId: entry.leaseId ?? null,
    leaseExpiresAt: entry.leaseExpiresAt ?? null,
    timestamp: entry.timestamp,
  })
}

export async function loadSharedRefs(db: Db, namespaceUuid: string): Promise<string[]> {
  const rows = await db
    .select({ sharedRef: schema.smNamespaceSharedRefs.sharedRef })
    .from(schema.smNamespaceSharedRefs)
    .where(eq(schema.smNamespaceSharedRefs.namespaceUuid, namespaceUuid))
  return rows.map((r) => r.sharedRef)
}

export const bumpGenerationSql = () => sql`${schema.smProjectNamespaces.grantGeneration} + 1`
