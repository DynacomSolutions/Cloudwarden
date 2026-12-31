// Project-scoped secret namespace validation, signed broker provenance verification,
// RBAC evaluation, real-time lease enforcement, and non-forgeable audit helpers (mo-955iys).
import { and, eq, inArray, isNull, sql } from 'drizzle-orm'
import { z } from 'zod'
import { fromB64u, toB64u, utf8 } from '../auth/crypto'
import { type Db, schema } from '../db'
import type { Bindings } from '../env'
import type { SmContext } from './access'

export const PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION =
  'agent-foundry.project-secret-namespace.v1' as const

export const DEFAULT_BROKER_ISSUER = 'cloudwarden-broker'
export const DEFAULT_BROKER_AUDIENCE = 'cloudwarden-sm'
export const PROVENANCE_TOKEN_HEADER = 'x-cloudwarden-provenance-token'
export const NAMESPACE_LEASE_HEADER = 'x-cloudwarden-namespace-lease'

// Strict lowercase ASCII canonical slugs; dot segments (`.` and `..`) are rejected explicitly.
const SLUG_SEG = '[a-z0-9](?:[a-z0-9._-]{0,98}[a-z0-9])?'
export const REPOSITORY_RE = new RegExp(`^${SLUG_SEG}\\/${SLUG_SEG}$`)
export const APP_NAMESPACE_RE = new RegExp(`^app:(${SLUG_SEG}\\/${SLUG_SEG})$`)
export const ORG_SHARED_REF_RE = new RegExp(`^org:(${SLUG_SEG}\\/${SLUG_SEG})$`)

export const hasDotSegment = (slug: string): boolean =>
  slug
    .split('/')
    .some((part) => part === '.' || part === '..' || part.includes('..') || part.length === 0)

export const canonicalRepositorySchema = z
  .string()
  .regex(REPOSITORY_RE, 'Expected lowercase canonical <org>/<repo>.')
  .refine((v) => !hasDotSegment(v), 'Repository slug must not contain dot segments.')

export const canonicalAppNamespaceSchema = z
  .string()
  .regex(APP_NAMESPACE_RE, 'Expected lowercase canonical app:<org>/<repo>.')
  .refine((v) => !hasDotSegment(v.slice(4)), 'Namespace must not contain dot segments.')

export const canonicalOrgRefSchema = z
  .string()
  .regex(ORG_SHARED_REF_RE, 'Expected lowercase canonical org:<org>/<name>.')
  .refine((v) => !hasDotSegment(v.slice(4)), 'Org namespace must not contain dot segments.')

/** Strict owner approval reference format (M2). */
export const BOOTSTRAP_APPROVAL_ID_RE = /^moq-[a-z0-9][a-z0-9._-]{2,63}$/
export const bootstrapApprovalIdSchema = z
  .string()
  .regex(BOOTSTRAP_APPROVAL_ID_RE, 'Expected approval reference in moq-<id> format.')

/** Strict identifier regexes for non-forgeable audit logging (B5). */
export const PRINCIPAL_RE = /^(?:orchestrator|worker|user|sa):[a-z0-9][a-z0-9._/-]{0,127}$/
export const TARGET_APP_ID_RE = /^[a-z0-9][a-z0-9._:/-]{0,127}$/i
export const THREAD_ID_RE =
  /^(?:thread-[a-z0-9][a-z0-9._-]{0,120}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/
export const AUDIT_REASON_RE = /^[a-z][a-z0-9_]{0,63}$/
export const REVOCATION_REASON_RE = /^[a-z0-9][a-z0-9._ -]{0,199}$/i

export const DEFAULT_MAX_DELEGATION_DEPTH = 2
export const MAX_DELEGATION_DEPTH_CAP = 2
export const DEFAULT_LEASE_TTL_SECONDS = 300
export const MAX_LEASE_TTL_SECONDS = 900
export const MAX_PROVENANCE_TTL_SECONDS = 900
const PROVENANCE_CLOCK_SKEW_SECONDS = 5

export const ACCESS_POLICIES = [
  'bootstrap_once_standing_project_access',
  'per_request_approval',
] as const
export type AccessPolicy = (typeof ACCESS_POLICIES)[number]

export const CUSTODY_MODES = ['short_lived_lease', 'proxy_only'] as const
export type CustodyMode = (typeof CUSTODY_MODES)[number]

/** Case-sensitive suffix identifying Apple App Store Connect API keys that are strictly proxy-only. */
export const PROXY_ONLY_KEY_SUFFIX = '_ASC_API_KEY_P8_BASE64'

export function isProxyOnlyKey(key: string | null | undefined): boolean {
  if (!key) return false
  return key.endsWith(PROXY_ONLY_KEY_SUFFIX)
}

export function isProxyOnlySecret(
  key: string | null | undefined,
  nsList: readonly Pick<NamespaceRow, 'custodyMode'>[] | undefined,
  proxyOnlyFlag?: boolean | null,
): boolean {
  if (proxyOnlyFlag) return true
  if (isProxyOnlyKey(key)) return true
  if (!nsList) return false
  return nsList.some((ns) => ns.custodyMode === 'proxy_only')
}

export const READ_OPERATIONS = ['read', 'sign', 'proxy_operation'] as const
export const WRITE_OPERATIONS = ['write', 'update', 'delete', 'rotate'] as const
export const LEASE_OPERATIONS = [...READ_OPERATIONS, ...WRITE_OPERATIONS] as const
export type LeaseOperation = (typeof LEASE_OPERATIONS)[number]

export const isWriteOperation = (op: LeaseOperation): boolean =>
  (WRITE_OPERATIONS as readonly string[]).includes(op)

export const orgOfSlug = (slug: string): string => slug.split('/')[0] ?? ''

export const allowedPrincipalsSchema = z
  .object({
    orchestratorProject: canonicalRepositorySchema,
    inheritToDelegatedWorkers: z.boolean().default(true),
    maxDelegationDepth: z
      .number()
      .int()
      .min(0)
      .max(MAX_DELEGATION_DEPTH_CAP)
      .default(DEFAULT_MAX_DELEGATION_DEPTH),
  })
  .strict()

export const projectSecretNamespaceSchema = z
  .object({
    schemaVersion: z.literal(PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION),
    namespace: canonicalAppNamespaceSchema,
    repository: canonicalRepositorySchema,
    projectId: z.string().uuid().nullish(),
    accessPolicy: z.enum(ACCESS_POLICIES),
    allowedPrincipals: allowedPrincipalsSchema,
    sharedReadOnlyRefs: z.array(canonicalOrgRefSchema).max(64).default([]),
    grantGeneration: z.number().int().min(1).default(1),
    custodyMode: z.enum(CUSTODY_MODES).optional(),
    bootstrapApprovalId: bootstrapApprovalIdSchema,
  })
  .strict()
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
    const repoOrg = orgOfSlug(data.repository)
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
      if (orgOfSlug(ref.slice(4)) !== repoOrg) {
        ctx.addIssue({
          code: 'custom',
          path: ['sharedReadOnlyRefs'],
          message: `Cross-org shared ref is not allowed: ${ref}.`,
        })
        break
      }
      seen.add(ref)
    }
  })

export type ProjectSecretNamespaceInput = z.infer<typeof projectSecretNamespaceSchema>

export const orgNamespaceCreateSchema = z
  .object({
    schemaVersion: z.literal(PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION),
    namespace: canonicalOrgRefSchema,
    projectId: z.string().uuid().nullish(),
    custodyMode: z.enum(CUSTODY_MODES).optional(),
    bootstrapApprovalId: bootstrapApprovalIdSchema,
  })
  .strict()

export const addSharedRefsSchema = z
  .object({
    sharedReadOnlyRefs: z.array(canonicalOrgRefSchema).min(1).max(64),
  })
  .strict()

/**
 * Signed broker provenance claims (B1, B3, B5).
 * `delegationDepth`, `threadId`, and `parentThreadId` are derived strictly from `threadChain`.
 */
export const brokerProvenanceClaimsSchema = z
  .object({
    iss: z.string().min(1).max(128),
    aud: z.string().min(1).max(128),
    sub: z.string().uuid(),
    organizationId: z.string().uuid(),
    principal: z.string().regex(PRINCIPAL_RE, 'Invalid principal identifier.'),
    orchestratorProject: canonicalRepositorySchema,
    /** Optional target application identifier (defaults to verified `orchestratorProject`). */
    targetAppId: z.string().regex(TARGET_APP_ID_RE, 'Invalid targetAppId identifier.').optional(),
    threadChain: z
      .array(z.string().regex(THREAD_ID_RE, 'Invalid thread identifier.'))
      .min(1)
      .max(MAX_DELEGATION_DEPTH_CAP + 1)
      .refine(
        (chain) => new Set(chain).size === chain.length,
        'threadChain must not contain cycles.',
      ),
    /** Mandatory monotonic generation (B3). */
    grantGeneration: z.number().int().min(1),
    iat: z.number().int().positive(),
    nbf: z.number().int().positive().optional(),
    exp: z.number().int().positive(),
  })
  .strict()

export type BrokerProvenanceClaims = z.infer<typeof brokerProvenanceClaimsSchema>

export interface VerifiedProvenance {
  actorUuid: string
  organizationUuid: string
  principal: string
  orchestratorProject: string
  targetAppId: string | null
  threadChain: string[]
  threadId: string
  parentThreadId: string | null
  delegationDepth: number
  grantGeneration: number
  expiresAt: number
}

export const leaseRequestSchema = z
  .object({
    operation: z.enum(LEASE_OPERATIONS).default('read'),
    /** Optional shared org signing ref (must be bound as read-only on this namespace). */
    sharedRef: canonicalOrgRefSchema.nullish(),
    ttlSeconds: z
      .number()
      .int()
      .min(30)
      .max(MAX_LEASE_TTL_SECONDS)
      .default(DEFAULT_LEASE_TTL_SECONDS),
    /** Cryptographically signed broker provenance JWT (HS256). */
    provenanceToken: z.string().min(16).max(4096),
  })
  .strict()

export type LeaseRequestInput = z.infer<typeof leaseRequestSchema>

export type NamespaceRow = typeof schema.smProjectNamespaces.$inferSelect
export type NamespaceLeaseRow = typeof schema.smNamespaceLeases.$inferSelect
export type AuditLogRow = typeof schema.smNamespaceAuditLogs.$inferSelect

const BROKER_JWT_HEADER = toB64u(utf8(JSON.stringify({ alg: 'HS256', typ: 'JWT' })))

const brokerHmacKey = (secret: string, usage: 'sign' | 'verify') =>
  crypto.subtle.importKey('raw', utf8(secret), { name: 'HMAC', hash: 'SHA-256' }, false, [usage])

export function brokerVerificationSecrets(env: Bindings): string[] {
  const current = env.NAMESPACE_BROKER_SIGNING_SECRET
  if (!current || current.length < 32) return []
  const prev = env.NAMESPACE_BROKER_SIGNING_SECRET_PREVIOUS
  return prev && prev.length >= 32 ? [current, prev] : [current]
}

export function brokerIssuer(env: Bindings): string {
  return env.NAMESPACE_BROKER_ISSUER || DEFAULT_BROKER_ISSUER
}

export function brokerAudience(env: Bindings): string {
  return env.NAMESPACE_BROKER_AUDIENCE || DEFAULT_BROKER_AUDIENCE
}

/** Sign an HS256 broker provenance JWT (used by broker services and tests). */
export async function signBrokerProvenanceToken(
  claims: BrokerProvenanceClaims,
  secret: string,
): Promise<string> {
  if (!secret || secret.length < 32) {
    throw new Error('Broker signing secret must be at least 32 characters.')
  }
  const body = `${BROKER_JWT_HEADER}.${toB64u(utf8(JSON.stringify(claims)))}`
  const sig = await crypto.subtle.sign('HMAC', await brokerHmacKey(secret, 'sign'), utf8(body))
  return `${body}.${toB64u(new Uint8Array(sig))}`
}

export type VerifyProvenanceResult =
  | { ok: true; provenance: VerifiedProvenance }
  | { ok: false; reasonCode: string; message: string }

/**
 * Cryptographically verifies a signed broker provenance JWT (HS256), checks `iss`, `aud`,
 * `iat`, `nbf`, `exp` (capped <= 900s), `sub` match with authenticated actor, `organizationId`
 * match, strict identifier formats, mandatory `grantGeneration`, and derives `delegationDepth`
 * strictly from `threadChain.length - 1`.
 */
export async function verifyBrokerProvenanceToken(
  token: string,
  env: Bindings,
  expected: { actorUuid: string; orgUuid: string },
  nowMs = Date.now(),
): Promise<VerifyProvenanceResult> {
  const secrets = brokerVerificationSecrets(env)
  if (secrets.length === 0) {
    return {
      ok: false,
      reasonCode: 'broker_key_not_configured',
      message: 'Broker provenance signing key is not configured.',
    }
  }
  const parts = token.split('.')
  if (parts.length !== 3) {
    return {
      ok: false,
      reasonCode: 'provenance_token_malformed',
      message: 'Provenance token is malformed.',
    }
  }
  const [h, p, s] = parts as [string, string, string]
  if (h !== BROKER_JWT_HEADER) {
    return {
      ok: false,
      reasonCode: 'provenance_header_invalid',
      message: 'Provenance token header is invalid.',
    }
  }
  const sig = fromB64u(s)
  if (!sig) {
    return {
      ok: false,
      reasonCode: 'provenance_signature_invalid',
      message: 'Provenance token signature is invalid.',
    }
  }
  let valid = false
  for (const secret of secrets) {
    const ok = await crypto.subtle.verify(
      'HMAC',
      await brokerHmacKey(secret, 'verify'),
      sig,
      utf8(`${h}.${p}`),
    )
    valid = valid || ok
  }
  if (!valid) {
    return {
      ok: false,
      reasonCode: 'provenance_signature_invalid',
      message: 'Provenance token signature is invalid.',
    }
  }

  const rawPayload = fromB64u(p)
  if (!rawPayload) {
    return {
      ok: false,
      reasonCode: 'provenance_payload_invalid',
      message: 'Provenance token payload is invalid.',
    }
  }
  let json: unknown
  try {
    json = JSON.parse(new TextDecoder().decode(rawPayload))
  } catch {
    return {
      ok: false,
      reasonCode: 'provenance_payload_invalid',
      message: 'Provenance token payload is invalid.',
    }
  }

  const parsed = brokerProvenanceClaimsSchema.safeParse(json)
  if (!parsed.success) {
    return {
      ok: false,
      reasonCode: 'provenance_claims_invalid',
      message: 'Provenance token claims are invalid or incomplete.',
    }
  }
  const claims = parsed.data
  const nowSec = Math.floor(nowMs / 1000)

  if (claims.iss !== brokerIssuer(env)) {
    return {
      ok: false,
      reasonCode: 'provenance_issuer_mismatch',
      message: 'Provenance issuer mismatch.',
    }
  }
  if (claims.aud !== brokerAudience(env)) {
    return {
      ok: false,
      reasonCode: 'provenance_audience_mismatch',
      message: 'Provenance audience mismatch.',
    }
  }
  if (claims.iat > nowSec + PROVENANCE_CLOCK_SKEW_SECONDS) {
    return {
      ok: false,
      reasonCode: 'provenance_iat_future',
      message: 'Provenance token iat is in the future.',
    }
  }
  if (claims.nbf !== undefined && claims.nbf > nowSec) {
    return {
      ok: false,
      reasonCode: 'provenance_not_yet_valid',
      message: 'Provenance token is not yet valid.',
    }
  }
  if (claims.exp <= nowSec) {
    return {
      ok: false,
      reasonCode: 'provenance_expired',
      message: 'Caller provenance has expired.',
    }
  }
  if (
    claims.exp - claims.iat > MAX_PROVENANCE_TTL_SECONDS ||
    claims.exp - nowSec > MAX_PROVENANCE_TTL_SECONDS
  ) {
    return {
      ok: false,
      reasonCode: 'provenance_ttl_exceeded',
      message: 'Provenance token lifetime exceeds maximum of 900 seconds.',
    }
  }
  if (claims.sub.toLowerCase() !== expected.actorUuid.toLowerCase()) {
    return {
      ok: false,
      reasonCode: 'provenance_actor_mismatch',
      message: 'Provenance subject does not match authenticated actor.',
    }
  }
  if (claims.organizationId.toLowerCase() !== expected.orgUuid.toLowerCase()) {
    return {
      ok: false,
      reasonCode: 'provenance_org_mismatch',
      message: 'Provenance organization does not match request organization.',
    }
  }

  const threadChain = claims.threadChain
  const threadId = threadChain[threadChain.length - 1] as string
  const parentThreadId =
    threadChain.length > 1 ? (threadChain[threadChain.length - 2] as string) : null
  const delegationDepth = threadChain.length - 1

  return {
    ok: true,
    provenance: {
      actorUuid: claims.sub.toLowerCase(),
      organizationUuid: claims.organizationId.toLowerCase(),
      principal: claims.principal,
      orchestratorProject: claims.orchestratorProject,
      targetAppId: claims.targetAppId ?? null,
      threadChain,
      threadId,
      parentThreadId,
      delegationDepth,
      grantGeneration: claims.grantGeneration,
      expiresAt: claims.exp * 1000,
    },
  }
}

export type LeaseAccessMode = 'read' | 'read_write' | 'read_only'

export interface AccessDecision {
  allowed: boolean
  status: 200 | 403
  reasonCode: string
  reason: string
  targetNamespace: string
  accessMode: LeaseAccessMode
}

/**
 * Pure fail-closed RBAC evaluation for standing project-namespace access.
 * Any missing, expired, mismatched, revoked, stale-generation, depth-exceeded,
 * or disallowed write against a shared org cert returns `allowed: false, status: 403`.
 */
export function evaluateNamespaceAccess(
  ns: Pick<
    NamespaceRow,
    | 'kind'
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
  provenance: VerifiedProvenance | null | undefined,
  operation: LeaseOperation,
  sharedRef: string | null | undefined,
  now: number,
): AccessDecision {
  const targetNamespace = sharedRef ?? ns.namespace
  const accessMode: LeaseAccessMode = sharedRef
    ? 'read_only'
    : isWriteOperation(operation)
      ? 'read_write'
      : 'read'
  const deny = (reasonCode: string, reason: string): AccessDecision => ({
    allowed: false,
    status: 403,
    reasonCode,
    reason,
    targetNamespace,
    accessMode,
  })

  if (ns.kind !== 'app') {
    return deny('namespace_not_app', 'Standing leases can only be issued on app namespaces.')
  }
  if (ns.status !== 'active') {
    return deny('grant_revoked', 'Standing grant is revoked.')
  }
  if (ns.accessPolicy !== 'bootstrap_once_standing_project_access') {
    return deny('policy_disallows_standing', 'Namespace does not allow standing lease access.')
  }
  if (!provenance) {
    return deny('provenance_missing', 'Caller provenance is missing.')
  }
  if (provenance.expiresAt <= now) {
    return deny('provenance_expired', 'Caller provenance has expired.')
  }
  if (
    provenance.orchestratorProject !== ns.orchestratorProject ||
    provenance.orchestratorProject !== ns.repository
  ) {
    return deny('project_mismatch', 'Caller project does not match namespace repository.')
  }
  if (provenance.grantGeneration !== ns.grantGeneration) {
    return deny(
      'generation_mismatch',
      'Caller grant generation does not match current namespace generation.',
    )
  }
  // Always derive depth strictly from threadChain (B1).
  const derivedDepth = provenance.threadChain.length - 1
  if (derivedDepth !== provenance.delegationDepth) {
    return deny('depth_mismatch', 'Delegation depth does not match verified thread chain.')
  }
  if (derivedDepth === 0 && provenance.parentThreadId !== null) {
    return deny(
      'depth_zero_with_parent',
      'Root orchestrator provenance cannot have a parentThreadId.',
    )
  }
  if (derivedDepth > 0) {
    if (!ns.inheritToDelegatedWorkers) {
      return deny('delegation_disabled', 'Namespace does not permit delegated worker inheritance.')
    }
    if (!provenance.parentThreadId) {
      return deny('parent_thread_missing', 'Delegated worker provenance requires parentThreadId.')
    }
    if (derivedDepth > Math.min(ns.maxDelegationDepth, MAX_DELEGATION_DEPTH_CAP)) {
      return deny('delegation_depth_exceeded', 'Delegation depth exceeds namespace maximum.')
    }
  }
  if (
    operation === 'proxy_operation' &&
    (!provenance.targetAppId || provenance.targetAppId.trim().length === 0)
  ) {
    return deny(
      'target_app_id_required',
      'Proxy operation lease requires an explicit verified targetAppId claim.',
    )
  }
  if (sharedRef) {
    if (orgOfSlug(sharedRef.slice(4)) !== orgOfSlug(ns.repository)) {
      return deny(
        'cross_org_shared_ref',
        'Shared signing reference must belong to the same organisation.',
      )
    }
    if (!sharedRefs.includes(sharedRef)) {
      return deny(
        'shared_ref_not_bound',
        'Shared signing reference is not bound to this namespace.',
      )
    }
    if (isWriteOperation(operation)) {
      return deny('shared_ref_read_only', 'Shared org signing namespaces are strictly read-only.')
    }
  }

  return {
    allowed: true,
    status: 200,
    reasonCode: 'allowed',
    reason: 'allowed',
    targetNamespace,
    accessMode,
  }
}

export const actorIdOf = (ctx: SmContext): string =>
  ctx.actor.kind === 'user' ? `user:${ctx.actor.user.uuid}` : `sa:${ctx.actor.serviceAccountUuid}`

export const actorUuidOf = (ctx: SmContext): string =>
  ctx.actor.kind === 'user' ? ctx.actor.user.uuid : ctx.actor.serviceAccountUuid

const iso = (ms: number) => new Date(ms).toISOString()

export const namespaceJson = (ns: NamespaceRow, sharedRefs: string[]) => ({
  schemaVersion: PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION,
  id: ns.uuid,
  organizationId: ns.organizationUuid,
  projectId: ns.projectUuid,
  kind: ns.kind,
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
  custodyMode: ns.custodyMode,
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
  actor_id: row.actorId,
  principal: row.principal,
  thread_id: row.threadId,
  parent_thread_id: row.parentThreadId,
  delegation_depth: row.delegationDepth,
  grant_generation: row.grantGeneration,
  bootstrap_approval_id: row.bootstrapApprovalId,
  shared_ref: row.sharedRef,
  target_app_id: row.targetAppId,
  outcome: row.outcome,
  reason: row.reason,
  lease_id: row.leaseId,
  lease_expires_at: row.leaseExpiresAt === null ? null : iso(row.leaseExpiresAt),
  timestamp: iso(row.timestamp),
})

export function sanitizeAuditReason(reason: string | null | undefined, fallback: string): string {
  if (!reason) return fallback
  return AUDIT_REASON_RE.test(reason) ? reason : fallback
}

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
      | 'shared_refs_added'
      | 'secret_read'
      | 'secret_write'
      | 'secret_delete'
      | 'secret_version'
      | 'secret_sync'
      | 'secret_export'
      | 'access_denied'
    operation: LeaseOperation | 'admin'
    actorId: string
    principal: string
    threadId: string
    parentThreadId?: string | null
    delegationDepth?: number
    grantGeneration: number
    bootstrapApprovalId?: string | null
    sharedRef?: string | null
    targetAppId?: string | null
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
    actorId: entry.actorId,
    principal: entry.principal,
    threadId: entry.threadId,
    parentThreadId: entry.parentThreadId ?? null,
    delegationDepth: entry.delegationDepth ?? 0,
    grantGeneration: entry.grantGeneration,
    bootstrapApprovalId: entry.bootstrapApprovalId ?? null,
    sharedRef: entry.sharedRef ?? null,
    targetAppId: entry.targetAppId ?? null,
    outcome: entry.outcome,
    reason: sanitizeAuditReason(entry.reason, entry.outcome === 'allowed' ? 'allowed' : 'denied'),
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

/**
 * Loads active `sm_project_namespaces` rows mapped by `projectUuid` for secret-path RBAC (B2, B4).
 * Includes both `app` and `org` namespaces linked to any of the given project IDs.
 */
export async function loadNamespacesByProjects(
  db: Db,
  orgUuid: string,
  projectUuids: readonly string[],
): Promise<Map<string, NamespaceRow>> {
  const map = new Map<string, NamespaceRow>()
  if (projectUuids.length === 0) return map
  const rows = await db
    .select()
    .from(schema.smProjectNamespaces)
    .where(
      and(
        eq(schema.smProjectNamespaces.organizationUuid, orgUuid),
        inArray(schema.smProjectNamespaces.projectUuid, [...new Set(projectUuids)]),
      ),
    )
  for (const row of rows) {
    if (row.projectUuid) map.set(row.projectUuid, row)
  }
  return map
}

export interface ValidatedLease {
  lease: NamespaceLeaseRow
  appNamespace: NamespaceRow
  orgNamespace: NamespaceRow | null
}

/**
 * Loads and verifies a namespace lease in real time against the primary DB (B4):
 * - lease exists in `ctx.orgUuid`, belongs to the authenticated actor, is not revoked or expired
 * - backing `app` namespace is `active` and its `grantGeneration` still matches
 * - if `sharedRef` is set, backing `org` namespace is `active` and its `grantGeneration` still matches
 */
export async function loadValidLease(
  db: Db,
  ctx: SmContext,
  leaseId: string | undefined,
  now = Date.now(),
): Promise<ValidatedLease | null> {
  if (
    !leaseId ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(leaseId)
  ) {
    return null
  }
  const [lease] = await db
    .select()
    .from(schema.smNamespaceLeases)
    .where(
      and(
        eq(schema.smNamespaceLeases.uuid, leaseId.toLowerCase()),
        eq(schema.smNamespaceLeases.organizationUuid, ctx.orgUuid),
        isNull(schema.smNamespaceLeases.revokedAt),
      ),
    )
    .limit(1)
  if (!lease || lease.expiresAt <= now) return null

  if (ctx.actor.kind === 'user') {
    if (lease.actorUserUuid !== ctx.actor.user.uuid) return null
  } else {
    if (lease.actorServiceAccountUuid !== ctx.actor.serviceAccountUuid) return null
  }

  const [appNs] = await db
    .select()
    .from(schema.smProjectNamespaces)
    .where(
      and(
        eq(schema.smProjectNamespaces.uuid, lease.namespaceUuid),
        eq(schema.smProjectNamespaces.organizationUuid, ctx.orgUuid),
        eq(schema.smProjectNamespaces.status, 'active'),
        eq(schema.smProjectNamespaces.grantGeneration, lease.grantGeneration),
      ),
    )
    .limit(1)
  if (!appNs) return null

  let orgNs: NamespaceRow | null = null
  if (lease.sharedRef) {
    if (!lease.sharedRefNamespaceUuid || lease.orgGrantGeneration === null) return null
    const [foundOrg] = await db
      .select()
      .from(schema.smProjectNamespaces)
      .where(
        and(
          eq(schema.smProjectNamespaces.uuid, lease.sharedRefNamespaceUuid),
          eq(schema.smProjectNamespaces.organizationUuid, ctx.orgUuid),
          eq(schema.smProjectNamespaces.kind, 'org'),
          eq(schema.smProjectNamespaces.status, 'active'),
          eq(schema.smProjectNamespaces.grantGeneration, lease.orgGrantGeneration),
        ),
      )
      .limit(1)
    if (!foundOrg) return null
    orgNs = foundOrg
  }

  return { lease, appNamespace: appNs, orgNamespace: orgNs }
}

export type NamespaceAuditAction =
  | 'secret_read'
  | 'secret_write'
  | 'secret_delete'
  | 'secret_version'
  | 'secret_sync'
  | 'secret_export'
  | 'access_denied'

/**
 * Builds structured audit insert statements for every namespace bound to `projectUuids`.
 * Uses verified lease provenance when present, or fixed unverified identifiers on denial.
 * Never stores plaintext secret values or caller free-text.
 */
export function buildNamespaceSecretAuditStatements(
  db: Db,
  ctx: SmContext,
  namespaces: readonly NamespaceRow[],
  entry: {
    action: NamespaceAuditAction
    operation: LeaseOperation | 'admin'
    outcome: 'allowed' | 'denied'
    reason: string
    timestamp?: number
  },
) {
  if (namespaces.length === 0) return []
  const now = entry.timestamp ?? Date.now()
  const seen = new Set<string>()
  const uniqueNs = namespaces.filter((ns) => {
    if (seen.has(ns.uuid)) return false
    seen.add(ns.uuid)
    return true
  })
  const lease = ctx.namespaceLease?.lease ?? null
  const actorId = actorIdOf(ctx)
  const fallbackPrincipal = ctx.actor.kind === 'user' ? 'user:unverified' : 'sa:unverified'
  return uniqueNs.map((ns) =>
    namespaceAuditStatement(db, {
      organizationUuid: ctx.orgUuid,
      namespaceUuid: ns.uuid,
      namespace: ns.namespace,
      repository: ns.repository,
      action: entry.action,
      operation: entry.operation,
      actorId,
      principal: lease?.principal ?? fallbackPrincipal,
      threadId: lease?.threadId ?? 'thread-unverified',
      parentThreadId: lease?.parentThreadId ?? null,
      delegationDepth: lease?.delegationDepth ?? 0,
      grantGeneration: ns.grantGeneration,
      sharedRef: lease?.sharedRef ?? null,
      targetAppId: lease?.targetAppId ?? null,
      outcome: entry.outcome,
      reason: entry.reason,
      leaseId: lease?.uuid ?? null,
      leaseExpiresAt: lease?.expiresAt ?? null,
      timestamp: now,
    }),
  )
}

/**
 * Checks whether `ctx` (with optional validated lease) may access a project bound to `ns`.
 * Unbound projects (`ns === undefined`) always return `{ allowed: true }`.
 */
export function evaluateBoundProjectAccess(
  ctx: SmContext,
  ns: NamespaceRow | undefined,
  validatedLease: ValidatedLease | null,
  need: 'read' | 'write' | 'delete',
): { allowed: true } | { allowed: false; reason: string; reasonCode: string } {
  if (!ns) return { allowed: true }
  // Org owners/admins manage both app and org namespaces directly.
  if (ctx.admin) return { allowed: true }

  if (ns.kind === 'org') {
    if (need === 'write' || need === 'delete') {
      return {
        allowed: false,
        reasonCode: 'shared_ref_read_only',
        reason: 'Shared org signing namespaces are strictly read-only.',
      }
    }
    if (!validatedLease?.orgNamespace) {
      return {
        allowed: false,
        reasonCode: 'lease_required',
        reason: 'Active namespace lease required for shared org namespace.',
      }
    }
    if (validatedLease.orgNamespace.uuid !== ns.uuid) {
      return {
        allowed: false,
        reasonCode: 'lease_namespace_mismatch',
        reason: 'Namespace lease does not cover this shared org namespace.',
      }
    }
    return { allowed: true }
  }

  // `kind === 'app'`
  if (ns.status !== 'active') {
    return {
      allowed: false,
      reasonCode: 'grant_revoked',
      reason: 'Project namespace standing grant is revoked.',
    }
  }
  if (!validatedLease) {
    return {
      allowed: false,
      reasonCode: 'lease_required',
      reason: 'Active namespace lease required for this project.',
    }
  }
  if (validatedLease.lease.sharedRef !== null) {
    return {
      allowed: false,
      reasonCode: 'shared_lease_on_app',
      reason: 'Shared org lease cannot access an app namespace.',
    }
  }
  if (validatedLease.appNamespace.uuid !== ns.uuid) {
    return {
      allowed: false,
      reasonCode: 'lease_namespace_mismatch',
      reason: 'Namespace lease does not match this project namespace.',
    }
  }
  if ((need === 'write' || need === 'delete') && validatedLease.lease.accessMode !== 'read_write') {
    return {
      allowed: false,
      reasonCode: 'lease_read_only',
      reason: 'Write operation requires a read_write namespace lease.',
    }
  }
  if (
    need === 'delete' &&
    validatedLease.lease.operation !== 'delete' &&
    validatedLease.lease.operation !== 'write'
  ) {
    return {
      allowed: false,
      reasonCode: 'lease_operation_denied',
      reason: 'Delete operation requires a delete or write namespace lease.',
    }
  }
  return { allowed: true }
}

/**
 * Deterministic enforcement for `proxy_only` secrets (`*_ASC_API_KEY_P8_BASE64` or namespaces with
 * `custody_mode = 'proxy_only'`). Only a lease explicitly granted `proxy_operation` with a
 * non-empty broker-verified `target_app_id` may read such a secret (mo-955iys, ADR §3.2).
 */
export function evaluateProxyOnlyAccess(
  ctx: SmContext,
  key: string | null | undefined,
  nsList: readonly NamespaceRow[] | undefined,
  proxyOnlyFlag?: boolean | null,
): { allowed: true } | { allowed: false; reason: string; reasonCode: string } {
  if (!isProxyOnlySecret(key, nsList, proxyOnlyFlag)) return { allowed: true }
  if (ctx.admin && !ctx.namespaceLease) return { allowed: true }
  if (!nsList || nsList.length === 0) {
    return {
      allowed: false,
      reasonCode: 'proxy_only_namespace_required',
      reason: 'Proxy-only secret in an unbound project cannot be read by non-admins.',
    }
  }
  const lease = ctx.namespaceLease?.lease ?? null
  if (lease?.operation !== 'proxy_operation') {
    return {
      allowed: false,
      reasonCode: 'proxy_only_operation_required',
      reason: 'Proxy-only secret cannot be read with an ordinary lease; proxy_operation required.',
    }
  }
  if (!lease.targetAppId || lease.targetAppId.trim().length === 0) {
    return {
      allowed: false,
      reasonCode: 'target_app_id_required',
      reason: 'Proxy operation lease requires a non-empty verified target_app_id.',
    }
  }
  const targetNamespaceUuid = lease.sharedRef ? lease.sharedRefNamespaceUuid : lease.namespaceUuid
  if (!targetNamespaceUuid || !nsList.some((ns) => ns.uuid === targetNamespaceUuid)) {
    return {
      allowed: false,
      reasonCode: 'lease_namespace_mismatch',
      reason: 'Proxy operation lease does not match the secret project namespace.',
    }
  }
  return { allowed: true }
}

/**
 * Evaluates access against ALL namespaces linked to a project (fail-closed, R1).
 * If a project is linked to both an `org:` namespace and an `app:` namespace (legacy data or
 * misconfiguration), the `org:` namespace is evaluated first and ALL namespaces must allow access.
 */
export function evaluateBoundProjectListAccess(
  ctx: SmContext,
  nsList: readonly NamespaceRow[] | undefined,
  validatedLease: ValidatedLease | null,
  need: 'read' | 'write' | 'delete',
): { allowed: true } | { allowed: false; reason: string; reasonCode: string } {
  if (!nsList || nsList.length === 0) return { allowed: true }
  if (ctx.admin) return { allowed: true }
  // Always evaluate `org:` rows first so they can never be shadowed by an `app:` row (R1).
  const ordered = [...nsList].sort((a, b) => (a.kind === 'org' ? -1 : b.kind === 'org' ? 1 : 0))
  for (const ns of ordered) {
    const decision = evaluateBoundProjectAccess(ctx, ns, validatedLease, need)
    if (!decision.allowed) return decision
  }
  return { allowed: true }
}
