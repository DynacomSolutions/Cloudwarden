// Project-scoped secret namespace tables (mo-955iys).
// Re-exported by src/db/schema.ts so drizzle-kit and `schema.*` see these tables.
// Plaintext secret values are never stored or logged here; only metadata, RBAC bindings,
// leases, delegation provenance checks, and audit entries live in these tables.
import { index, integer, primaryKey, sqliteTable, text, uniqueIndex } from 'drizzle-orm/sqlite-core'
import { organizations, smProjects } from '../db/schema'

const id = () => text('uuid').primaryKey()
const createdAt = () => integer('created_at').notNull()
const updatedAt = () => integer('updated_at').notNull()

/**
 * Project-scoped secret namespace (`app:<org>/<repo>`) or shared read-only org signing namespace
 * (`org:<org>/<name>`). Mirrors `ProjectSecretNamespaceV1`.
 */
export const smProjectNamespaces = sqliteTable(
  'sm_project_namespaces',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    /** Optional linked Secrets Manager project. */
    projectUuid: text('project_uuid').references(() => smProjects.uuid, { onDelete: 'set null' }),
    /** Canonical lowercase namespace: `app:<org>/<repo>` or `org:<org>/<name>`. */
    namespace: text('namespace').notNull(),
    /** `app` for project namespaces, `org` for shared read-only org signing namespaces. */
    kind: text('kind').notNull().default('app'),
    /** Canonical lowercase `<org>/<repo>` for `app:` namespaces, or `<org>/<name>` for `org:`. */
    repository: text('repository').notNull(),
    /** `bootstrap_once_standing_project_access` | `per_request_approval`. */
    accessPolicy: text('access_policy').notNull(),
    /** Standing grant target project (`<org>/<repo>`) for `app:` namespaces. */
    orchestratorProject: text('orchestrator_project').notNull(),
    /** Whether verified delegated child workers inherit standing access. */
    inheritToDelegatedWorkers: integer('inherit_to_delegated_workers', { mode: 'boolean' })
      .notNull()
      .default(true),
    /** Maximum delegation chain depth (default 2, capped at 2 per ADR §5.2). */
    maxDelegationDepth: integer('max_delegation_depth').notNull().default(2),
    /** Monotonic integer >= 1, incremented on rotation, revocation, or re-bootstrap. */
    grantGeneration: integer('grant_generation').notNull().default(1),
    /** Immutable ID of the one-time owner approval that authorised standing access (`moq-...`). */
    bootstrapApprovalId: text('bootstrap_approval_id').notNull(),
    /** `active` | `revoked`. */
    status: text('status').notNull().default('active'),
    /** `short_lived_lease` | `proxy_only`. */
    custodyMode: text('custody_mode').notNull().default('short_lived_lease'),
    revokedAt: integer('revoked_at'),
    revokedByUserUuid: text('revoked_by_user_uuid'),
    revocationReason: text('revocation_reason'),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    uniqueIndex('sm_project_namespaces_org_ns_unique').on(t.organizationUuid, t.namespace),
    index('sm_project_namespaces_org_idx').on(t.organizationUuid),
    uniqueIndex('sm_project_namespaces_project_unique').on(t.projectUuid),
  ],
)

/**
 * Strictly read-only shared org signing namespace bindings attached to a project namespace
 * (for example `org:<org>/apple-distribution-cert` or `org:<org>/apple-developer-id-cert`).
 */
export const smNamespaceSharedRefs = sqliteTable(
  'sm_namespace_shared_refs',
  {
    namespaceUuid: text('namespace_uuid')
      .notNull()
      .references(() => smProjectNamespaces.uuid, { onDelete: 'cascade' }),
    /** Shared org namespace string (`org:<org>/<name>`). */
    sharedRef: text('shared_ref').notNull(),
    /** Always `read_only` for app-scoped orchestrators and workers. */
    accessMode: text('access_mode').notNull().default('read_only'),
    createdAt: createdAt(),
  },
  (t) => [
    primaryKey({ columns: [t.namespaceUuid, t.sharedRef] }),
    index('sm_namespace_shared_refs_ref_idx').on(t.sharedRef),
  ],
)

/**
 * Issued short-lived namespace leases checked atomically on every secret read/write/delete/sync.
 * Revocation or generation bump marks matching leases revoked immediately.
 */
export const smNamespaceLeases = sqliteTable(
  'sm_namespace_leases',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    namespaceUuid: text('namespace_uuid')
      .notNull()
      .references(() => smProjectNamespaces.uuid, { onDelete: 'cascade' }),
    /** Backing `org:` namespace row when `sharedRef` is set. */
    sharedRefNamespaceUuid: text('shared_ref_namespace_uuid').references(
      () => smProjectNamespaces.uuid,
      { onDelete: 'set null' },
    ),
    sharedRef: text('shared_ref'),
    /** Verified target application ID from broker token claims (ADR §6.5). */
    targetAppId: text('target_app_id'),
    /** `read` | `sign` | `write` | `update` | `delete` | `rotate`. */
    operation: text('operation').notNull(),
    /** `read` | `read_write` | `read_only`. */
    accessMode: text('access_mode').notNull(),
    /** Authenticated caller identity captured from server `ctx`. */
    actorUserUuid: text('actor_user_uuid'),
    actorServiceAccountUuid: text('actor_service_account_uuid'),
    principal: text('principal').notNull(),
    threadId: text('thread_id').notNull(),
    parentThreadId: text('parent_thread_id'),
    delegationDepth: integer('delegation_depth').notNull().default(0),
    /** Captured `sm_project_namespaces.grant_generation` at issuance. */
    grantGeneration: integer('grant_generation').notNull(),
    /** Captured org namespace `grant_generation` at issuance when `sharedRef` is set. */
    orgGrantGeneration: integer('org_grant_generation'),
    issuedAt: integer('issued_at').notNull(),
    expiresAt: integer('expires_at').notNull(),
    revokedAt: integer('revoked_at'),
  },
  (t) => [
    index('sm_namespace_leases_ns_idx').on(t.namespaceUuid),
    index('sm_namespace_leases_shared_ns_idx').on(t.sharedRefNamespaceUuid),
    index('sm_namespace_leases_org_exp_idx').on(t.organizationUuid, t.expiresAt),
  ],
)

/**
 * Structured audit log for standing namespace lease issuance and lifecycle events.
 * Records `(actor_id, namespace, repository, principal, thread_id, grant_generation, timestamp)`
 * with zero plaintext secret values and no arbitrary caller free-text.
 */
export const smNamespaceAuditLogs = sqliteTable(
  'sm_namespace_audit_logs',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    namespaceUuid: text('namespace_uuid')
      .notNull()
      .references(() => smProjectNamespaces.uuid, { onDelete: 'cascade' }),
    namespace: text('namespace').notNull(),
    repository: text('repository').notNull(),
    /** `lease_issued` | `grant_created` | `grant_revoked` | `generation_bumped` | `shared_refs_added` | `access_denied`. */
    action: text('action').notNull(),
    /** `read` | `sign` | `write` | `update` | `delete` | `rotate` | `admin`. */
    operation: text('operation').notNull(),
    /** Authenticated actor ID derived from server `ctx` (`user:<uuid>` or `sa:<uuid>`). */
    actorId: text('actor_id').notNull(),
    /** Verified principal identifier (never unverified caller free-text). */
    principal: text('principal').notNull(),
    /** Verified thread identifier (or fixed `thread-admin` / `thread-unverified`). */
    threadId: text('thread_id').notNull(),
    parentThreadId: text('parent_thread_id'),
    delegationDepth: integer('delegation_depth').notNull().default(0),
    grantGeneration: integer('grant_generation').notNull(),
    /** Owner approval reference stored separately from `thread_id`. */
    bootstrapApprovalId: text('bootstrap_approval_id'),
    /** Optional target shared ref when the lease was for a bound org signing namespace. */
    sharedRef: text('shared_ref'),
    /** Verified target application ID from broker token claims (ADR §6.5). */
    targetAppId: text('target_app_id'),
    /** `allowed` | `denied`. */
    outcome: text('outcome').notNull(),
    /** Fixed machine-readable reason code (no caller free-text or secret values). */
    reason: text('reason'),
    /** Lease ID when `action` is `lease_issued`, or null. */
    leaseId: text('lease_id'),
    /** Lease expiry epoch ms when `action` is `lease_issued`, or null. */
    leaseExpiresAt: integer('lease_expires_at'),
    /** Epoch ms timestamp of the event. */
    timestamp: integer('timestamp').notNull(),
  },
  (t) => [
    index('sm_namespace_audit_org_ts_idx').on(t.organizationUuid, t.timestamp),
    index('sm_namespace_audit_ns_ts_idx').on(t.namespaceUuid, t.timestamp),
  ],
)
