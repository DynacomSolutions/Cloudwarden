// Doppler inbound sync tables for Secrets Manager (mo-fd4hu9).
// Service tokens and organisation encryption keys are sealed with `src/orgs/sealed.ts`
// (AES-256-GCM under DATA_ENCRYPTION_KEY, never falling back to JWT_SECRET).
// Plaintext secret values are never stored in D1; secret key names (`doppler_key` and conflict/
// removal reports) are stored in plaintext so operators can inspect sync status and conflicts.
import { index, integer, sqliteTable, text, uniqueIndex } from 'drizzle-orm/sqlite-core'
import { organizations, smProjects, smSecrets } from '../db/schema'

const id = () => text('uuid').primaryKey()
const createdAt = () => integer('created_at').notNull()
const updatedAt = () => integer('updated_at').notNull()

/**
 * One-way Doppler -> Secrets Manager project sync pair.
 * `sealedSecrets` holds `{ serviceToken, organizationKey }` sealed under DATA_ENCRYPTION_KEY.
 */
export const smDopplerSyncConfigs = sqliteTable(
  'sm_doppler_sync_configs',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    projectUuid: text('project_uuid')
      .notNull()
      .references(() => smProjects.uuid, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    dopplerProject: text('doppler_project').notNull(),
    dopplerConfig: text('doppler_config').notNull(),
    sealedSecrets: text('sealed_secrets').notNull(),
    /** Optional JSON string array of allowed Doppler key names, or null for all keys. */
    keyAllowlist: text('key_allowlist'),
    /** Optional key name prefix filter, or null. */
    keyPrefix: text('key_prefix'),
    /** When false (default), skips DOPPLER_PROJECT, DOPPLER_ENVIRONMENT and DOPPLER_CONFIG. */
    includeDopplerMeta: integer('include_doppler_meta', { mode: 'boolean' })
      .notNull()
      .default(false),
    enabled: integer('enabled', { mode: 'boolean' }).notNull().default(true),
    /** Optional five-field UTC cron expression (same syntax as PAM rotation schedules). */
    scheduleCron: text('schedule_cron'),
    /** Next due scheduled sync timestamp (epoch ms), or null when manual-only or disabled. */
    nextSyncAt: integer('next_sync_at'),
    /** Active run lease (epoch ms); prevents overlapping sync runs for the same pair. */
    leaseUntil: integer('lease_until').notNull().default(0),
    /** Random token identifying the worker holding the active lease, or null when idle. */
    leaseOwner: text('lease_owner'),
    lastSyncAt: integer('last_sync_at'),
    /** 'never' | 'succeeded' | 'succeeded_with_conflicts' | 'failed' */
    lastSyncStatus: text('last_sync_status').notNull().default('never'),
    lastSyncError: text('last_sync_error'),
    lastConflictCount: integer('last_conflict_count').notNull().default(0),
    failureCount: integer('failure_count').notNull().default(0),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    index('sm_doppler_sync_configs_org_idx').on(t.organizationUuid),
    index('sm_doppler_sync_configs_project_idx').on(t.projectUuid),
    index('sm_doppler_sync_configs_due_idx').on(t.enabled, t.nextSyncAt),
    uniqueIndex('sm_doppler_sync_configs_pair_unique').on(
      t.organizationUuid,
      t.projectUuid,
      t.dopplerProject,
      t.dopplerConfig,
    ),
  ],
)

/**
 * Per-key sync state for one Doppler sync config.
 * Tracks keyed HMAC-SHA256 digests of the last synced Doppler value and hashes of the Cloudwarden
 * ciphertext plus the synced revision timestamp, so local edits in Cloudwarden are always detected
 * and never silently overwritten. Secret key names (`dopplerKey`) are stored in plaintext.
 */
export const smDopplerSyncItems = sqliteTable(
  'sm_doppler_sync_items',
  {
    uuid: id(),
    syncConfigUuid: text('sync_config_uuid')
      .notNull()
      .references(() => smDopplerSyncConfigs.uuid, { onDelete: 'cascade' }),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    secretUuid: text('secret_uuid').references(() => smSecrets.uuid, { onDelete: 'set null' }),
    dopplerKey: text('doppler_key').notNull(),
    /** HMAC-SHA256 (base64url, keyed from DATA_ENCRYPTION_KEY + config uuid) of `<dopplerKey>\0<plaintextValue>`. */
    lastDopplerValueHash: text('last_doppler_value_hash').notNull(),
    /** SHA-256 (base64url) of `<encKey>\0<encValue>\0<encNote>` last written by Doppler sync. */
    lastSyncedCiphertextHash: text('last_synced_ciphertext_hash').notNull(),
    /** `sm_secrets.updated_at` written by Doppler sync; any mismatch indicates a local edit. */
    lastSyncedRevisionAt: integer('last_synced_revision_at').notNull(),
    /** 'synced' | 'conflict' | 'removed_upstream' */
    status: text('status').notNull().default('synced'),
    /** 'locally_edited' | 'locally_deleted' | 'locally_moved' | 'existing_local_secret' | null */
    conflictReason: text('conflict_reason'),
    conflictDetectedAt: integer('conflict_detected_at'),
    /** Keyed HMAC-SHA256 of the upstream Doppler value skipped due to conflict, or null. */
    pendingDopplerValueHash: text('pending_doppler_value_hash'),
    lastSyncedAt: integer('last_synced_at').notNull(),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    uniqueIndex('sm_doppler_sync_items_config_key_unique').on(t.syncConfigUuid, t.dopplerKey),
    index('sm_doppler_sync_items_org_idx').on(t.organizationUuid),
    index('sm_doppler_sync_items_secret_idx').on(t.secretUuid),
  ],
)

/** History of Doppler sync runs and their conflict/divergence reports (newest 50 kept per config). */
export const smDopplerSyncRuns = sqliteTable(
  'sm_doppler_sync_runs',
  {
    uuid: id(),
    syncConfigUuid: text('sync_config_uuid')
      .notNull()
      .references(() => smDopplerSyncConfigs.uuid, { onDelete: 'cascade' }),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    /** 'scheduled' | 'manual' */
    trigger: text('trigger').notNull(),
    triggeredByUserUuid: text('triggered_by_user_uuid'),
    /** 'succeeded' | 'succeeded_with_conflicts' | 'failed' */
    status: text('status').notNull(),
    createdCount: integer('created_count').notNull().default(0),
    updatedCount: integer('updated_count').notNull().default(0),
    unchangedCount: integer('unchanged_count').notNull().default(0),
    overwrittenCount: integer('overwritten_count').notNull().default(0),
    conflictCount: integer('conflict_count').notNull().default(0),
    removedUpstreamCount: integer('removed_upstream_count').notNull().default(0),
    /** JSON array of DopplerSyncConflict objects (key names and reasons only, never values). */
    conflictsJson: text('conflicts_json').notNull().default('[]'),
    /** JSON array of Doppler key names absent from the latest upstream pull. */
    removedUpstreamJson: text('removed_upstream_json').notNull().default('[]'),
    error: text('error'),
    startedAt: integer('started_at').notNull(),
    finishedAt: integer('finished_at').notNull(),
  },
  (t) => [
    index('sm_doppler_sync_runs_config_idx').on(t.syncConfigUuid, t.startedAt),
    index('sm_doppler_sync_runs_org_idx').on(t.organizationUuid),
  ],
)
