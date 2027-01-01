// GitHub Actions sync tables (mo-5pc8yw). Re-exported by src/db/schema.ts so drizzle-kit and
// `schema.*` see them. Credentials (GitHub token and Secrets Manager access token) are stored
// sealed under DATA_ENCRYPTION_KEY (src/orgs/sealed.ts), never in plaintext.
import { index, integer, sqliteTable, text } from 'drizzle-orm/sqlite-core'
import { organizations } from '../db/schema'

/**
 * One outbound GitHub Actions sync target belonging to an organisation. Syncs chosen Secrets
 * Manager secrets to GitHub Actions repository or organisation secrets and variables.
 */
export const ghActionsSyncTargets = sqliteTable(
  'gh_actions_sync_targets',
  {
    uuid: text('uuid').primaryKey(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    enabled: integer('enabled', { mode: 'boolean' }).notNull().default(true),
    /** `'repository'` or `'organization'`. */
    scope: text('scope').notNull(),
    /** GitHub organisation or user login. */
    owner: text('owner').notNull(),
    /** GitHub repository name; set only when `scope` is `'repository'`. */
    repo: text('repo'),
    /** GitHub REST API base URL (defaults to `https://api.github.com`). */
    apiBaseUrl: text('api_base_url').notNull().default('https://api.github.com'),
    /** Default visibility for organisation targets (`'all'`, `'private'`, `'selected'`). */
    defaultVisibility: text('default_visibility'),
    /** JSON array of integer repository IDs when `defaultVisibility` is `'selected'`. */
    defaultSelectedRepositoryIds: text('default_selected_repository_ids'),
    /** JSON array of `SyncMapping` items describing Secrets Manager to GitHub mappings. */
    mappings: text('mappings').notNull(),
    /** AES-256-GCM sealed JSON containing `githubToken` and `smAccessToken`. */
    sealedCredentials: text('sealed_credentials').notNull(),
    /** Optional 5-field UTC cron expression for periodic syncs. */
    scheduleCron: text('schedule_cron'),
    /** When true, scheduled sweeps sync whenever the organisation's Secrets Manager revision advances. */
    syncOnChange: integer('sync_on_change', { mode: 'boolean' }).notNull().default(false),
    /**
     * Explicit opt-in allowing a repository-scoped target to mint a short-lived, read-only
     * internal namespace lease for the exact matching active `app:<owner>/<repo>` namespace
     * (mo-1a30be). Disabled by default so bound projects fail closed.
     */
    allowAppNamespaceSync: integer('allow_app_namespace_sync', { mode: 'boolean' })
      .notNull()
      .default(false),
    /** Epoch ms of the next scheduled sync or retry backoff. */
    nextRunAt: integer('next_run_at'),
    /** Concurrency lease expiry (epoch ms); stops overlapping manual or cron runs. */
    leaseUntil: integer('lease_until').notNull().default(0),
    /** Random owner token for the active concurrency lease; cleared on release. */
    leaseToken: text('lease_token'),
    /** Monotonic configuration revision incremented on every PUT; prevents stale run clobbering. */
    configRevision: integer('config_revision').notNull().default(1),
    /** Organisation `secretsRevisionDate` observed on the last successful sync. */
    lastSyncedRevision: integer('last_synced_revision'),
    lastRunAt: integer('last_run_at'),
    lastSuccessAt: integer('last_success_at'),
    /** `'succeeded'`, `'partial'`, or `'failed'`. */
    lastStatus: text('last_status'),
    /** Safe error summary from the latest failed or partial run (never contains secrets). */
    lastError: text('last_error'),
    failureCount: integer('failure_count').notNull().default(0),
    createdAt: integer('created_at').notNull(),
    updatedAt: integer('updated_at').notNull(),
  },
  (t) => [
    index('gh_actions_sync_targets_org_idx').on(t.organizationUuid),
    index('gh_actions_sync_targets_due_idx').on(t.enabled, t.nextRunAt),
  ],
)

/**
 * Audit trail and run history for GitHub Actions syncs and target configuration changes.
 * No foreign keys: rows outlive deleted targets. Plaintext secret values are never stored here.
 */
export const ghActionsSyncRuns = sqliteTable(
  'gh_actions_sync_runs',
  {
    uuid: text('uuid').primaryKey(),
    organizationUuid: text('organization_uuid').notNull(),
    targetUuid: text('target_uuid').notNull(),
    /** `'manual'`, `'scheduled'`, `'change'`, `'config_created'`, `'config_updated'`, `'config_deleted'`. */
    trigger: text('trigger').notNull(),
    /** Acting member UUID for manual or configuration actions; null for scheduled sweeps. */
    actorUuid: text('actor_uuid'),
    /** `'started'`, `'succeeded'`, `'partial'`, or `'failed'`. */
    status: text('status').notNull(),
    secretsSynced: integer('secrets_synced').notNull().default(0),
    variablesSynced: integer('variables_synced').notNull().default(0),
    failedCount: integer('failed_count').notNull().default(0),
    /** JSON array of per-item outcomes (`targetName`, `kind`, `action`, optional safe `error`). */
    items: text('items'),
    /** Safe JSON destination metadata (`host`, `scope`, `owner`, `repo`). */
    destination: text('destination'),
    /** JSON array of changed field names for config audit events; null for sync runs. */
    changedFields: text('changed_fields'),
    /** Safe top-level error summary, or null. */
    error: text('error'),
    startedAt: integer('started_at').notNull(),
    finishedAt: integer('finished_at'),
  },
  (t) => [
    index('gh_actions_sync_runs_org_idx').on(t.organizationUuid, t.startedAt),
    index('gh_actions_sync_runs_target_idx').on(t.targetUuid, t.startedAt),
    index('gh_actions_sync_runs_started_idx').on(t.startedAt),
  ],
)
