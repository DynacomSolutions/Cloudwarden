import { isSealedTwoFactorValue, sealBackupTwoFactor } from './auth/twofactor-secrets'
import { sealBackupUserSecrets } from './auth/user-secrets'
import { BACKUP_HOUR } from './backup-schedule'
import type { Bindings } from './env'
import { errorKind, log } from './log'
import { pruneExpiredEvents } from './orgs/events'

export { BACKUP_CRON } from './backup-schedule'

/**
 * Scheduled D1 export to R2 (TASKS #162). Each run writes JSONL part files (about 5 MB each, so memory
 * stays bounded) per table plus a manifest under `backups/<YYYY-MM-DD>/run-<epoch seconds>-<hex>/`.
 * The manifest is written last, so a run directory without one is incomplete. Reads are paged and are
 * not a point-in-time snapshot. Backups hold encrypted vault data and password hashes: keep the
 * bucket private.
 */

export const BACKUP_PREFIX = 'backups/'
export const BACKUP_CHECKPOINT_KEY = `${BACKUP_PREFIX}.in-progress.json`
export const BACKUP_LOCK_KEY = `${BACKUP_PREFIX}.lock`
export const RETENTION_DAYS = 14
export const DEFAULT_PAGE_SIZE = 200
/** Larger page size for narrow tables with only small fixed-width ID and metadata columns. */
export const NARROW_TABLE_PAGE_SIZE = 2000
export const PAGE_SIZE = DEFAULT_PAGE_SIZE
/**
 * Explicit allowlist of schema tables whose rows contain only small fixed-width IDs, timestamps,
 * flags or short metadata columns. Every other table (including any future table) defaults to
 * `DEFAULT_PAGE_SIZE` (200) so large encrypted payloads cannot OOM a Worker.
 */
export const NARROW_TABLES = new Set([
  'events',
  'cipher_user_state',
  'folders_ciphers',
  'ciphers_collections',
  'users_collections',
  'groups_users',
  'collections_groups',
  'sm_secrets_projects',
  'sm_access_policies',
  'notification_status',
  'sso_users',
  'sso_replay',
  'organization_subscriptions',
  'organization_scim',
  'security_tasks',
  'federation_nonces',
  'federation_item_folders',
  'pam_connector_assignments',
  'pam_rule_collections',
  'pam_rotation_jobs',
])
export const PART_BYTES = 5 * 1024 * 1024
/** Minimum interval between periodic checkpoint writes to stay well below R2's 1 write/sec per-key limit. */
export const CHECKPOINT_INTERVAL_MS = 5_000
/** Retry delays (ms) for the final checkpoint write when pausing on a step budget limit. */
export const FINAL_CHECKPOINT_RETRY_DELAYS_MS = [1_200, 2_400] as const
/**
 * Maximum D1 queries per daily invocation before saving a checkpoint to R2 and resuming on the next
 * scheduled trigger. Paid deployments keep their existing export allowance.
 */
export const MAX_QUERIES_PER_RUN = 600
/** Lower D1 query cap on hourly resumes to leave headroom for purge and federation resync. */
export const MAX_QUERIES_PER_HOURLY_RESUME = 400
/** Wall-clock budget per invocation before checkpointing to R2. */
export const MAX_STEP_MS = 20_000
/** Abandon and clean up an incomplete checkpoint older than 24 hours so backups never wedge. */
export const CHECKPOINT_TTL_MS = 24 * 60 * 60 * 1000
/** Stale R2 lease expiry so a crashed invocation cannot block subsequent backups. */
export const LOCK_TTL_MS = 10 * 60 * 1000
/** Strict format for backup run prefixes under `backups/`. */
export const BACKUP_RUN_PREFIX_RE = /^backups\/\d{4}-\d{2}-\d{2}\/run-\d+(?:-[0-9a-f]+)?\/$/

/**
 * Credentials that must not be copied into backups. The value written instead keeps NOT NULL
 * columns satisfiable; an empty refresh token is already treated as revoked, so devices must
 * sign in again after a restore.
 */
export const REDACTED_COLUMNS: Record<string, Record<string, null | string>> = {
  devices: { refresh_token: '', twofactor_remember: null, push_token: null },
  users: { email_new_token: null },
}

/**
 * JSON secret fields in two-factor tables that must never appear in plaintext inside backups.
 * Sealed (`v1.`) values stay intact so a backup remains restorable with `DATA_ENCRYPTION_KEY`;
 * any unsealed value is redacted before writing.
 */
export const REDACTED_TWOFACTOR_FIELDS: Record<string, Record<number, string>> = {
  twofactor: { 0: 'key', 2: 'clientSecret' },
  organization_twofactor: { 6: 'clientSecret' },
}

/**
 * Short-lived auth state that is useless after a restore and sensitive to keep. Login-with-device
 * requests hold key material and approvals, so they are never exported.
 */
export const EXCLUDED_TABLES = new Set(['admin_rate_limits', 'auth_requests'])

export interface ManifestPart {
  key: string
  rows: number
  bytes: number
  sha256: string
}

export interface ManifestTable {
  name: string
  rows: number
  /** Ordered part files; empty for an empty table. */
  parts: ManifestPart[]
}

export interface Manifest {
  version: 2
  createdAt: string
  tables: ManifestTable[]
}

export interface BackupResult {
  prefix: string
  tables: number
  rows: number
  deleted: number
  completed: boolean
}

export interface BackupCheckpoint {
  version: 2
  prefix: string
  startedAt: string
  updatedAt: string
  tableNames: string[]
  tableIndex: number
  afterRowid: number
  completedTables: ManifestTable[]
  currentParts: ManifestPart[]
  currentRows: number
}

export interface ExportStepOptions {
  pageSize?: number
  partBytes?: number
  /** When given, legacy plain user and 2FA secrets are encrypted first so no backup holds one. */
  env?: Bindings
  /** Maximum D1 queries to run in this invocation before checkpointing to R2. */
  maxQueries?: number
  /** Maximum wall-clock milliseconds to run in this invocation before checkpointing to R2. */
  maxStepMs?: number
  /** Clock function used for wall-clock step budget checks (defaults to `Date.now`). */
  clock?: () => number
  /** Minimum interval between periodic checkpoint writes (defaults to `CHECKPOINT_INTERVAL_MS`). */
  checkpointIntervalMs?: number
  /** Retry delays in ms for the final checkpoint write on budget pause (defaults to `FINAL_CHECKPOINT_RETRY_DELAYS_MS`). */
  checkpointRetryDelaysMs?: readonly number[]
  /** Maximum age of a saved checkpoint before it is discarded as stale. */
  checkpointTtlMs?: number
  /** Maximum age of an R2 backup lease before another invocation may take it over. */
  lockTtlMs?: number
  /** Whether to load/save checkpoints and acquire the R2 lease (`true` for scheduled runs). */
  resume?: boolean
}

export type ExportStepResult =
  | {
      completed: true
      prefix: string
      manifest: Manifest
      queriesUsed: number
    }
  | {
      completed: false
      prefix: string
      manifest: null
      checkpoint: BackupCheckpoint | null
      queriesUsed: number
      skipped?: boolean
    }

export interface RunBackupOptions {
  pageSize?: number
  partBytes?: number
  maxQueries?: number
  maxStepMs?: number
  clock?: () => number
  checkpointIntervalMs?: number
  checkpointRetryDelaysMs?: readonly number[]
  checkpointTtlMs?: number
  lockTtlMs?: number
}

// Keep the entire Free backup invocation below 40 statements, including retention.
export const FREE_CRON_QUERIES = 39
export const FREE_BACKUP_QUERIES = 32

/** A page read and a guarded re-seal must both fit or a legacy row cannot make progress. */
export function backupQueryLimit(value: string | undefined, fallback: number): number {
  if (!value) return fallback
  const parsed = Number(value)
  if (/^[1-9]\d*$/.test(value) && parsed >= 2 && parsed <= fallback) return parsed
  log('warn', 'backup.invalid_query_limit', { fallback })
  return fallback
}

export function queryLimit(env: Bindings, paidLimit: number): number {
  return backupQueryLimit(
    env.BACKUP_MAX_QUERIES,
    env.WORKERS_FREE === 'true' ? FREE_BACKUP_QUERIES : paidLimit,
  )
}

const quote = (name: string) => `"${name.replace(/"/g, '""')}"`

function toBase64(bytes: number[]): string {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s)
}

/** JSON replacer: D1 returns BLOB columns as number arrays; tag them so restore can rebuild them. */
function encodeRow(row: Record<string, unknown>): string {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(row))
    out[k] = Array.isArray(v) ? { $blob: toBase64(v as number[]) } : v
  return JSON.stringify(out)
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  return Array.from(d, (b) => b.toString(16).padStart(2, '0')).join('')
}

export async function listTables(db: D1Database): Promise<string[]> {
  const { results } = await db
    .prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '\\_cf\\_%' ESCAPE '\\' AND name != 'd1_migrations' ORDER BY name",
    )
    .all<{ name: string }>()
  return results.map((r) => r.name).filter((n) => !EXCLUDED_TABLES.has(n))
}

/** Page through a table by rowid so memory use per query stays bounded and ordering is stable. */
export async function* readTable(
  db: D1Database,
  table: string,
  pageSize = PAGE_SIZE,
): AsyncGenerator<Record<string, unknown>[]> {
  let after = -1
  for (;;) {
    const { results } = await db
      .prepare(
        `SELECT rowid AS __rowid, * FROM ${quote(table)} WHERE rowid > ? ORDER BY rowid LIMIT ?`,
      )
      .bind(after, pageSize)
      .all<Record<string, unknown>>()
    if (results.length === 0) return
    after = results[results.length - 1]?.__rowid as number
    yield results.map(({ __rowid, ...row }) => row)
    if (results.length < pageSize) return
  }
}

export function backupDate(now: Date): string {
  return now.toISOString().slice(0, 10)
}

function randomHex(bytes = 4): string {
  const buf = new Uint8Array(bytes)
  crypto.getRandomValues(buf)
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('')
}

export function runPrefix(now: Date): string {
  return `${BACKUP_PREFIX}${backupDate(now)}/run-${Math.floor(now.getTime() / 1000)}-${randomHex(4)}/`
}

export function isValidBackupPrefix(prefix: string): boolean {
  return BACKUP_RUN_PREFIX_RE.test(prefix)
}

export function pageSizeForTable(table: string, requestedPageSize?: number): number {
  const limit = NARROW_TABLES.has(table) ? NARROW_TABLE_PAGE_SIZE : DEFAULT_PAGE_SIZE
  return requestedPageSize === undefined ? limit : Math.min(requestedPageSize, limit)
}

function sleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve()
  return new Promise((resolve) => setTimeout(resolve, ms))
}

interface BackupLock {
  token: string
  acquiredAt: string
}

async function acquireLock(bucket: R2Bucket, now: Date, lockTtlMs: number): Promise<string | null> {
  const token = randomHex(16)
  const body = JSON.stringify({ token, acquiredAt: now.toISOString() } satisfies BackupLock)
  const created = await bucket.put(BACKUP_LOCK_KEY, body, {
    onlyIf: { etagDoesNotMatch: '*' },
    httpMetadata: { contentType: 'application/json' },
  })
  if (created !== null) return token

  const existing = await bucket.get(BACKUP_LOCK_KEY)
  if (!existing) {
    const retried = await bucket.put(BACKUP_LOCK_KEY, body, {
      onlyIf: { etagDoesNotMatch: '*' },
      httpMetadata: { contentType: 'application/json' },
    })
    return retried !== null ? token : null
  }

  let stale = false
  try {
    const parsed = JSON.parse(await existing.text()) as Partial<BackupLock>
    const acquiredMs =
      typeof parsed.acquiredAt === 'string' ? Date.parse(parsed.acquiredAt) : Number.NaN
    stale = Number.isNaN(acquiredMs) || now.getTime() - acquiredMs > lockTtlMs
  } catch {
    stale = true
  }
  if (!stale) return null

  const taken = await bucket.put(BACKUP_LOCK_KEY, body, {
    onlyIf: { etagMatches: existing.etag },
    httpMetadata: { contentType: 'application/json' },
  })
  return taken !== null ? token : null
}

async function releaseLock(bucket: R2Bucket, token: string): Promise<void> {
  try {
    const current = await bucket.get(BACKUP_LOCK_KEY)
    if (!current) return
    const parsed = JSON.parse(await current.text()) as Partial<BackupLock>
    if (parsed.token === token) {
      await bucket.delete(BACKUP_LOCK_KEY)
    }
  } catch {
    // Best-effort release; stale locks expire after LOCK_TTL_MS.
  }
}

function isValidCheckpoint(v: unknown): v is BackupCheckpoint {
  if (!v || typeof v !== 'object') return false
  const c = v as Record<string, unknown>
  return (
    c.version === 2 &&
    typeof c.prefix === 'string' &&
    isValidBackupPrefix(c.prefix) &&
    typeof c.startedAt === 'string' &&
    typeof c.updatedAt === 'string' &&
    Array.isArray(c.tableNames) &&
    c.tableNames.every((n) => typeof n === 'string') &&
    typeof c.tableIndex === 'number' &&
    Number.isInteger(c.tableIndex) &&
    c.tableIndex >= 0 &&
    c.tableIndex <= c.tableNames.length &&
    typeof c.afterRowid === 'number' &&
    Number.isInteger(c.afterRowid) &&
    c.afterRowid >= -1 &&
    Array.isArray(c.completedTables) &&
    Array.isArray(c.currentParts) &&
    typeof c.currentRows === 'number' &&
    Number.isInteger(c.currentRows) &&
    c.currentRows >= 0
  )
}

async function deletePrefixObjects(bucket: R2Bucket, prefix: string): Promise<void> {
  if (!isValidBackupPrefix(prefix)) {
    throw new Error('refusing to delete objects outside a valid backup run prefix')
  }
  let cursor: string | undefined
  for (;;) {
    const page = await bucket.list({ prefix, cursor })
    const keys = page.objects.map((o) => o.key)
    for (let i = 0; i < keys.length; i += 1000) {
      await bucket.delete(keys.slice(i, i + 1000)).catch(() => {})
    }
    if (!page.truncated) break
    cursor = page.cursor
  }
}

async function loadCheckpoint(
  bucket: R2Bucket,
  now: Date,
  ttlMs: number,
  env?: Bindings,
): Promise<BackupCheckpoint | null> {
  const obj = await bucket.get(BACKUP_CHECKPOINT_KEY)
  if (!obj) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(await obj.text())
  } catch {
    log('warn', 'backup.checkpoint_invalid', {}, env)
    await bucket.delete(BACKUP_CHECKPOINT_KEY).catch(() => {})
    return null
  }
  if (!isValidCheckpoint(parsed)) {
    log('warn', 'backup.checkpoint_invalid', {}, env)
    await bucket.delete(BACKUP_CHECKPOINT_KEY).catch(() => {})
    return null
  }
  const updatedMs = Date.parse(parsed.updatedAt)
  if (Number.isNaN(updatedMs) || now.getTime() - updatedMs > ttlMs) {
    log('warn', 'backup.checkpoint_expired', { prefix: parsed.prefix }, env)
    await bucket.delete(BACKUP_CHECKPOINT_KEY).catch(() => {})
    const hasManifest = await bucket.head(`${parsed.prefix}manifest.json`)
    if (!hasManifest) await deletePrefixObjects(bucket, parsed.prefix)
    return null
  }
  return parsed
}

/**
 * Encrypt the fields from this page before serialisation. Each row needs at most one
 * compare-and-set. A concurrent update wins in D1, while the backup keeps the sealed
 * snapshot it read. An unprocessed row is read again when its checkpoint resumes.
 */
async function prepareReseal(
  env: Bindings,
  db: D1Database,
  table: string,
  row: Record<string, unknown>,
): Promise<D1PreparedStatement | null> {
  if (table === 'users') {
    const { uuid, api_key: key, totp_recover: code } = row
    const sealed = await sealBackupUserSecrets(
      env,
      uuid as string,
      key as string | null,
      code as string | null,
    )
    if (sealed.api_key === key && sealed.totp_recover === code) return null
    Object.assign(row, sealed)
    return db
      .prepare(
        'UPDATE users SET api_key = ?, totp_recover = ? WHERE uuid = ? AND api_key IS ? AND totp_recover IS ?',
      )
      .bind(sealed.api_key, sealed.totp_recover, uuid, key, code)
  }
  const org = table === 'organization_twofactor'
  const provider = org
    ? row.atype === 6
      ? 'org-duo'
      : null
    : row.atype === 0
      ? 'authenticator'
      : row.atype === 2
        ? 'duo'
        : null
  if (!provider || typeof row.data !== 'string') return null
  const owner = org ? row.organization_uuid : row.user_uuid
  const original = row.data
  const sealed = await sealBackupTwoFactor(env, provider, owner as string, original)
  if (!sealed) return null
  row.data = sealed
  return db
    .prepare(
      org
        ? 'UPDATE organization_twofactor SET data = ? WHERE uuid = ? AND data = ?'
        : 'UPDATE twofactor SET data = ? WHERE uuid = ? AND data = ?',
    )
    .bind(sealed, row.uuid, original)
}

/**
 * Exports D1 to R2, optionally checkpointing progress to R2 when approaching the per-invocation
 * D1 query budget (`maxQueries`) so large databases complete across multiple cron invocations.
 */
export async function exportDatabaseStep(
  db: D1Database,
  bucket: R2Bucket,
  now: Date,
  options: ExportStepOptions = {},
): Promise<ExportStepResult> {
  const requestedPageSize = options.pageSize
  const partBytes = options.partBytes ?? PART_BYTES
  const env = options.env
  const maxQueries = options.maxQueries ?? MAX_QUERIES_PER_RUN
  const maxStepMs = options.maxStepMs ?? MAX_STEP_MS
  const clock = options.clock ?? Date.now
  const checkpointIntervalMs = options.checkpointIntervalMs ?? CHECKPOINT_INTERVAL_MS
  const checkpointRetryDelaysMs =
    options.checkpointRetryDelaysMs ?? FINAL_CHECKPOINT_RETRY_DELAYS_MS
  const checkpointTtlMs = options.checkpointTtlMs ?? CHECKPOINT_TTL_MS
  const lockTtlMs = options.lockTtlMs ?? LOCK_TTL_MS
  const resume = options.resume ?? true
  const deadline = clock() + maxStepMs

  let lockToken: string | null = null
  if (resume) {
    lockToken = await acquireLock(bucket, now, lockTtlMs)
    if (lockToken === null) {
      log('info', 'backup.locked', {}, env)
      return {
        completed: false,
        prefix: '',
        manifest: null,
        checkpoint: null,
        queriesUsed: 0,
        skipped: true,
      }
    }
  }

  try {
    const existing = resume ? await loadCheckpoint(bucket, now, checkpointTtlMs, env) : null
    const resumed = existing !== null
    const prefix = existing ? existing.prefix : runPrefix(now)
    const startedAt = existing ? existing.startedAt : now.toISOString()
    const encoder = new TextEncoder()
    const written: string[] = []
    let queriesUsed = 0
    let checkpointAttempted = false
    let lastCheckpointAt = Number.NEGATIVE_INFINITY

    const budgetExhausted = () => resume && (queriesUsed >= maxQueries || clock() >= deadline)

    if (!resumed) {
      // A rerun with the same prefix must never leave an old manifest next to new parts.
      await bucket.delete(`${prefix}manifest.json`)
    }

    try {
      let tableNames: string[]
      if (existing) {
        tableNames = existing.tableNames
      } else {
        queriesUsed++
        tableNames = await listTables(db)
      }
      const completedTables: ManifestTable[] = existing ? [...existing.completedTables] : []
      let tableIndex = existing ? existing.tableIndex : 0
      let afterRowid = existing ? existing.afterRowid : -1
      let currentParts: ManifestPart[] = existing ? [...existing.currentParts] : []
      let currentRows = existing ? existing.currentRows : 0

      const writeCheckpoint = async (): Promise<BackupCheckpoint> => {
        const checkpoint: BackupCheckpoint = {
          version: 2,
          prefix,
          startedAt,
          updatedAt: now.toISOString(),
          tableNames,
          tableIndex,
          afterRowid,
          completedTables,
          currentParts,
          currentRows,
        }
        checkpointAttempted = true
        lastCheckpointAt = clock()
        await bucket.put(BACKUP_CHECKPOINT_KEY, JSON.stringify(checkpoint), {
          httpMetadata: { contentType: 'application/json' },
        })
        // Any parts written so far are now durably referenced by the saved checkpoint.
        written.length = 0
        return checkpoint
      }

      const persistPeriodicCheckpoint = async (): Promise<void> => {
        if (clock() - lastCheckpointAt < checkpointIntervalMs) return
        try {
          await writeCheckpoint()
        } catch (err) {
          log('warn', 'backup.checkpoint_write_failed', { errorKind: errorKind(err) }, env)
        }
      }

      const saveCheckpoint = async (): Promise<ExportStepResult> => {
        let lastErr: unknown
        for (let attempt = 0; attempt <= checkpointRetryDelaysMs.length; attempt++) {
          try {
            const checkpoint = await writeCheckpoint()
            return { completed: false, prefix, manifest: null, checkpoint, queriesUsed }
          } catch (err) {
            lastErr = err
            const delay = checkpointRetryDelaysMs[attempt]
            if (delay !== undefined) {
              await sleep(delay)
            }
          }
        }
        throw lastErr
      }

      while (tableIndex < tableNames.length) {
        if (budgetExhausted()) {
          return await saveCheckpoint()
        }

        const name = tableNames[tableIndex] as string
        const tablePageSize = pageSizeForTable(name, requestedPageSize)
        const redact = REDACTED_COLUMNS[name]
        const sensitive =
          name === 'users' || name === 'twofactor' || name === 'organization_twofactor'
        const parts = currentParts
        let rows = currentRows
        let lines: string[] = []
        let size = 0
        let partRows = 0

        const flush = async (): Promise<boolean> => {
          if (partRows === 0) return false
          const bytes = encoder.encode(`${lines.join('\n')}\n`)
          const key = `${prefix}${name}.${String(parts.length + 1).padStart(4, '0')}.jsonl`
          await bucket.put(key, bytes, { httpMetadata: { contentType: 'application/x-ndjson' } })
          written.push(key)
          parts.push({ key, rows: partRows, bytes: bytes.length, sha256: await sha256Hex(bytes) })
          lines = []
          size = 0
          partRows = 0
          return true
        }

        let tableDone = false
        for (;;) {
          if (budgetExhausted()) {
            await flush()
            currentParts = parts
            currentRows = rows
            return await saveCheckpoint()
          }
          queriesUsed++
          const { results } = await db
            .prepare(
              `SELECT rowid AS __rowid, * FROM ${quote(name)} WHERE rowid > ? ORDER BY rowid LIMIT ?`,
            )
            .bind(afterRowid, tablePageSize)
            .all<Record<string, unknown>>()
          if (results.length === 0) {
            tableDone = true
            break
          }
          for (const rawRow of results) {
            const rowid = rawRow.__rowid as number
            const { __rowid: _rid, ...row } = rawRow
            if (env && sensitive) {
              const update = await prepareReseal(env, db, name, row)
              if (update) {
                if (budgetExhausted()) {
                  await flush()
                  currentParts = parts
                  currentRows = rows
                  return await saveCheckpoint()
                }
                queriesUsed++
                await update.run()
              }
            }
            const line = encodeRow(redactRow(name, redact, row))
            lines.push(line)
            size += line.length + 1
            partRows++
            rows++
            afterRowid = rowid
            if (size >= partBytes) {
              await flush()
              if (resume) {
                currentParts = parts
                currentRows = rows
                await persistPeriodicCheckpoint()
              }
            }
          }
          if (results.length < tablePageSize) {
            tableDone = true
            break
          }
        }

        if (tableDone) {
          const flushed = await flush()
          completedTables.push({ name, rows, parts })
          tableIndex++
          afterRowid = -1
          currentParts = []
          currentRows = 0
          if (resume && flushed && tableIndex < tableNames.length) {
            await persistPeriodicCheckpoint()
          }
        }
      }

      const manifest: Manifest = { version: 2, createdAt: startedAt, tables: completedTables }
      await bucket.put(`${prefix}manifest.json`, JSON.stringify(manifest, null, 2), {
        httpMetadata: { contentType: 'application/json' },
      })
      if (resume) await bucket.delete(BACKUP_CHECKPOINT_KEY).catch(() => {})
      return { completed: true, prefix, manifest, queriesUsed }
    } catch (err) {
      if (!checkpointAttempted) {
        // Best effort: remove uncheckpointed parts written during this failed attempt. Once any
        // checkpoint write has been attempted in this step, keep written parts intact because the
        // checkpoint may have been persisted despite an ambiguous error; resuming overwrites the
        // same keys and checkpoint expiry cleans up abandoned prefixes.
        for (let i = 0; i < written.length; i += 1000)
          await bucket.delete(written.slice(i, i + 1000)).catch(() => {})
      }
      throw err
    }
  } finally {
    if (lockToken !== null) {
      await releaseLock(bucket, lockToken)
    }
  }
}

export async function exportDatabase(
  db: D1Database,
  bucket: R2Bucket,
  now: Date,
  pageSize?: number,
  partBytes = PART_BYTES,
  /** When given, legacy plain user and 2FA secrets are encrypted first so no backup holds one. */
  env?: Bindings,
): Promise<{ prefix: string; manifest: Manifest }> {
  const res = await exportDatabaseStep(db, bucket, now, {
    pageSize,
    partBytes,
    env,
    maxQueries: Number.POSITIVE_INFINITY,
    maxStepMs: Number.POSITIVE_INFINITY,
    resume: false,
  })
  if (!res.completed) throw new Error('exportDatabase did not complete')
  return { prefix: res.prefix, manifest: res.manifest }
}

/** Replacement values for the redacted columns that exist on this row. */
function pick(redact: Record<string, null | string>, row: Record<string, unknown>) {
  return Object.fromEntries(Object.entries(redact).filter(([k]) => k in row))
}

function redactRow(
  table: string,
  redact: Record<string, null | string> | undefined,
  row: Record<string, unknown>,
): Record<string, unknown> {
  const next = redact ? { ...row, ...pick(redact, row) } : { ...row }
  if (table === 'users') {
    // A manual export without a key must never copy legacy plaintext.
    for (const field of ['api_key', 'totp_recover']) {
      const value = next[field]
      if (typeof value === 'string' && !value.startsWith('v1.')) next[field] = null
    }
  }
  const tfFields = REDACTED_TWOFACTOR_FIELDS[table]
  if (tfFields && typeof next.atype === 'number' && typeof next.data === 'string') {
    const field = tfFields[next.atype]
    if (field) {
      try {
        const parsed: unknown = JSON.parse(next.data)
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          const obj = parsed as Record<string, unknown>
          if (typeof obj[field] === 'string' && !isSealedTwoFactorValue(obj[field])) {
            next.data = JSON.stringify({ ...obj, [field]: '' })
          }
        } else {
          next.data = '{}'
        }
      } catch {
        next.data = '{}'
      }
    }
  }
  return next
}

/** Delete backup prefixes older than the retention window. Returns the number of objects removed. */
export async function pruneBackups(
  bucket: R2Bucket,
  now: Date,
  keepDays = RETENTION_DAYS,
): Promise<number> {
  const today = Date.parse(backupDate(now))
  let deleted = 0
  let cursor: string | undefined
  for (;;) {
    const page = await bucket.list({ prefix: BACKUP_PREFIX, cursor })
    const stale = page.objects
      .map((o) => o.key)
      .filter((key) => {
        const date = /^backups\/(\d{4}-\d{2}-\d{2})\//.exec(key)?.[1]
        if (!date) return false
        const ageDays = (today - Date.parse(date)) / 86_400_000
        return ageDays >= keepDays
      })
    for (let i = 0; i < stale.length; i += 1000) await bucket.delete(stale.slice(i, i + 1000))
    deleted += stale.length
    if (!page.truncated) break
    cursor = page.cursor
  }
  return deleted
}

export async function runBackup(
  env: Bindings,
  now: Date,
  options: RunBackupOptions = {},
): Promise<BackupResult> {
  try {
    const res = await exportDatabaseStep(env.DB, env.ATTACHMENTS, now, {
      pageSize: options.pageSize,
      partBytes: options.partBytes ?? PART_BYTES,
      env,
      maxQueries: options.maxQueries ?? queryLimit(env, MAX_QUERIES_PER_RUN),
      maxStepMs: options.maxStepMs ?? MAX_STEP_MS,
      clock: options.clock,
      checkpointIntervalMs: options.checkpointIntervalMs,
      checkpointRetryDelaysMs: options.checkpointRetryDelaysMs,
      checkpointTtlMs: options.checkpointTtlMs ?? CHECKPOINT_TTL_MS,
      lockTtlMs: options.lockTtlMs ?? LOCK_TTL_MS,
      resume: true,
    })
    if (!res.completed) {
      if (res.skipped || !res.checkpoint) {
        return {
          prefix: res.prefix,
          tables: 0,
          rows: 0,
          deleted: 0,
          completed: false,
        }
      }
      const rows =
        res.checkpoint.completedTables.reduce((n, t) => n + t.rows, 0) + res.checkpoint.currentRows
      log(
        'info',
        'backup.checkpointed',
        {
          prefix: res.prefix,
          completedTables: res.checkpoint.completedTables.length,
          remainingTables: res.checkpoint.tableNames.length - res.checkpoint.tableIndex,
          rows,
          queriesUsed: res.queriesUsed,
        },
        env,
      )
      return {
        prefix: res.prefix,
        tables: res.checkpoint.completedTables.length,
        rows,
        deleted: 0,
        completed: false,
      }
    }
    const deleted = await pruneBackups(env.ATTACHMENTS, now)
    const rows = res.manifest.tables.reduce((n, t) => n + t.rows, 0)
    log(
      'info',
      'backup.done',
      {
        prefix: res.prefix,
        tables: res.manifest.tables.length,
        rows,
        deleted,
        queriesUsed: res.queriesUsed,
      },
      env,
    )
    return {
      prefix: res.prefix,
      tables: res.manifest.tables.length,
      rows,
      deleted,
      completed: true,
    }
  } catch (err) {
    log('error', 'backup.failed', { errorKind: errorKind(err) }, env)
    throw err
  }
}

/**
 * Resumes an in-progress checkpointed backup if one exists in R2. Returns `null` without touching
 * D1 when no checkpoint is present, so the hourly cron pays no D1 cost during normal operation.
 */
export async function resumeBackupIfPending(
  env: Bindings,
  now: Date,
  options: RunBackupOptions = {},
): Promise<BackupResult | null> {
  const pending = await env.ATTACHMENTS.head(BACKUP_CHECKPOINT_KEY)
  if (!pending) return null
  if (options.maxQueries !== undefined && options.maxQueries < 2) {
    // Keep the checkpoint intact. A single spare query cannot also re-seal a legacy row.
    log('warn', 'backup.resume_deferred', {}, env)
    return null
  }
  return runBackup(env, now, {
    ...options,
    maxQueries: options.maxQueries ?? queryLimit(env, MAX_QUERIES_PER_HOURLY_RESUME),
  })
}

/** A failed retention sweep must not suppress the daily backup. */
export async function startDailyBackup(env: Bindings, now: Date): Promise<void> {
  try {
    // Each batch atomically deletes expired events and clamps delivery cursors.
    const maxBatches = Math.floor((FREE_CRON_QUERIES - FREE_BACKUP_QUERIES) / 2)
    await pruneExpiredEvents(
      env,
      now.getTime(),
      env.WORKERS_FREE === 'true' ? { maxBatches } : undefined,
    )
  } catch (err) {
    log('error', 'events.prune_failed', { errorKind: errorKind(err) }, env)
  }
  await runBackup(env, now)
}

/** One bounded Free export step. No other scheduled work shares this invocation. */
export async function runFreeBackupStep(env: Bindings, scheduledTime: number): Promise<void> {
  const free = { ...env, WORKERS_FREE: 'true' }
  const now = new Date(scheduledTime)
  if (now.getUTCHours() === BACKUP_HOUR) await startDailyBackup(free, now)
  else await resumeBackupIfPending(free, now)
}
