// One-way Doppler -> Cloudwarden Secrets Manager sync engine (mo-fd4hu9).
//
// Pulls secrets from a Doppler (project, config) pair using a Doppler service token (`dp.st.*`
// format; operators should issue a read-only token scoped to one config) stored sealed at rest
// under DATA_ENCRYPTION_KEY, encrypts each secret as a Bitwarden Type 2 EncString under the
// sealed organisation symmetric key, and writes changes atomically to D1. Local edits, deletions,
// moves and pre-existing secrets in Cloudwarden are always detected and reported as conflicts
// instead of being silently overwritten, including edits racing between snapshot and batch commit.
import { and, desc, eq, inArray, isNull, lte, type SQL, sql } from 'drizzle-orm'
import { z } from 'zod'
import { sha256B64u, toB64u, utf8 } from '../auth/crypto'
import { changes, createDb, type Db, runBatch, schema } from '../db'
import type { Bindings } from '../env'
import { errorKind, log } from '../log'
import { EventSystemUser, EventType } from '../orgs/constants'
import {
  assertDataEncryptionKey,
  MissingDataEncryptionKeyError,
  seal,
  unsealWithInfo,
} from '../orgs/sealed'
import { nextRun, parseCron } from '../pam/cron'
import { bumpSecretsRevision } from './access'
import { inChunks, type Secret } from './data'
import { decryptType2, encryptType2, parseOrgKey } from './encstring'

export const DOPPLER_API_URL = 'https://api.doppler.com/v3/configs/config/secrets/download'
export const DOPPLER_META_KEYS = new Set([
  'DOPPLER_PROJECT',
  'DOPPLER_ENVIRONMENT',
  'DOPPLER_CONFIG',
])

const REQUEST_TIMEOUT_MS = 10_000
export const MAX_DOPPLER_RESPONSE_BYTES = 8 * 1024 * 1024
const LEASE_MS = 5 * 60_000
const MAX_SECRET_VERSIONS = 50
const MAX_RUNS_PER_CONFIG = 50
const MAX_CONFIGS_PER_SWEEP = 50
/** Bounded to 2 so the three concurrent minute-cron outbound sweeps stay within Workers' 6-connection cap (2 + 2 + 2). */
const SWEEP_CONCURRENCY = 2
const SWEEP_BUDGET_MS = 25_000
/** Minimum remaining cron budget required to start a new outbound Doppler sync request. */
export const MIN_SYNC_BUDGET_MS = 2_000
const BATCH_STATEMENT_LIMIT = 100
const BACKOFF_BASE_MS = 60_000
const BACKOFF_MAX_MS = 6 * 3_600_000
const MAX_PLAINTEXT_KEY_BYTES = 4096
const MAX_PLAINTEXT_VALUE_BYTES = 65_536
const MAX_SECRETS_PER_CONFIG = 2000
const VALUE_HASH_INFO_PREFIX = 'cloudwarden-doppler-value-hash-v1:'

export type DopplerFetcher = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>

export type DopplerSyncConfigRow = typeof schema.smDopplerSyncConfigs.$inferSelect
export type DopplerSyncItemRow = typeof schema.smDopplerSyncItems.$inferSelect
export type DopplerSyncRunRow = typeof schema.smDopplerSyncRuns.$inferSelect

export type DopplerConflictReason =
  | 'locally_edited'
  | 'locally_deleted'
  | 'locally_moved'
  | 'existing_local_secret'

export interface DopplerSyncConflict {
  dopplerKey: string
  secretId: string | null
  reason: DopplerConflictReason
  upstreamChanged: boolean
  detectedAt: string
}

export interface DopplerSealedSecrets {
  serviceToken: string
  organizationKey: string
}

export interface SyncRunOptions {
  trigger: 'manual' | 'scheduled'
  triggeredByUserUuid?: string | null
  triggeredByMemberUuid?: string | null
  forceOverwriteKeys?: string[]
  forceOverwriteAll?: boolean
  fetcher?: DopplerFetcher
  now?: number
  timeoutMs?: number
  maxResponseBytes?: number
}

export class DopplerFetchError extends Error {}
export class DopplerSyncBusyError extends Error {}
export class DopplerSyncSkippedError extends Error {}
export class DopplerConfigDeletedError extends Error {}

export const dopplerSecretsPurpose = (configUuid: string) => `sm-doppler-sync:${configUuid}`

/** Validates the `dp.st.` Doppler service token format; operators must still issue a read-only token. */
export const dopplerServiceTokenSchema = z
  .string()
  .trim()
  .min(10, 'Enter a valid Doppler service token.')
  .max(512, 'Doppler service token is too long.')
  .regex(/^dp\.st\.[A-Za-z0-9._-]+$/, 'Doppler service token must start with "dp.st.".')

export const dopplerSlugSchema = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9._-]+$/, 'Use letters, digits, dots, underscores or hyphens only.')

export const organizationKeySchema = z
  .string()
  .trim()
  .min(1)
  .max(256)
  .refine((v) => parseOrgKey(v) !== null, 'Organisation key must be a 64 byte base64 key.')

export const scheduleCronSchema = z
  .string()
  .trim()
  .min(9)
  .max(100)
  .refine((v) => parseCron(v) !== null, 'Enter a valid five-field UTC cron expression.')

export const nextScheduledSync = (
  enabled: boolean,
  scheduleCron: string | null,
  after: number,
): number | null => (enabled && scheduleCron ? nextRun(scheduleCron, after) : null)

export const dopplerBackoffMs = (failures: number) =>
  Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** Math.max(0, failures - 1))

const iso = (ms: number | null | undefined) => (ms == null ? null : new Date(ms).toISOString())

export function parseKeyAllowlist(raw: string | null): string[] | null {
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : null
  } catch {
    return null
  }
}

export function configJson(row: DopplerSyncConfigRow) {
  return {
    object: 'dopplerSyncConfig',
    id: row.uuid,
    organizationId: row.organizationUuid,
    projectId: row.projectUuid,
    name: row.name,
    dopplerProject: row.dopplerProject,
    dopplerConfig: row.dopplerConfig,
    keyAllowlist: parseKeyAllowlist(row.keyAllowlist),
    keyPrefix: row.keyPrefix,
    includeDopplerMeta: row.includeDopplerMeta,
    enabled: row.enabled,
    scheduleCron: row.scheduleCron,
    nextSyncDate: iso(row.nextSyncAt),
    lastSyncDate: iso(row.lastSyncAt),
    lastSyncStatus: row.lastSyncStatus,
    lastSyncError: row.lastSyncError,
    lastConflictCount: row.lastConflictCount,
    failureCount: row.failureCount,
    creationDate: iso(row.createdAt),
    revisionDate: iso(row.updatedAt),
  }
}

export function itemJson(row: DopplerSyncItemRow) {
  return {
    object: 'dopplerSyncItem',
    id: row.uuid,
    syncConfigId: row.syncConfigUuid,
    secretId: row.secretUuid,
    dopplerKey: row.dopplerKey,
    status: row.status,
    conflictReason: row.conflictReason,
    conflictDetectedDate: iso(row.conflictDetectedAt),
    hasPendingUpstreamChange:
      row.pendingDopplerValueHash !== null &&
      row.pendingDopplerValueHash !== row.lastDopplerValueHash,
    lastSyncedDate: iso(row.lastSyncedAt),
    creationDate: iso(row.createdAt),
    revisionDate: iso(row.updatedAt),
  }
}

export function runJson(row: DopplerSyncRunRow) {
  let conflicts: DopplerSyncConflict[] = []
  let removedUpstream: string[] = []
  try {
    const parsed = JSON.parse(row.conflictsJson)
    if (Array.isArray(parsed)) conflicts = parsed
  } catch {
    conflicts = []
  }
  try {
    const parsed = JSON.parse(row.removedUpstreamJson)
    if (Array.isArray(parsed)) removedUpstream = parsed
  } catch {
    removedUpstream = []
  }
  return {
    object: 'dopplerSyncRun',
    id: row.uuid,
    syncConfigId: row.syncConfigUuid,
    trigger: row.trigger,
    triggeredByUserId: row.triggeredByUserUuid,
    status: row.status,
    createdCount: row.createdCount,
    updatedCount: row.updatedCount,
    unchangedCount: row.unchangedCount,
    overwrittenCount: row.overwrittenCount,
    conflictCount: row.conflictCount,
    removedUpstreamCount: row.removedUpstreamCount,
    conflicts,
    removedUpstream,
    error: row.error,
    startedDate: iso(row.startedAt),
    finishedDate: iso(row.finishedAt),
  }
}

/** Seals Doppler credentials strictly under DATA_ENCRYPTION_KEY (never falls back to JWT_SECRET). */
export async function sealDopplerSecrets(
  env: Bindings,
  configUuid: string,
  secrets: DopplerSealedSecrets,
): Promise<string> {
  return seal(env, dopplerSecretsPurpose(configUuid), JSON.stringify(secrets), { requireDek: true })
}

/** Unseals Doppler credentials strictly under DATA_ENCRYPTION_KEY (refuses JWT_SECRET fallback). */
export async function openDopplerSecrets(
  env: Bindings,
  configUuid: string,
  sealed: string,
): Promise<DopplerSealedSecrets & { stale: boolean }> {
  const { value, stale } = await unsealWithInfo(env, dopplerSecretsPurpose(configUuid), sealed, {
    requireDek: true,
  })
  const parsed = JSON.parse(value) as Partial<DopplerSealedSecrets>
  if (typeof parsed.serviceToken !== 'string' || typeof parsed.organizationKey !== 'string') {
    throw new DopplerFetchError('Stored Doppler credentials are malformed.')
  }
  return { serviceToken: parsed.serviceToken, organizationKey: parsed.organizationKey, stale }
}

/**
 * Derives a dedicated HMAC-SHA256 key from DATA_ENCRYPTION_KEY bound to `configUuid` so stored
 * value digests in D1 cannot be brute-forced offline without DATA_ENCRYPTION_KEY.
 */
export async function deriveDopplerValueHashKey(
  env: Bindings,
  configUuid: string,
): Promise<CryptoKey> {
  const dek = assertDataEncryptionKey(env)
  const base = await crypto.subtle.importKey('raw', utf8(dek), 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(32),
      info: utf8(`${VALUE_HASH_INFO_PREFIX}${configUuid}`),
    },
    base,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign'],
  )
}

export async function dopplerValueHash(
  macKey: CryptoKey,
  key: string,
  value: string,
): Promise<string> {
  const sig = await crypto.subtle.sign('HMAC', macKey, utf8(`${key}\0${value}`))
  return toB64u(new Uint8Array(sig))
}

const ciphertextHash = (key: string, value: string, note: string) =>
  sha256B64u(`${key}\0${value}\0${note}`)

/** Verifies that `orgKey` decrypts the target Secrets Manager project's encrypted name. */
export async function verifyOrgKeyForProject(
  projectNameEnc: string,
  orgKey: Uint8Array,
): Promise<boolean> {
  try {
    await decryptType2(projectNameEnc, orgKey)
    return true
  } catch {
    return false
  }
}

async function readBoundedText(res: Response, limit: number, signal: AbortSignal): Promise<string> {
  const declared = Number(res.headers.get('content-length') ?? '0')
  if (Number.isFinite(declared) && declared > limit) {
    await res.body?.cancel().catch(() => {})
    throw new DopplerFetchError('Doppler response exceeds the maximum allowed size.')
  }
  const reader = res.body?.getReader()
  if (!reader) return ''

  let onAbort: (() => void) | undefined
  const abortPromise = new Promise<never>((_, reject) => {
    const fail = () => {
      reader.cancel().catch(() => {})
      reject(new DopplerFetchError('Doppler did not answer within 10 seconds.'))
    }
    if (signal.aborted) {
      fail()
      return
    }
    onAbort = fail
    signal.addEventListener('abort', fail, { once: true })
  })
  // Prevent unhandled rejections if the stream finishes before abort fires.
  abortPromise.catch(() => {})

  try {
    const chunks: Uint8Array[] = []
    let total = 0
    for (;;) {
      const { done, value } = await Promise.race([reader.read(), abortPromise])
      if (done) break
      total += value.byteLength
      if (total > limit) {
        await reader.cancel().catch(() => {})
        throw new DopplerFetchError('Doppler response exceeds the maximum allowed size.')
      }
      chunks.push(value)
    }
    const out = new Uint8Array(total)
    let offset = 0
    for (const chunk of chunks) {
      out.set(chunk, offset)
      offset += chunk.byteLength
    }
    return new TextDecoder().decode(out)
  } finally {
    if (onAbort) signal.removeEventListener('abort', onAbort)
  }
}

/** Pulls plaintext secrets from the Doppler download endpoint. Never logs tokens or bodies. */
export async function fetchDopplerSecrets(
  env: Bindings,
  serviceToken: string,
  dopplerProject: string,
  dopplerConfig: string,
  customFetcher?: DopplerFetcher,
  opts?: { timeoutMs?: number; maxResponseBytes?: number },
): Promise<Record<string, string>> {
  const url = new URL(DOPPLER_API_URL)
  url.searchParams.set('project', dopplerProject)
  url.searchParams.set('config', dopplerConfig)
  url.searchParams.set('format', 'json')

  const transport = env.DOPPLER_TRANSPORT
  const fetcher: DopplerFetcher =
    customFetcher ??
    (transport
      ? (input, init) => transport.fetch(new Request(input, init))
      : (input, init) => fetch(input, init))

  const timeoutMs = opts?.timeoutMs ?? REQUEST_TIMEOUT_MS
  const maxResponseBytes = opts?.maxResponseBytes ?? MAX_DOPPLER_RESPONSE_BYTES

  const ctl = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    ctl.abort()
  }, timeoutMs)

  try {
    let res: Response
    try {
      res = await fetcher(url.toString(), {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${serviceToken}`,
          Accept: 'application/json',
          'User-Agent': 'Cloudwarden-DopplerSync/1',
        },
        redirect: 'manual',
        signal: ctl.signal,
      })
    } catch (err) {
      if (timedOut) throw new DopplerFetchError('Doppler did not answer within 10 seconds.')
      throw new DopplerFetchError('Doppler could not be reached.', { cause: err })
    }

    if (!res.ok) {
      // Discard body without logging or storing it: error bodies may echo credentials or metadata.
      await res.body?.cancel().catch(() => {})
      throw new DopplerFetchError(`Doppler answered HTTP ${res.status}.`)
    }

    let bodyText: string
    try {
      bodyText = await readBoundedText(res, maxResponseBytes, ctl.signal)
    } catch (err) {
      if (timedOut) throw new DopplerFetchError('Doppler did not answer within 10 seconds.')
      if (err instanceof DopplerFetchError) throw err
      throw new DopplerFetchError('Doppler could not be reached.', { cause: err })
    }

    let raw: unknown
    try {
      raw = JSON.parse(bodyText)
    } catch {
      throw new DopplerFetchError('Doppler returned an unexpected payload.')
    }
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new DopplerFetchError('Doppler returned an unexpected payload.')
    }
    const out: Record<string, string> = {}
    for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
      if (typeof v !== 'string') {
        throw new DopplerFetchError('Doppler returned an unexpected payload.')
      }
      if (k.length === 0) continue
      out[k] = v
    }
    return out
  } finally {
    clearTimeout(timer)
  }
}

/** Applies meta-key, prefix and allowlist filters and sorts keys deterministically. */
export function filterDopplerSecrets(
  raw: Record<string, string>,
  config: Pick<DopplerSyncConfigRow, 'keyAllowlist' | 'keyPrefix' | 'includeDopplerMeta'>,
): [string, string][] {
  const allowlist = parseKeyAllowlist(config.keyAllowlist)
  const allowSet = allowlist && allowlist.length > 0 ? new Set(allowlist) : null
  const prefix = config.keyPrefix || null
  const entries: [string, string][] = []
  for (const key of Object.keys(raw).sort()) {
    if (!config.includeDopplerMeta && DOPPLER_META_KEYS.has(key) && !allowSet?.has(key)) continue
    if (prefix && !key.startsWith(prefix)) continue
    if (allowSet && !allowSet.has(key)) continue
    entries.push([key, raw[key] as string])
  }
  return entries
}

const nul = (name: string) => sql<null>`null`.as(name)

/** Guards an unforced update against the full snapshotted state of the secret and its project link. */
function snapshotGuardWhere(secret: Secret, orgUuid: string, projectUuid: string) {
  return and(
    eq(schema.smSecrets.uuid, secret.uuid),
    eq(schema.smSecrets.organizationUuid, orgUuid),
    eq(schema.smSecrets.updatedAt, secret.updatedAt),
    eq(schema.smSecrets.key, secret.key),
    eq(schema.smSecrets.value, secret.value),
    eq(schema.smSecrets.note, secret.note),
    isNull(schema.smSecrets.deletedAt),
    sql`exists (select 1 from sm_secrets_projects where secret_uuid = ${schema.smSecrets.uuid} and project_uuid = ${projectUuid})`,
  )
}

/** Matches the freshly written secret row so dependent batch statements run iff the update matched. */
function didWriteRowWhere(
  secretUuid: string,
  orgUuid: string,
  encKey: string,
  encVal: string,
  encNote: string,
  updatedAt: number,
) {
  return and(
    eq(schema.smSecrets.uuid, secretUuid),
    eq(schema.smSecrets.organizationUuid, orgUuid),
    eq(schema.smSecrets.key, encKey),
    eq(schema.smSecrets.value, encVal),
    eq(schema.smSecrets.note, encNote),
    eq(schema.smSecrets.updatedAt, updatedAt),
    isNull(schema.smSecrets.deletedAt),
  )
}

function didWriteExists(
  secretUuid: string,
  orgUuid: string,
  encKey: string,
  encVal: string,
  encNote: string,
  updatedAt: number,
) {
  return sql`exists (select 1 from sm_secrets where uuid = ${secretUuid} and organization_uuid = ${orgUuid} and key = ${encKey} and value = ${encVal} and note = ${encNote} and updated_at = ${updatedAt} and deleted_at is null)`
}

/** Archives the live `sm_secrets.value` into `sm_secret_versions` only when `secretWhere` matches. */
function guardedVersionInsertStatement(
  db: Db,
  secretWhere: SQL | undefined,
  newValue: string,
  editorMemberUuid: string | null,
  versionDate: number,
) {
  const versionUuid = crypto.randomUUID()
  return db.insert(schema.smSecretVersions).select(
    db
      .select({
        uuid: sql<string>`${versionUuid}`.as('uuid'),
        secretUuid: schema.smSecrets.uuid,
        value: schema.smSecrets.value,
        versionDate: sql<number>`${versionDate}`.as('versionDate'),
        editorServiceAccountUuid: nul('editorServiceAccountUuid'),
        editorOrganizationUserUuid: sql<string | null>`${editorMemberUuid}`.as(
          'editorOrganizationUserUuid',
        ),
      })
      .from(schema.smSecrets)
      .where(and(secretWhere, sql`${schema.smSecrets.value} != ${newValue}`)),
  )
}

function guardedVersionPruneStatement(db: Db, secretUuid: string, didWrite: SQL) {
  return db
    .delete(schema.smSecretVersions)
    .where(
      and(
        eq(schema.smSecretVersions.secretUuid, secretUuid),
        sql`${schema.smSecretVersions.uuid} not in (select uuid from sm_secret_versions where secret_uuid = ${secretUuid} order by version_date desc, rowid desc limit ${MAX_SECRET_VERSIONS})`,
        didWrite,
      ),
    )
}

function syncEventStatement(
  db: Db,
  orgUuid: string,
  type: number,
  secretUuid: string,
  actingUserUuid: string | null,
  now: number,
) {
  return db.insert(schema.events).values({
    uuid: crypto.randomUUID(),
    eventType: type,
    organizationUuid: orgUuid,
    actingUserUuid,
    secretUuid,
    systemUser: EventSystemUser.DopplerSync,
    eventDate: now,
  })
}

/** Inserts an audit event only when the preceding guarded `sm_secrets` update actually wrote. */
function guardedSyncEventStatement(
  db: Db,
  orgUuid: string,
  type: number,
  actingUserUuid: string | null,
  eventDate: number,
  wroteWhere: SQL | undefined,
) {
  const eventUuid = crypto.randomUUID()
  return db.insert(schema.events).select(
    db
      .select({
        uuid: sql<string>`${eventUuid}`.as('uuid'),
        eventType: sql<number>`${type}`.as('eventType'),
        userUuid: nul('userUuid'),
        organizationUuid: sql<string>`${orgUuid}`.as('organizationUuid'),
        cipherUuid: nul('cipherUuid'),
        collectionUuid: nul('collectionUuid'),
        groupUuid: nul('groupUuid'),
        policyUuid: nul('policyUuid'),
        organizationUserUuid: nul('organizationUserUuid'),
        actingUserUuid: sql<string | null>`${actingUserUuid}`.as('actingUserUuid'),
        secretUuid: schema.smSecrets.uuid,
        projectUuid: nul('projectUuid'),
        serviceAccountUuid: nul('serviceAccountUuid'),
        grantedServiceAccountUuid: nul('grantedServiceAccountUuid'),
        sendUuid: nul('sendUuid'),
        systemUser: sql<number>`${EventSystemUser.DopplerSync}`.as('systemUser'),
        deviceType: nul('deviceType'),
        ipAddress: nul('ipAddress'),
        eventDate: sql<number>`${eventDate}`.as('eventDate'),
      })
      .from(schema.smSecrets)
      .where(wroteWhere),
  )
}

function guardedProjectLinkStatements(
  db: Db,
  secretUuid: string,
  projectUuid: string,
  didWrite: SQL,
  wroteWhere: SQL | undefined,
) {
  return [
    db
      .delete(schema.smSecretsProjects)
      .where(and(eq(schema.smSecretsProjects.secretUuid, secretUuid), didWrite)),
    db.insert(schema.smSecretsProjects).select(
      db
        .select({
          secretUuid: schema.smSecrets.uuid,
          projectUuid: sql<string>`${projectUuid}`.as('projectUuid'),
        })
        .from(schema.smSecrets)
        .where(wroteWhere),
    ),
  ]
}

/** Inserts a sync item row only when the preceding guarded `sm_secrets` update wrote. */
function guardedItemInsertStatement(
  db: Db,
  values: {
    uuid: string
    syncConfigUuid: string
    organizationUuid: string
    secretUuid: string
    dopplerKey: string
    lastDopplerValueHash: string
    lastSyncedCiphertextHash: string
    lastSyncedRevisionAt: number
    lastSyncedAt: number
    createdAt: number
    updatedAt: number
  },
  wroteWhere: SQL | undefined,
) {
  return db.insert(schema.smDopplerSyncItems).select(
    db
      .select({
        uuid: sql<string>`${values.uuid}`.as('uuid'),
        syncConfigUuid: sql<string>`${values.syncConfigUuid}`.as('syncConfigUuid'),
        organizationUuid: sql<string>`${values.organizationUuid}`.as('organizationUuid'),
        secretUuid: schema.smSecrets.uuid,
        dopplerKey: sql<string>`${values.dopplerKey}`.as('dopplerKey'),
        lastDopplerValueHash: sql<string>`${values.lastDopplerValueHash}`.as(
          'lastDopplerValueHash',
        ),
        lastSyncedCiphertextHash: sql<string>`${values.lastSyncedCiphertextHash}`.as(
          'lastSyncedCiphertextHash',
        ),
        lastSyncedRevisionAt: sql<number>`${values.lastSyncedRevisionAt}`.as(
          'lastSyncedRevisionAt',
        ),
        status: sql<string>`'synced'`.as('status'),
        conflictReason: nul('conflictReason'),
        conflictDetectedAt: nul('conflictDetectedAt'),
        pendingDopplerValueHash: nul('pendingDopplerValueHash'),
        lastSyncedAt: sql<number>`${values.lastSyncedAt}`.as('lastSyncedAt'),
        createdAt: sql<number>`${values.createdAt}`.as('createdAt'),
        updatedAt: sql<number>`${values.updatedAt}`.as('updatedAt'),
      })
      .from(schema.smSecrets)
      .where(wroteWhere),
  )
}

/** Inserts a run record only while the config still exists and this worker owns its lease. */
function guardedRunInsertStatement(db: Db, runRow: DopplerSyncRunRow, leaseToken: string) {
  return db.insert(schema.smDopplerSyncRuns).select(
    db
      .select({
        uuid: sql<string>`${runRow.uuid}`.as('uuid'),
        syncConfigUuid: schema.smDopplerSyncConfigs.uuid,
        organizationUuid: schema.smDopplerSyncConfigs.organizationUuid,
        trigger: sql<string>`${runRow.trigger}`.as('trigger'),
        triggeredByUserUuid: sql<string | null>`${runRow.triggeredByUserUuid}`.as(
          'triggeredByUserUuid',
        ),
        status: sql<string>`${runRow.status}`.as('status'),
        createdCount: sql<number>`${runRow.createdCount}`.as('createdCount'),
        updatedCount: sql<number>`${runRow.updatedCount}`.as('updatedCount'),
        unchangedCount: sql<number>`${runRow.unchangedCount}`.as('unchangedCount'),
        overwrittenCount: sql<number>`${runRow.overwrittenCount}`.as('overwrittenCount'),
        conflictCount: sql<number>`${runRow.conflictCount}`.as('conflictCount'),
        removedUpstreamCount: sql<number>`${runRow.removedUpstreamCount}`.as(
          'removedUpstreamCount',
        ),
        conflictsJson: sql<string>`${runRow.conflictsJson}`.as('conflictsJson'),
        removedUpstreamJson: sql<string>`${runRow.removedUpstreamJson}`.as('removedUpstreamJson'),
        error: sql<string | null>`${runRow.error}`.as('error'),
        startedAt: sql<number>`${runRow.startedAt}`.as('startedAt'),
        finishedAt: sql<number>`${runRow.finishedAt}`.as('finishedAt'),
      })
      .from(schema.smDopplerSyncConfigs)
      .where(
        and(
          eq(schema.smDopplerSyncConfigs.uuid, runRow.syncConfigUuid),
          eq(schema.smDopplerSyncConfigs.leaseOwner, leaseToken),
        ),
      ),
  )
}

function pruneRunsStatement(db: Db, configUuid: string) {
  return db
    .delete(schema.smDopplerSyncRuns)
    .where(
      and(
        eq(schema.smDopplerSyncRuns.syncConfigUuid, configUuid),
        sql`${schema.smDopplerSyncRuns.uuid} not in (select uuid from sm_doppler_sync_runs where sync_config_uuid = ${configUuid} order by started_at desc, rowid desc limit ${MAX_RUNS_PER_CONFIG})`,
      ),
    )
}

const syncNote = (dopplerProject: string, dopplerConfig: string) =>
  `Synced from Doppler (${dopplerProject}/${dopplerConfig})`

const sanitizeError = (err: unknown): string => {
  if (err instanceof MissingDataEncryptionKeyError) {
    return 'Doppler sync requires DATA_ENCRYPTION_KEY to be configured.'
  }
  return err instanceof DopplerFetchError ? err.message : 'Doppler sync failed.'
}

interface MissedWriteMeta {
  dopplerKey: string
  secretUuid: string
  itemUuid: string | null
  nextValHash: string
  upstreamChanged: boolean
  existingConflictReason: string | null
  existingConflictDetectedAt: number | null
}

interface WriteGroup {
  kind: 'create' | 'update' | 'overwrite' | 'conflict' | 'removed_upstream' | 'item_only'
  statements: unknown[]
  writesSecret?: boolean
  updateStmtOffset?: number
  missedMeta?: MissedWriteMeta
  conflict?: DopplerSyncConflict
  removedKey?: string
}

interface CommitState {
  createdCount: number
  updatedCount: number
  unchangedCount: number
  overwrittenCount: number
  conflicts: DopplerSyncConflict[]
  removedUpstream: string[]
  missedWrites: MissedWriteMeta[]
}

/**
 * Executes statement groups in bounded atomic D1 batches without splitting any group.
 * Every batch that writes a secret includes a commit-time monotonic `bumpSecretsRevision`, and
 * counters/conflicts are updated only after each batch commits.
 */
async function executeWriteGroups(
  db: Db,
  orgUuid: string,
  groups: WriteGroup[],
  state: CommitState,
  fixedNow?: number,
) {
  let batchGroups: WriteGroup[] = []
  let batchStmtCount = 0
  let batchWritesSecret = false

  const flush = async () => {
    if (batchGroups.length === 0) return
    const statements: unknown[] = []
    const offsets: number[] = []
    for (const g of batchGroups) {
      offsets.push(statements.length)
      statements.push(...g.statements)
    }
    if (batchWritesSecret) {
      statements.push(bumpSecretsRevision(db, orgUuid, fixedNow ?? Date.now()))
    }
    const results = await runBatch(db, statements as never)

    for (let i = 0; i < batchGroups.length; i++) {
      const g = batchGroups[i]
      if (!g) continue
      const baseOffset = offsets[i] ?? 0
      switch (g.kind) {
        case 'create':
          state.createdCount++
          break
        case 'update': {
          const updateIdx = baseOffset + (g.updateStmtOffset ?? 0)
          if (changes(results[updateIdx]) > 0) {
            state.updatedCount++
          } else if (g.missedMeta) {
            state.missedWrites.push(g.missedMeta)
          }
          break
        }
        case 'overwrite': {
          if (g.updateStmtOffset !== undefined) {
            const updateIdx = baseOffset + g.updateStmtOffset
            if (changes(results[updateIdx]) > 0) {
              state.overwrittenCount++
            } else if (g.missedMeta) {
              state.missedWrites.push(g.missedMeta)
            }
          } else {
            state.overwrittenCount++
          }
          break
        }
        case 'conflict':
          if (g.conflict) state.conflicts.push(g.conflict)
          break
        case 'removed_upstream':
          if (g.removedKey) state.removedUpstream.push(g.removedKey)
          break
        case 'item_only':
          break
      }
    }

    batchGroups = []
    batchStmtCount = 0
    batchWritesSecret = false
  }

  for (const group of groups) {
    if (group.statements.length === 0) {
      if (group.kind === 'removed_upstream' && group.removedKey) {
        state.removedUpstream.push(group.removedKey)
      }
      continue
    }
    const nextWritesSecret = batchWritesSecret || group.writesSecret === true
    const reserve = nextWritesSecret ? 1 : 0
    if (
      batchGroups.length > 0 &&
      batchStmtCount + group.statements.length + reserve > BATCH_STATEMENT_LIMIT
    ) {
      await flush()
    }
    batchGroups.push(group)
    batchStmtCount += group.statements.length
    batchWritesSecret ||= group.writesSecret === true
  }
  await flush()
}

/** Runs standalone statements in bounded atomic D1 batches. */
async function executeSimpleBatches(db: Db, statements: unknown[]) {
  for (let i = 0; i < statements.length; i += BATCH_STATEMENT_LIMIT) {
    await runBatch(db, statements.slice(i, i + BATCH_STATEMENT_LIMIT) as never)
  }
}

async function configStillExists(db: Db, configUuid: string): Promise<boolean> {
  const [row] = await db
    .select({ uuid: schema.smDopplerSyncConfigs.uuid })
    .from(schema.smDopplerSyncConfigs)
    .where(eq(schema.smDopplerSyncConfigs.uuid, configUuid))
    .limit(1)
  return Boolean(row)
}

/**
 * Runs one inbound Doppler sync for `config`.
 * Acquires a short lease identified by a random lease owner token to prevent overlapping runs and
 * reloads the live config row after acquiring the lease. Never overwrites a locally edited,
 * locally deleted, locally moved or pre-existing Cloudwarden secret unless explicitly listed
 * in `forceOverwriteKeys` or `forceOverwriteAll` (both always off for scheduled runs).
 */
export async function syncDopplerConfig(
  env: Bindings,
  config: DopplerSyncConfigRow,
  options: SyncRunOptions,
): Promise<ReturnType<typeof runJson>> {
  const db = createDb(env.DB)
  const startedAt = options.now ?? Date.now()
  const runUuid = crypto.randomUUID()
  const leaseToken = crypto.randomUUID()

  // Acquire exclusive run lease atomically with our unique lease owner token.
  const leaseResult = await db
    .update(schema.smDopplerSyncConfigs)
    .set({ leaseUntil: startedAt + LEASE_MS, leaseOwner: leaseToken })
    .where(
      and(
        eq(schema.smDopplerSyncConfigs.uuid, config.uuid),
        lte(schema.smDopplerSyncConfigs.leaseUntil, startedAt),
      ),
    )
  if (changes(leaseResult) === 0) {
    if (!(await configStillExists(db, config.uuid))) {
      throw new DopplerConfigDeletedError('Doppler sync configuration not found.')
    }
    throw new DopplerSyncBusyError('A sync is already in progress for this Doppler pair.')
  }

  // Reload the live config row AFTER acquiring the lease so stale caller snapshots are never used.
  const [liveConfig] = await db
    .select()
    .from(schema.smDopplerSyncConfigs)
    .where(
      and(
        eq(schema.smDopplerSyncConfigs.uuid, config.uuid),
        eq(schema.smDopplerSyncConfigs.leaseOwner, leaseToken),
      ),
    )
    .limit(1)
  if (!liveConfig) {
    if (!(await configStillExists(db, config.uuid))) {
      throw new DopplerConfigDeletedError('Doppler sync configuration not found.')
    }
    throw new DopplerSyncBusyError('A sync is already in progress for this Doppler pair.')
  }

  const leaseWhere = and(
    eq(schema.smDopplerSyncConfigs.uuid, liveConfig.uuid),
    eq(schema.smDopplerSyncConfigs.leaseOwner, leaseToken),
  )

  let leaseReleased = false

  // For scheduled runs, re-verify enabled and due time on the fresh row before doing any work.
  if (options.trigger === 'scheduled') {
    if (
      !liveConfig.enabled ||
      liveConfig.nextSyncAt === null ||
      liveConfig.nextSyncAt > startedAt
    ) {
      await db
        .update(schema.smDopplerSyncConfigs)
        .set({ leaseUntil: 0, leaseOwner: null })
        .where(leaseWhere)
      leaseReleased = true
      throw new DopplerSyncSkippedError('Scheduled Doppler sync is no longer enabled or due.')
    }
  }

  const forceAll = options.trigger === 'manual' && options.forceOverwriteAll === true
  const forceSet = new Set(options.trigger === 'manual' ? (options.forceOverwriteKeys ?? []) : [])
  const isForced = (key: string) => forceAll || forceSet.has(key)
  const actingUserUuid = options.triggeredByUserUuid ?? null
  const editorMemberUuid = options.triggeredByMemberUuid ?? null

  const state: CommitState = {
    createdCount: 0,
    updatedCount: 0,
    unchangedCount: 0,
    overwrittenCount: 0,
    conflicts: [],
    removedUpstream: [],
    missedWrites: [],
  }

  try {
    // Verify target project still exists in this organisation and load its encrypted name.
    const [project] = await db
      .select({ uuid: schema.smProjects.uuid, name: schema.smProjects.name })
      .from(schema.smProjects)
      .where(
        and(
          eq(schema.smProjects.uuid, liveConfig.projectUuid),
          eq(schema.smProjects.organizationUuid, liveConfig.organizationUuid),
        ),
      )
      .limit(1)
    if (!project) {
      throw new DopplerFetchError('Target Secrets Manager project no longer exists.')
    }

    let opened: DopplerSealedSecrets & { stale: boolean }
    try {
      opened = await openDopplerSecrets(env, liveConfig.uuid, liveConfig.sealedSecrets)
    } catch (err) {
      if (err instanceof MissingDataEncryptionKeyError) throw err
      throw new DopplerFetchError('Stored Doppler credentials cannot be decrypted.', { cause: err })
    }
    const orgKey = parseOrgKey(opened.organizationKey)
    if (!orgKey) throw new DopplerFetchError('Stored organisation encryption key is invalid.')

    // Verify the stored organisation key matches the target project before touching any secrets.
    if (!(await verifyOrgKeyForProject(project.name, orgKey))) {
      throw new DopplerFetchError(
        'Stored organisation encryption key does not match the target project.',
      )
    }

    const valueHashKey = await deriveDopplerValueHashKey(env, liveConfig.uuid)

    const rawSecrets = await fetchDopplerSecrets(
      env,
      opened.serviceToken,
      liveConfig.dopplerProject,
      liveConfig.dopplerConfig,
      options.fetcher,
      { timeoutMs: options.timeoutMs, maxResponseBytes: options.maxResponseBytes },
    )
    const filtered = filterDopplerSecrets(rawSecrets, liveConfig)
    if (filtered.length > MAX_SECRETS_PER_CONFIG) {
      throw new DopplerFetchError(
        `Doppler config has more than ${MAX_SECRETS_PER_CONFIG} matching secrets; narrow the filter.`,
      )
    }

    const encoder = new TextEncoder()
    for (const [k, v] of filtered) {
      if (encoder.encode(k).length > MAX_PLAINTEXT_KEY_BYTES) {
        throw new DopplerFetchError('Doppler secret key exceeds the maximum length.')
      }
      if (encoder.encode(v).length > MAX_PLAINTEXT_VALUE_BYTES) {
        throw new DopplerFetchError(`Doppler secret value for "${k}" exceeds the maximum length.`)
      }
    }

    // Re-check that the config still exists under our lease before snapshotting and writing.
    const [stillOwned] = await db
      .select({ uuid: schema.smDopplerSyncConfigs.uuid })
      .from(schema.smDopplerSyncConfigs)
      .where(leaseWhere)
      .limit(1)
    if (!stillOwned) {
      leaseReleased = true
      if (!(await configStillExists(db, liveConfig.uuid))) {
        throw new DopplerConfigDeletedError('Doppler sync configuration not found.')
      }
      throw new DopplerSyncBusyError('Doppler sync lease expired during the run.')
    }

    // Load existing tracking items for this sync config.
    const existingItems = await db
      .select()
      .from(schema.smDopplerSyncItems)
      .where(eq(schema.smDopplerSyncItems.syncConfigUuid, liveConfig.uuid))
    const itemsByKey = new Map(existingItems.map((i) => [i.dopplerKey, i]))

    // Load secrets currently in the target project and any secrets referenced by tracking items.
    const projectLinks = await db
      .select({ secretUuid: schema.smSecretsProjects.secretUuid })
      .from(schema.smSecretsProjects)
      .where(eq(schema.smSecretsProjects.projectUuid, liveConfig.projectUuid))
    const projectSecretIds = new Set(projectLinks.map((l) => l.secretUuid))

    const allSecretIds = new Set<string>(projectSecretIds)
    for (const item of existingItems) {
      if (item.secretUuid) allSecretIds.add(item.secretUuid)
    }
    const secretRows = allSecretIds.size
      ? await inChunks([...allSecretIds], (part) =>
          db.select().from(schema.smSecrets).where(inArray(schema.smSecrets.uuid, part)),
        )
      : []
    const secretsById = new Map(secretRows.map((s) => [s.uuid, s]))

    // Decrypt active secret keys in the target project to detect pre-existing local keys.
    const trackedSecretIds = new Set(
      existingItems.map((i) => i.secretUuid).filter((id): id is string => id !== null),
    )
    const projectSecretsByPlainKey = new Map<string, Secret>()
    for (const s of secretRows) {
      if (s.organizationUuid !== liveConfig.organizationUuid) continue
      if (s.deletedAt !== null || !projectSecretIds.has(s.uuid)) continue
      if (trackedSecretIds.has(s.uuid)) continue
      try {
        const plainKey = await decryptType2(s.key, orgKey)
        if (!projectSecretsByPlainKey.has(plainKey)) projectSecretsByPlainKey.set(plainKey, s)
      } catch {
        // Ignore secrets encrypted under another format or corrupted EncStrings.
      }
    }

    const writeNow = options.now ?? Date.now()
    const noteText = syncNote(liveConfig.dopplerProject, liveConfig.dopplerConfig)
    const groups: WriteGroup[] = []
    const seenKeys = new Set<string>()

    for (const [dopplerKey, dopplerValue] of filtered) {
      seenKeys.add(dopplerKey)
      const nextValHash = await dopplerValueHash(valueHashKey, dopplerKey, dopplerValue)
      const item = itemsByKey.get(dopplerKey)

      if (!item) {
        const preExisting = projectSecretsByPlainKey.get(dopplerKey)
        if (preExisting) {
          if (!isForced(dopplerKey)) {
            const detectedAt = writeNow
            groups.push({
              kind: 'conflict',
              conflict: {
                dopplerKey,
                secretId: preExisting.uuid,
                reason: 'existing_local_secret',
                upstreamChanged: true,
                detectedAt: new Date(detectedAt).toISOString(),
              },
              statements: [
                db.insert(schema.smDopplerSyncItems).values({
                  uuid: crypto.randomUUID(),
                  syncConfigUuid: liveConfig.uuid,
                  organizationUuid: liveConfig.organizationUuid,
                  secretUuid: preExisting.uuid,
                  dopplerKey,
                  lastDopplerValueHash: '',
                  lastSyncedCiphertextHash: '',
                  lastSyncedRevisionAt: 0,
                  status: 'conflict',
                  conflictReason: 'existing_local_secret',
                  conflictDetectedAt: detectedAt,
                  pendingDopplerValueHash: nextValHash,
                  lastSyncedAt: writeNow,
                  createdAt: writeNow,
                  updatedAt: writeNow,
                }),
              ],
            })
            continue
          }

          // Explicit force adoption of a pre-existing secret: archive true live value in versions.
          const encKey = await encryptType2(dopplerKey, orgKey)
          const encVal = await encryptType2(dopplerValue, orgKey)
          const encNote = await encryptType2(noteText, orgKey)
          const cHash = await ciphertextHash(encKey, encVal, encNote)
          const forcedWhere = and(
            eq(schema.smSecrets.uuid, preExisting.uuid),
            eq(schema.smSecrets.organizationUuid, liveConfig.organizationUuid),
          )
          const wroteWhere = didWriteRowWhere(
            preExisting.uuid,
            liveConfig.organizationUuid,
            encKey,
            encVal,
            encNote,
            writeNow,
          )
          const didWrite = didWriteExists(
            preExisting.uuid,
            liveConfig.organizationUuid,
            encKey,
            encVal,
            encNote,
            writeNow,
          )
          groups.push({
            kind: 'overwrite',
            writesSecret: true,
            updateStmtOffset: 1,
            missedMeta: {
              dopplerKey,
              secretUuid: preExisting.uuid,
              itemUuid: null,
              nextValHash,
              upstreamChanged: true,
              existingConflictReason: null,
              existingConflictDetectedAt: null,
            },
            statements: [
              guardedVersionInsertStatement(db, forcedWhere, encVal, editorMemberUuid, writeNow),
              db
                .update(schema.smSecrets)
                .set({
                  key: encKey,
                  value: encVal,
                  note: encNote,
                  deletedAt: null,
                  updatedAt: writeNow,
                })
                .where(forcedWhere),
              guardedVersionPruneStatement(db, preExisting.uuid, didWrite),
              ...guardedProjectLinkStatements(
                db,
                preExisting.uuid,
                liveConfig.projectUuid,
                didWrite,
                wroteWhere,
              ),
              guardedItemInsertStatement(
                db,
                {
                  uuid: crypto.randomUUID(),
                  syncConfigUuid: liveConfig.uuid,
                  organizationUuid: liveConfig.organizationUuid,
                  secretUuid: preExisting.uuid,
                  dopplerKey,
                  lastDopplerValueHash: nextValHash,
                  lastSyncedCiphertextHash: cHash,
                  lastSyncedRevisionAt: writeNow,
                  lastSyncedAt: writeNow,
                  createdAt: writeNow,
                  updatedAt: writeNow,
                },
                wroteWhere,
              ),
              guardedSyncEventStatement(
                db,
                liveConfig.organizationUuid,
                EventType.SecretEdited,
                actingUserUuid,
                writeNow,
                wroteWhere,
              ),
            ],
          })
          continue
        }

        // Brand-new secret: encrypt under org key and insert into target project.
        const secretUuid = crypto.randomUUID()
        const encKey = await encryptType2(dopplerKey, orgKey)
        const encVal = await encryptType2(dopplerValue, orgKey)
        const encNote = await encryptType2(noteText, orgKey)
        const cHash = await ciphertextHash(encKey, encVal, encNote)
        groups.push({
          kind: 'create',
          writesSecret: true,
          statements: [
            db.insert(schema.smSecrets).values({
              uuid: secretUuid,
              organizationUuid: liveConfig.organizationUuid,
              key: encKey,
              value: encVal,
              note: encNote,
              createdAt: writeNow,
              updatedAt: writeNow,
            }),
            db
              .insert(schema.smSecretsProjects)
              .values({ secretUuid, projectUuid: liveConfig.projectUuid }),
            db.insert(schema.smDopplerSyncItems).values({
              uuid: crypto.randomUUID(),
              syncConfigUuid: liveConfig.uuid,
              organizationUuid: liveConfig.organizationUuid,
              secretUuid,
              dopplerKey,
              lastDopplerValueHash: nextValHash,
              lastSyncedCiphertextHash: cHash,
              lastSyncedRevisionAt: writeNow,
              status: 'synced',
              conflictReason: null,
              conflictDetectedAt: null,
              pendingDopplerValueHash: null,
              lastSyncedAt: writeNow,
              createdAt: writeNow,
              updatedAt: writeNow,
            }),
            syncEventStatement(
              db,
              liveConfig.organizationUuid,
              EventType.SecretCreated,
              secretUuid,
              actingUserUuid,
              writeNow,
            ),
          ],
        })
        continue
      }

      // Existing tracked item.
      const secret = item.secretUuid ? secretsById.get(item.secretUuid) : undefined
      const upstreamChanged =
        item.lastDopplerValueHash === '' || nextValHash !== item.lastDopplerValueHash

      // Case 1: Secret was trashed or permanently deleted in Cloudwarden.
      if (!secret || secret.deletedAt !== null) {
        if (!isForced(dopplerKey)) {
          const detectedAt =
            item.conflictReason === 'locally_deleted' && item.conflictDetectedAt
              ? item.conflictDetectedAt
              : writeNow
          groups.push({
            kind: 'conflict',
            conflict: {
              dopplerKey,
              secretId: secret?.uuid ?? null,
              reason: 'locally_deleted',
              upstreamChanged,
              detectedAt: new Date(detectedAt).toISOString(),
            },
            statements: [
              db
                .update(schema.smDopplerSyncItems)
                .set({
                  status: 'conflict',
                  conflictReason: 'locally_deleted',
                  conflictDetectedAt: detectedAt,
                  pendingDopplerValueHash: nextValHash,
                  updatedAt: writeNow,
                })
                .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
            ],
          })
          continue
        }

        const encKey = await encryptType2(dopplerKey, orgKey)
        const encVal = await encryptType2(dopplerValue, orgKey)
        const encNote = await encryptType2(noteText, orgKey)
        const cHash = await ciphertextHash(encKey, encVal, encNote)
        if (secret) {
          // Restore trashed secret and apply Doppler value, archiving the true live prior value.
          const forcedWhere = and(
            eq(schema.smSecrets.uuid, secret.uuid),
            eq(schema.smSecrets.organizationUuid, liveConfig.organizationUuid),
          )
          const wroteWhere = didWriteRowWhere(
            secret.uuid,
            liveConfig.organizationUuid,
            encKey,
            encVal,
            encNote,
            writeNow,
          )
          const didWrite = didWriteExists(
            secret.uuid,
            liveConfig.organizationUuid,
            encKey,
            encVal,
            encNote,
            writeNow,
          )
          groups.push({
            kind: 'overwrite',
            writesSecret: true,
            updateStmtOffset: 1,
            missedMeta: {
              dopplerKey,
              secretUuid: secret.uuid,
              itemUuid: item.uuid,
              nextValHash,
              upstreamChanged,
              existingConflictReason: item.conflictReason,
              existingConflictDetectedAt: item.conflictDetectedAt,
            },
            statements: [
              guardedVersionInsertStatement(db, forcedWhere, encVal, editorMemberUuid, writeNow),
              db
                .update(schema.smSecrets)
                .set({
                  key: encKey,
                  value: encVal,
                  note: encNote,
                  deletedAt: null,
                  updatedAt: writeNow,
                })
                .where(forcedWhere),
              guardedVersionPruneStatement(db, secret.uuid, didWrite),
              ...guardedProjectLinkStatements(
                db,
                secret.uuid,
                liveConfig.projectUuid,
                didWrite,
                wroteWhere,
              ),
              db
                .update(schema.smDopplerSyncItems)
                .set({
                  secretUuid: secret.uuid,
                  lastDopplerValueHash: nextValHash,
                  lastSyncedCiphertextHash: cHash,
                  lastSyncedRevisionAt: writeNow,
                  status: 'synced',
                  conflictReason: null,
                  conflictDetectedAt: null,
                  pendingDopplerValueHash: null,
                  lastSyncedAt: writeNow,
                  updatedAt: writeNow,
                })
                .where(and(eq(schema.smDopplerSyncItems.uuid, item.uuid), didWrite)),
              guardedSyncEventStatement(
                db,
                liveConfig.organizationUuid,
                EventType.SecretRestored,
                actingUserUuid,
                writeNow,
                wroteWhere,
              ),
              guardedSyncEventStatement(
                db,
                liveConfig.organizationUuid,
                EventType.SecretEdited,
                actingUserUuid,
                writeNow,
                wroteWhere,
              ),
            ],
          })
        } else {
          const newSecretUuid = crypto.randomUUID()
          groups.push({
            kind: 'overwrite',
            writesSecret: true,
            statements: [
              db.insert(schema.smSecrets).values({
                uuid: newSecretUuid,
                organizationUuid: liveConfig.organizationUuid,
                key: encKey,
                value: encVal,
                note: encNote,
                createdAt: writeNow,
                updatedAt: writeNow,
              }),
              db
                .insert(schema.smSecretsProjects)
                .values({ secretUuid: newSecretUuid, projectUuid: liveConfig.projectUuid }),
              db
                .update(schema.smDopplerSyncItems)
                .set({
                  secretUuid: newSecretUuid,
                  lastDopplerValueHash: nextValHash,
                  lastSyncedCiphertextHash: cHash,
                  lastSyncedRevisionAt: writeNow,
                  status: 'synced',
                  conflictReason: null,
                  conflictDetectedAt: null,
                  pendingDopplerValueHash: null,
                  lastSyncedAt: writeNow,
                  updatedAt: writeNow,
                })
                .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
              syncEventStatement(
                db,
                liveConfig.organizationUuid,
                EventType.SecretCreated,
                newSecretUuid,
                actingUserUuid,
                writeNow,
              ),
            ],
          })
        }
        continue
      }

      // Case 2: Secret was moved out of the synced project locally.
      if (!projectSecretIds.has(secret.uuid)) {
        if (!isForced(dopplerKey)) {
          const detectedAt =
            item.conflictReason === 'locally_moved' && item.conflictDetectedAt
              ? item.conflictDetectedAt
              : writeNow
          groups.push({
            kind: 'conflict',
            conflict: {
              dopplerKey,
              secretId: secret.uuid,
              reason: 'locally_moved',
              upstreamChanged,
              detectedAt: new Date(detectedAt).toISOString(),
            },
            statements: [
              db
                .update(schema.smDopplerSyncItems)
                .set({
                  status: 'conflict',
                  conflictReason: 'locally_moved',
                  conflictDetectedAt: detectedAt,
                  pendingDopplerValueHash: nextValHash,
                  updatedAt: writeNow,
                })
                .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
            ],
          })
          continue
        }

        const encKey = await encryptType2(dopplerKey, orgKey)
        const encVal = await encryptType2(dopplerValue, orgKey)
        const encNote = await encryptType2(noteText, orgKey)
        const cHash = await ciphertextHash(encKey, encVal, encNote)
        const forcedWhere = and(
          eq(schema.smSecrets.uuid, secret.uuid),
          eq(schema.smSecrets.organizationUuid, liveConfig.organizationUuid),
        )
        const wroteWhere = didWriteRowWhere(
          secret.uuid,
          liveConfig.organizationUuid,
          encKey,
          encVal,
          encNote,
          writeNow,
        )
        const didWrite = didWriteExists(
          secret.uuid,
          liveConfig.organizationUuid,
          encKey,
          encVal,
          encNote,
          writeNow,
        )
        groups.push({
          kind: 'overwrite',
          writesSecret: true,
          updateStmtOffset: 1,
          missedMeta: {
            dopplerKey,
            secretUuid: secret.uuid,
            itemUuid: item.uuid,
            nextValHash,
            upstreamChanged,
            existingConflictReason: item.conflictReason,
            existingConflictDetectedAt: item.conflictDetectedAt,
          },
          statements: [
            guardedVersionInsertStatement(db, forcedWhere, encVal, editorMemberUuid, writeNow),
            db
              .update(schema.smSecrets)
              .set({
                key: encKey,
                value: encVal,
                note: encNote,
                deletedAt: null,
                updatedAt: writeNow,
              })
              .where(forcedWhere),
            guardedVersionPruneStatement(db, secret.uuid, didWrite),
            ...guardedProjectLinkStatements(
              db,
              secret.uuid,
              liveConfig.projectUuid,
              didWrite,
              wroteWhere,
            ),
            db
              .update(schema.smDopplerSyncItems)
              .set({
                lastDopplerValueHash: nextValHash,
                lastSyncedCiphertextHash: cHash,
                lastSyncedRevisionAt: writeNow,
                status: 'synced',
                conflictReason: null,
                conflictDetectedAt: null,
                pendingDopplerValueHash: null,
                lastSyncedAt: writeNow,
                updatedAt: writeNow,
              })
              .where(and(eq(schema.smDopplerSyncItems.uuid, item.uuid), didWrite)),
            guardedSyncEventStatement(
              db,
              liveConfig.organizationUuid,
              EventType.SecretEdited,
              actingUserUuid,
              writeNow,
              wroteWhere,
            ),
          ],
        })
        continue
      }

      // Case 3: Secret is active in the target project. Check for local edits or unresolved adoption conflict.
      const currentCipherHash = await ciphertextHash(secret.key, secret.value, secret.note)
      const isExistingLocalConflict =
        item.status === 'conflict' && item.conflictReason === 'existing_local_secret'
      const locallyEdited =
        !isExistingLocalConflict &&
        (currentCipherHash !== item.lastSyncedCiphertextHash ||
          secret.updatedAt !== item.lastSyncedRevisionAt)

      if (isExistingLocalConflict || locallyEdited) {
        const reason: DopplerConflictReason = isExistingLocalConflict
          ? 'existing_local_secret'
          : 'locally_edited'
        if (!isForced(dopplerKey)) {
          const detectedAt =
            item.conflictReason === reason && item.conflictDetectedAt
              ? item.conflictDetectedAt
              : writeNow
          groups.push({
            kind: 'conflict',
            conflict: {
              dopplerKey,
              secretId: secret.uuid,
              reason,
              upstreamChanged,
              detectedAt: new Date(detectedAt).toISOString(),
            },
            statements: [
              db
                .update(schema.smDopplerSyncItems)
                .set({
                  status: 'conflict',
                  conflictReason: reason,
                  conflictDetectedAt: detectedAt,
                  pendingDopplerValueHash: nextValHash,
                  updatedAt: writeNow,
                })
                .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
            ],
          })
          continue
        }

        const encKey = await encryptType2(dopplerKey, orgKey)
        const encVal = await encryptType2(dopplerValue, orgKey)
        const encNote = await encryptType2(noteText, orgKey)
        const cHash = await ciphertextHash(encKey, encVal, encNote)
        const forcedWhere = and(
          eq(schema.smSecrets.uuid, secret.uuid),
          eq(schema.smSecrets.organizationUuid, liveConfig.organizationUuid),
        )
        const wroteWhere = didWriteRowWhere(
          secret.uuid,
          liveConfig.organizationUuid,
          encKey,
          encVal,
          encNote,
          writeNow,
        )
        const didWrite = didWriteExists(
          secret.uuid,
          liveConfig.organizationUuid,
          encKey,
          encVal,
          encNote,
          writeNow,
        )
        groups.push({
          kind: 'overwrite',
          writesSecret: true,
          updateStmtOffset: 1,
          missedMeta: {
            dopplerKey,
            secretUuid: secret.uuid,
            itemUuid: item.uuid,
            nextValHash,
            upstreamChanged,
            existingConflictReason: item.conflictReason,
            existingConflictDetectedAt: item.conflictDetectedAt,
          },
          statements: [
            guardedVersionInsertStatement(db, forcedWhere, encVal, editorMemberUuid, writeNow),
            db
              .update(schema.smSecrets)
              .set({
                key: encKey,
                value: encVal,
                note: encNote,
                deletedAt: null,
                updatedAt: writeNow,
              })
              .where(forcedWhere),
            guardedVersionPruneStatement(db, secret.uuid, didWrite),
            ...guardedProjectLinkStatements(
              db,
              secret.uuid,
              liveConfig.projectUuid,
              didWrite,
              wroteWhere,
            ),
            db
              .update(schema.smDopplerSyncItems)
              .set({
                lastDopplerValueHash: nextValHash,
                lastSyncedCiphertextHash: cHash,
                lastSyncedRevisionAt: writeNow,
                status: 'synced',
                conflictReason: null,
                conflictDetectedAt: null,
                pendingDopplerValueHash: null,
                lastSyncedAt: writeNow,
                updatedAt: writeNow,
              })
              .where(and(eq(schema.smDopplerSyncItems.uuid, item.uuid), didWrite)),
            guardedSyncEventStatement(
              db,
              liveConfig.organizationUuid,
              EventType.SecretEdited,
              actingUserUuid,
              writeNow,
              wroteWhere,
            ),
          ],
        })
        continue
      }

      // Case 4: Clean (not locally edited). Check if Doppler changed.
      if (!upstreamChanged) {
        state.unchangedCount++
        if (item.status !== 'synced' || item.conflictReason !== null) {
          groups.push({
            kind: 'item_only',
            statements: [
              db
                .update(schema.smDopplerSyncItems)
                .set({
                  status: 'synced',
                  conflictReason: null,
                  conflictDetectedAt: null,
                  pendingDopplerValueHash: null,
                  lastSyncedAt: writeNow,
                  updatedAt: writeNow,
                })
                .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
            ],
          })
        }
        continue
      }

      // Upstream changed and no local edits at snapshot time: guarded one-way update that refuses
      // to overwrite if the secret was edited, trashed, deleted or moved concurrently.
      const encKey = await encryptType2(dopplerKey, orgKey)
      const encVal = await encryptType2(dopplerValue, orgKey)
      const encNote = await encryptType2(noteText, orgKey)
      const cHash = await ciphertextHash(encKey, encVal, encNote)
      const guard = snapshotGuardWhere(secret, liveConfig.organizationUuid, liveConfig.projectUuid)
      const wroteWhere = didWriteRowWhere(
        secret.uuid,
        liveConfig.organizationUuid,
        encKey,
        encVal,
        encNote,
        writeNow,
      )
      const didWrite = didWriteExists(
        secret.uuid,
        liveConfig.organizationUuid,
        encKey,
        encVal,
        encNote,
        writeNow,
      )
      groups.push({
        kind: 'update',
        writesSecret: true,
        updateStmtOffset: 1,
        missedMeta: {
          dopplerKey,
          secretUuid: secret.uuid,
          itemUuid: item.uuid,
          nextValHash,
          upstreamChanged: true,
          existingConflictReason: item.conflictReason,
          existingConflictDetectedAt: item.conflictDetectedAt,
        },
        statements: [
          guardedVersionInsertStatement(db, guard, encVal, editorMemberUuid, writeNow),
          db
            .update(schema.smSecrets)
            .set({ key: encKey, value: encVal, note: encNote, updatedAt: writeNow })
            .where(guard),
          guardedVersionPruneStatement(db, secret.uuid, didWrite),
          db
            .update(schema.smDopplerSyncItems)
            .set({
              lastDopplerValueHash: nextValHash,
              lastSyncedCiphertextHash: cHash,
              lastSyncedRevisionAt: writeNow,
              status: 'synced',
              conflictReason: null,
              conflictDetectedAt: null,
              pendingDopplerValueHash: null,
              lastSyncedAt: writeNow,
              updatedAt: writeNow,
            })
            .where(and(eq(schema.smDopplerSyncItems.uuid, item.uuid), didWrite)),
          guardedSyncEventStatement(
            db,
            liveConfig.organizationUuid,
            EventType.SecretEdited,
            actingUserUuid,
            writeNow,
            wroteWhere,
          ),
        ],
      })
    }

    // Track keys that were previously synced but are no longer present in Doppler (never auto-delete).
    for (const item of existingItems) {
      if (seenKeys.has(item.dopplerKey)) continue
      groups.push({
        kind: 'removed_upstream',
        removedKey: item.dopplerKey,
        statements:
          item.status !== 'removed_upstream'
            ? [
                db
                  .update(schema.smDopplerSyncItems)
                  .set({
                    status: 'removed_upstream',
                    conflictReason: null,
                    conflictDetectedAt: null,
                    pendingDopplerValueHash: null,
                    updatedAt: writeNow,
                  })
                  .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
              ]
            : [],
      })
    }

    await executeWriteGroups(db, liveConfig.organizationUuid, groups, state, options.now)

    // Any guarded secret update whose WHERE predicate missed raced with a concurrent local change.
    // Classify each missed write from the live DB state and record it as a conflict.
    if (state.missedWrites.length > 0) {
      const missedIds = [...new Set(state.missedWrites.map((m) => m.secretUuid))]
      const liveMissedSecrets = await inChunks(missedIds, (part) =>
        db.select().from(schema.smSecrets).where(inArray(schema.smSecrets.uuid, part)),
      )
      const liveMissedLinks = await inChunks(missedIds, (part) =>
        db
          .select()
          .from(schema.smSecretsProjects)
          .where(inArray(schema.smSecretsProjects.secretUuid, part)),
      )
      const liveSecretMap = new Map(liveMissedSecrets.map((s) => [s.uuid, s]))
      const liveProjectsMap = new Map<string, Set<string>>()
      for (const link of liveMissedLinks) {
        const set = liveProjectsMap.get(link.secretUuid) ?? new Set<string>()
        set.add(link.projectUuid)
        liveProjectsMap.set(link.secretUuid, set)
      }

      const conflictAt = options.now ?? Date.now()
      const conflictStmts: unknown[] = []
      for (const missed of state.missedWrites) {
        const liveSecret = liveSecretMap.get(missed.secretUuid)
        const liveProjects = liveProjectsMap.get(missed.secretUuid)
        let reason: DopplerConflictReason
        if (!liveSecret || liveSecret.deletedAt !== null) {
          reason = 'locally_deleted'
        } else if (!liveProjects?.has(liveConfig.projectUuid)) {
          reason = 'locally_moved'
        } else {
          reason = 'locally_edited'
        }
        const detectedAt =
          missed.existingConflictReason === reason && missed.existingConflictDetectedAt
            ? missed.existingConflictDetectedAt
            : conflictAt
        state.conflicts.push({
          dopplerKey: missed.dopplerKey,
          secretId: liveSecret?.uuid ?? null,
          reason,
          upstreamChanged: missed.upstreamChanged,
          detectedAt: new Date(detectedAt).toISOString(),
        })
        if (missed.itemUuid) {
          conflictStmts.push(
            db
              .update(schema.smDopplerSyncItems)
              .set({
                status: 'conflict',
                conflictReason: reason,
                conflictDetectedAt: detectedAt,
                pendingDopplerValueHash: missed.nextValHash,
                updatedAt: conflictAt,
              })
              .where(eq(schema.smDopplerSyncItems.uuid, missed.itemUuid)),
          )
        } else {
          conflictStmts.push(
            db.insert(schema.smDopplerSyncItems).values({
              uuid: crypto.randomUUID(),
              syncConfigUuid: liveConfig.uuid,
              organizationUuid: liveConfig.organizationUuid,
              secretUuid: liveSecret?.uuid ?? null,
              dopplerKey: missed.dopplerKey,
              lastDopplerValueHash: '',
              lastSyncedCiphertextHash: '',
              lastSyncedRevisionAt: 0,
              status: 'conflict',
              conflictReason: reason,
              conflictDetectedAt: detectedAt,
              pendingDopplerValueHash: missed.nextValHash,
              lastSyncedAt: conflictAt,
              createdAt: conflictAt,
              updatedAt: conflictAt,
            }),
          )
        }
      }
      await executeSimpleBatches(db, conflictStmts)
    }

    state.removedUpstream.sort()

    const finishedAt = options.now ?? Date.now()
    const status = state.conflicts.length > 0 ? 'succeeded_with_conflicts' : 'succeeded'
    const runRow: DopplerSyncRunRow = {
      uuid: runUuid,
      syncConfigUuid: liveConfig.uuid,
      organizationUuid: liveConfig.organizationUuid,
      trigger: options.trigger,
      triggeredByUserUuid: actingUserUuid,
      status,
      createdCount: state.createdCount,
      updatedCount: state.updatedCount,
      unchangedCount: state.unchangedCount,
      overwrittenCount: state.overwrittenCount,
      conflictCount: state.conflicts.length,
      removedUpstreamCount: state.removedUpstream.length,
      conflictsJson: JSON.stringify(state.conflicts),
      removedUpstreamJson: JSON.stringify(state.removedUpstream),
      error: null,
      startedAt,
      finishedAt,
    }

    const scheduledNext =
      options.trigger === 'scheduled'
        ? nextScheduledSync(liveConfig.enabled, liveConfig.scheduleCron, finishedAt)
        : null

    const resealed = opened.stale
      ? await sealDopplerSecrets(env, liveConfig.uuid, {
          serviceToken: opened.serviceToken,
          organizationKey: opened.organizationKey,
        })
      : undefined

    const tail: unknown[] = [
      guardedRunInsertStatement(db, runRow, leaseToken),
      pruneRunsStatement(db, liveConfig.uuid),
      // Only reseal if `sealed_secrets` has not been rotated concurrently by a PUT.
      ...(resealed
        ? [
            db
              .update(schema.smDopplerSyncConfigs)
              .set({ sealedSecrets: resealed })
              .where(
                and(
                  leaseWhere,
                  eq(schema.smDopplerSyncConfigs.sealedSecrets, liveConfig.sealedSecrets),
                ),
              ),
          ]
        : []),
      db
        .update(schema.smDopplerSyncConfigs)
        .set({
          lastSyncAt: finishedAt,
          lastSyncStatus: status,
          lastSyncError: null,
          lastConflictCount: state.conflicts.length,
          failureCount: 0,
          ...(options.trigger === 'scheduled'
            ? {
                nextSyncAt: sql`case when ${schema.smDopplerSyncConfigs.enabled} = 1 and ${schema.smDopplerSyncConfigs.scheduleCron} = ${liveConfig.scheduleCron} then ${scheduledNext} else ${schema.smDopplerSyncConfigs.nextSyncAt} end`,
              }
            : {}),
          leaseUntil: 0,
          leaseOwner: null,
          updatedAt: finishedAt,
        })
        .where(leaseWhere),
    ]

    const tailResults = await runBatch(db, tail as never)
    leaseReleased = true
    if (changes(tailResults[0]) === 0 && !(await configStillExists(db, liveConfig.uuid))) {
      throw new DopplerConfigDeletedError('Doppler sync configuration not found.')
    }
    return runJson(runRow)
  } catch (err) {
    if (err instanceof DopplerConfigDeletedError || err instanceof DopplerSyncBusyError) {
      throw err
    }

    const finishedAt = options.now ?? Date.now()
    const message = sanitizeError(err)
    const failures = liveConfig.failureCount + 1
    const scheduledNext =
      options.trigger === 'scheduled'
        ? nextScheduledSync(liveConfig.enabled, liveConfig.scheduleCron, finishedAt)
        : null
    const backoffNext =
      options.trigger === 'scheduled' && scheduledNext !== null
        ? Math.max(scheduledNext, finishedAt + dopplerBackoffMs(failures))
        : scheduledNext

    state.removedUpstream.sort()

    const failedRun: DopplerSyncRunRow = {
      uuid: runUuid,
      syncConfigUuid: liveConfig.uuid,
      organizationUuid: liveConfig.organizationUuid,
      trigger: options.trigger,
      triggeredByUserUuid: actingUserUuid,
      status: 'failed',
      createdCount: state.createdCount,
      updatedCount: state.updatedCount,
      unchangedCount: state.unchangedCount,
      overwrittenCount: state.overwrittenCount,
      conflictCount: state.conflicts.length,
      removedUpstreamCount: state.removedUpstream.length,
      conflictsJson: JSON.stringify(state.conflicts),
      removedUpstreamJson: JSON.stringify(state.removedUpstream),
      error: message,
      startedAt,
      finishedAt,
    }

    const failResults = await runBatch(db, [
      guardedRunInsertStatement(db, failedRun, leaseToken),
      pruneRunsStatement(db, liveConfig.uuid),
      db
        .update(schema.smDopplerSyncConfigs)
        .set({
          lastSyncAt: finishedAt,
          lastSyncStatus: 'failed',
          lastSyncError: message,
          failureCount: failures,
          ...(options.trigger === 'scheduled'
            ? {
                nextSyncAt: sql`case when ${schema.smDopplerSyncConfigs.enabled} = 1 and ${schema.smDopplerSyncConfigs.scheduleCron} = ${liveConfig.scheduleCron} then ${backoffNext} else ${schema.smDopplerSyncConfigs.nextSyncAt} end`,
              }
            : {}),
          leaseUntil: 0,
          leaseOwner: null,
          updatedAt: finishedAt,
        })
        .where(leaseWhere),
    ])
    leaseReleased = true
    if (changes(failResults[0]) === 0 && !(await configStillExists(db, liveConfig.uuid))) {
      throw new DopplerConfigDeletedError('Doppler sync configuration not found.')
    }
    log(
      'warn',
      'doppler_sync.run_failed',
      {
        config: liveConfig.uuid,
        organization: liveConfig.organizationUuid,
        failures,
        errorKind: errorKind(err),
      },
      env,
    )
    return runJson(failedRun)
  } finally {
    if (!leaseReleased) {
      await db
        .update(schema.smDopplerSyncConfigs)
        .set({ leaseUntil: 0, leaseOwner: null })
        .where(leaseWhere)
        .catch(() => {})
    }
  }
}

/** Cron entry: runs every enabled, due Doppler sync pair within the per-invocation budget. */
export async function sweepDopplerSyncs(
  env: Bindings,
  options: {
    fetcher?: DopplerFetcher
    now?: number
    clock?: () => number
    deadline?: number
  } = {},
): Promise<number> {
  const clock = options.clock ?? Date.now
  const sweepNow = options.now ?? clock()
  const deadline = options.deadline ?? clock() + SWEEP_BUDGET_MS
  if (deadline - clock() < MIN_SYNC_BUDGET_MS) return 0
  const db = createDb(env.DB)
  const due = await db
    .select()
    .from(schema.smDopplerSyncConfigs)
    .where(
      and(
        eq(schema.smDopplerSyncConfigs.enabled, true),
        sql`${schema.smDopplerSyncConfigs.nextSyncAt} is not null and ${schema.smDopplerSyncConfigs.nextSyncAt} <= ${sweepNow}`,
        lte(schema.smDopplerSyncConfigs.leaseUntil, sweepNow),
      ),
    )
    .orderBy(schema.smDopplerSyncConfigs.nextSyncAt)
    .limit(MAX_CONFIGS_PER_SWEEP)

  let ran = 0
  const queue = [...due]
  const worker = async () => {
    for (let row = queue.shift(); row; row = queue.shift()) {
      const remainingMs = deadline - clock()
      if (remainingMs < MIN_SYNC_BUDGET_MS) return
      try {
        await syncDopplerConfig(env, row, {
          trigger: 'scheduled',
          fetcher: options.fetcher,
          timeoutMs: Math.min(REQUEST_TIMEOUT_MS, remainingMs),
          ...(options.now !== undefined ? { now: options.now } : {}),
        })
        ran++
      } catch (err) {
        if (
          err instanceof DopplerSyncBusyError ||
          err instanceof DopplerSyncSkippedError ||
          err instanceof DopplerConfigDeletedError
        ) {
          continue
        }
        log(
          'error',
          'doppler_sync.sweep_item_failed',
          { config: row.uuid, errorKind: errorKind(err) },
          env,
        )
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(SWEEP_CONCURRENCY, due.length) }, worker))
  return ran
}

export async function listSyncRuns(db: Db, configUuid: string, limit = 20) {
  const rows = await db
    .select()
    .from(schema.smDopplerSyncRuns)
    .where(eq(schema.smDopplerSyncRuns.syncConfigUuid, configUuid))
    .orderBy(desc(schema.smDopplerSyncRuns.startedAt))
    .limit(Math.min(Math.max(1, limit), MAX_RUNS_PER_CONFIG))
  return rows.map(runJson)
}

export async function listSyncItems(db: Db, configUuid: string) {
  const rows = await db
    .select()
    .from(schema.smDopplerSyncItems)
    .where(eq(schema.smDopplerSyncItems.syncConfigUuid, configUuid))
    .orderBy(schema.smDopplerSyncItems.dopplerKey)
  return rows.map(itemJson)
}
