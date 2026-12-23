// One-way Doppler -> Cloudwarden Secrets Manager sync engine (mo-fd4hu9).
//
// Pulls secrets from a Doppler (project, config) pair using a read-only Doppler service token
// stored sealed at rest, encrypts each secret as a Bitwarden Type 2 EncString under the sealed
// organisation symmetric key, and writes them atomically to D1. Local edits, deletions, moves and
// pre-existing secrets in Cloudwarden are always detected and reported as conflicts instead of
// being silently overwritten.
import { and, desc, eq, inArray, lte, sql } from 'drizzle-orm'
import { z } from 'zod'
import { sha256B64u } from '../auth/crypto'
import { changes, createDb, type Db, runBatch, schema } from '../db'
import type { Bindings } from '../env'
import { errorKind, log } from '../log'
import { EventSystemUser, EventType } from '../orgs/constants'
import { seal, unsealWithInfo } from '../orgs/sealed'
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
const LEASE_MS = 5 * 60_000
const MAX_SECRET_VERSIONS = 50
const MAX_RUNS_PER_CONFIG = 50
const MAX_CONFIGS_PER_SWEEP = 50
const SWEEP_CONCURRENCY = 4
const SWEEP_BUDGET_MS = 25_000
const BATCH_STATEMENT_LIMIT = 100
const BACKOFF_BASE_MS = 60_000
const BACKOFF_MAX_MS = 6 * 3_600_000
const MAX_PLAINTEXT_KEY_BYTES = 4096
const MAX_PLAINTEXT_VALUE_BYTES = 65_536
const MAX_SECRETS_PER_CONFIG = 2000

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
}

export class DopplerFetchError extends Error {}
export class DopplerSyncBusyError extends Error {}

export const dopplerSecretsPurpose = (configUuid: string) => `sm-doppler-sync:${configUuid}`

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

export async function sealDopplerSecrets(
  env: Bindings,
  configUuid: string,
  secrets: DopplerSealedSecrets,
): Promise<string> {
  return seal(env, dopplerSecretsPurpose(configUuid), JSON.stringify(secrets))
}

export async function openDopplerSecrets(
  env: Bindings,
  configUuid: string,
  sealed: string,
): Promise<DopplerSealedSecrets & { stale: boolean }> {
  const { value, stale } = await unsealWithInfo(env, dopplerSecretsPurpose(configUuid), sealed)
  const parsed = JSON.parse(value) as Partial<DopplerSealedSecrets>
  if (typeof parsed.serviceToken !== 'string' || typeof parsed.organizationKey !== 'string') {
    throw new DopplerFetchError('Stored Doppler credentials are malformed.')
  }
  return { serviceToken: parsed.serviceToken, organizationKey: parsed.organizationKey, stale }
}

const dopplerValueHash = (key: string, value: string) => sha256B64u(`${key}\0${value}`)
const ciphertextHash = (key: string, value: string, note: string) =>
  sha256B64u(`${key}\0${value}\0${note}`)

/** Pulls plaintext secrets from the Doppler download endpoint. Never logs tokens or bodies. */
export async function fetchDopplerSecrets(
  env: Bindings,
  serviceToken: string,
  dopplerProject: string,
  dopplerConfig: string,
  customFetcher?: DopplerFetcher,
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

  const ctl = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    ctl.abort()
  }, REQUEST_TIMEOUT_MS)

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
  } finally {
    clearTimeout(timer)
  }

  if (!res.ok) {
    // Discard body without logging or storing it: error bodies may echo credentials or metadata.
    await res.body?.cancel().catch(() => {})
    throw new DopplerFetchError(`Doppler answered HTTP ${res.status}.`)
  }

  let raw: unknown
  try {
    raw = await res.json()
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

function versionStatements(
  db: Db,
  secret: Secret,
  newValue: string,
  editorMemberUuid: string | null,
  now: number,
) {
  if (newValue === secret.value) return []
  return [
    db.insert(schema.smSecretVersions).values({
      uuid: crypto.randomUUID(),
      secretUuid: secret.uuid,
      value: secret.value,
      versionDate: now,
      editorServiceAccountUuid: null,
      editorOrganizationUserUuid: editorMemberUuid,
    }),
    db
      .delete(schema.smSecretVersions)
      .where(
        and(
          eq(schema.smSecretVersions.secretUuid, secret.uuid),
          sql`${schema.smSecretVersions.uuid} not in (select uuid from sm_secret_versions where secret_uuid = ${secret.uuid} order by version_date desc, rowid desc limit ${MAX_SECRET_VERSIONS})`,
        ),
      ),
  ]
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

const sanitizeError = (err: unknown): string =>
  err instanceof DopplerFetchError ? err.message : 'Doppler sync failed.'

/** Executes statement groups in bounded atomic D1 batches without splitting any group. */
async function executeGroups(db: Db, groups: unknown[][], tail: unknown[]) {
  let current: unknown[] = []
  for (const group of groups) {
    if (group.length === 0) continue
    if (current.length > 0 && current.length + group.length > BATCH_STATEMENT_LIMIT) {
      await runBatch(db, current as never)
      current = []
    }
    current.push(...group)
  }
  if (current.length + tail.length > BATCH_STATEMENT_LIMIT && current.length > 0) {
    await runBatch(db, current as never)
    current = []
  }
  current.push(...tail)
  if (current.length > 0) await runBatch(db, current as never)
}

/**
 * Runs one inbound Doppler sync for `config`.
 * Acquires a short lease to prevent overlapping runs. Never overwrites a locally edited,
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

  // Acquire exclusive run lease atomically.
  const leaseResult = await db
    .update(schema.smDopplerSyncConfigs)
    .set({ leaseUntil: startedAt + LEASE_MS })
    .where(
      and(
        eq(schema.smDopplerSyncConfigs.uuid, config.uuid),
        lte(schema.smDopplerSyncConfigs.leaseUntil, startedAt),
      ),
    )
  if (changes(leaseResult) === 0) {
    throw new DopplerSyncBusyError('A sync is already in progress for this Doppler pair.')
  }

  const forceAll = options.trigger === 'manual' && options.forceOverwriteAll === true
  const forceSet = new Set(options.trigger === 'manual' ? (options.forceOverwriteKeys ?? []) : [])
  const isForced = (key: string) => forceAll || forceSet.has(key)
  const actingUserUuid = options.triggeredByUserUuid ?? null
  const editorMemberUuid = options.triggeredByMemberUuid ?? null
  let leaseReleased = false

  try {
    // Verify target project still exists in this organisation.
    const [project] = await db
      .select({ uuid: schema.smProjects.uuid })
      .from(schema.smProjects)
      .where(
        and(
          eq(schema.smProjects.uuid, config.projectUuid),
          eq(schema.smProjects.organizationUuid, config.organizationUuid),
        ),
      )
      .limit(1)
    if (!project) {
      throw new DopplerFetchError('Target Secrets Manager project no longer exists.')
    }

    let opened: DopplerSealedSecrets & { stale: boolean }
    try {
      opened = await openDopplerSecrets(env, config.uuid, config.sealedSecrets)
    } catch (err) {
      throw new DopplerFetchError('Stored Doppler credentials cannot be decrypted.', { cause: err })
    }
    const orgKey = parseOrgKey(opened.organizationKey)
    if (!orgKey) throw new DopplerFetchError('Stored organisation encryption key is invalid.')

    const rawSecrets = await fetchDopplerSecrets(
      env,
      opened.serviceToken,
      config.dopplerProject,
      config.dopplerConfig,
      options.fetcher,
    )
    const filtered = filterDopplerSecrets(rawSecrets, config)
    if (filtered.length > MAX_SECRETS_PER_CONFIG) {
      throw new DopplerFetchError(
        `Doppler config has more than ${MAX_SECRETS_PER_CONFIG} matching secrets; narrow the filter.`,
      )
    }

    const encoder = new TextEncoder()
    for (const [k, v] of filtered) {
      if (encoder.encode(k).length > MAX_PLAINTEXT_KEY_BYTES) {
        throw new DopplerFetchError(`Doppler secret key exceeds the maximum length.`)
      }
      if (encoder.encode(v).length > MAX_PLAINTEXT_VALUE_BYTES) {
        throw new DopplerFetchError(`Doppler secret value for "${k}" exceeds the maximum length.`)
      }
    }

    // Load existing tracking items for this sync config.
    const existingItems = await db
      .select()
      .from(schema.smDopplerSyncItems)
      .where(eq(schema.smDopplerSyncItems.syncConfigUuid, config.uuid))
    const itemsByKey = new Map(existingItems.map((i) => [i.dopplerKey, i]))

    // Load secrets currently in the target project and any secrets referenced by tracking items.
    const projectLinks = await db
      .select({ secretUuid: schema.smSecretsProjects.secretUuid })
      .from(schema.smSecretsProjects)
      .where(eq(schema.smSecretsProjects.projectUuid, config.projectUuid))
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
      if (s.organizationUuid !== config.organizationUuid) continue
      if (s.deletedAt !== null || !projectSecretIds.has(s.uuid)) continue
      if (trackedSecretIds.has(s.uuid)) continue
      try {
        const plainKey = await decryptType2(s.key, orgKey)
        if (!projectSecretsByPlainKey.has(plainKey)) projectSecretsByPlainKey.set(plainKey, s)
      } catch {
        // Ignore secrets encrypted under another format or corrupted EncStrings.
      }
    }

    const now = options.now ?? Date.now()
    const noteText = syncNote(config.dopplerProject, config.dopplerConfig)
    const groups: unknown[][] = []
    const conflicts: DopplerSyncConflict[] = []
    const seenKeys = new Set<string>()

    let createdCount = 0
    let updatedCount = 0
    let unchangedCount = 0
    let overwrittenCount = 0
    let secretsChanged = false

    for (const [dopplerKey, dopplerValue] of filtered) {
      seenKeys.add(dopplerKey)
      const nextValHash = await dopplerValueHash(dopplerKey, dopplerValue)
      const item = itemsByKey.get(dopplerKey)

      if (!item) {
        const preExisting = projectSecretsByPlainKey.get(dopplerKey)
        if (preExisting) {
          if (!isForced(dopplerKey)) {
            const detectedAt = now
            conflicts.push({
              dopplerKey,
              secretId: preExisting.uuid,
              reason: 'existing_local_secret',
              upstreamChanged: true,
              detectedAt: new Date(detectedAt).toISOString(),
            })
            groups.push([
              db.insert(schema.smDopplerSyncItems).values({
                uuid: crypto.randomUUID(),
                syncConfigUuid: config.uuid,
                organizationUuid: config.organizationUuid,
                secretUuid: preExisting.uuid,
                dopplerKey,
                lastDopplerValueHash: '',
                lastSyncedCiphertextHash: '',
                lastSyncedRevisionAt: 0,
                status: 'conflict',
                conflictReason: 'existing_local_secret',
                conflictDetectedAt: detectedAt,
                pendingDopplerValueHash: nextValHash,
                lastSyncedAt: now,
                createdAt: now,
                updatedAt: now,
              }),
            ])
            continue
          }

          // Explicit force adoption of a pre-existing secret: preserve previous value in versions.
          const encKey = await encryptType2(dopplerKey, orgKey)
          const encVal = await encryptType2(dopplerValue, orgKey)
          const encNote = await encryptType2(noteText, orgKey)
          const cHash = await ciphertextHash(encKey, encVal, encNote)
          groups.push([
            ...versionStatements(db, preExisting, encVal, editorMemberUuid, now),
            db
              .update(schema.smSecrets)
              .set({ key: encKey, value: encVal, note: encNote, updatedAt: now })
              .where(eq(schema.smSecrets.uuid, preExisting.uuid)),
            db.insert(schema.smDopplerSyncItems).values({
              uuid: crypto.randomUUID(),
              syncConfigUuid: config.uuid,
              organizationUuid: config.organizationUuid,
              secretUuid: preExisting.uuid,
              dopplerKey,
              lastDopplerValueHash: nextValHash,
              lastSyncedCiphertextHash: cHash,
              lastSyncedRevisionAt: now,
              status: 'synced',
              conflictReason: null,
              conflictDetectedAt: null,
              pendingDopplerValueHash: null,
              lastSyncedAt: now,
              createdAt: now,
              updatedAt: now,
            }),
            syncEventStatement(
              db,
              config.organizationUuid,
              EventType.SecretEdited,
              preExisting.uuid,
              actingUserUuid,
              now,
            ),
          ])
          overwrittenCount++
          secretsChanged = true
          continue
        }

        // Brand-new secret: encrypt under org key and insert into target project.
        const secretUuid = crypto.randomUUID()
        const encKey = await encryptType2(dopplerKey, orgKey)
        const encVal = await encryptType2(dopplerValue, orgKey)
        const encNote = await encryptType2(noteText, orgKey)
        const cHash = await ciphertextHash(encKey, encVal, encNote)
        groups.push([
          db.insert(schema.smSecrets).values({
            uuid: secretUuid,
            organizationUuid: config.organizationUuid,
            key: encKey,
            value: encVal,
            note: encNote,
            createdAt: now,
            updatedAt: now,
          }),
          db
            .insert(schema.smSecretsProjects)
            .values({ secretUuid, projectUuid: config.projectUuid }),
          db.insert(schema.smDopplerSyncItems).values({
            uuid: crypto.randomUUID(),
            syncConfigUuid: config.uuid,
            organizationUuid: config.organizationUuid,
            secretUuid,
            dopplerKey,
            lastDopplerValueHash: nextValHash,
            lastSyncedCiphertextHash: cHash,
            lastSyncedRevisionAt: now,
            status: 'synced',
            conflictReason: null,
            conflictDetectedAt: null,
            pendingDopplerValueHash: null,
            lastSyncedAt: now,
            createdAt: now,
            updatedAt: now,
          }),
          syncEventStatement(
            db,
            config.organizationUuid,
            EventType.SecretCreated,
            secretUuid,
            actingUserUuid,
            now,
          ),
        ])
        createdCount++
        secretsChanged = true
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
              : now
          conflicts.push({
            dopplerKey,
            secretId: secret?.uuid ?? null,
            reason: 'locally_deleted',
            upstreamChanged,
            detectedAt: new Date(detectedAt).toISOString(),
          })
          groups.push([
            db
              .update(schema.smDopplerSyncItems)
              .set({
                status: 'conflict',
                conflictReason: 'locally_deleted',
                conflictDetectedAt: detectedAt,
                pendingDopplerValueHash: nextValHash,
                updatedAt: now,
              })
              .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
          ])
          continue
        }

        const encKey = await encryptType2(dopplerKey, orgKey)
        const encVal = await encryptType2(dopplerValue, orgKey)
        const encNote = await encryptType2(noteText, orgKey)
        const cHash = await ciphertextHash(encKey, encVal, encNote)
        if (secret) {
          // Restore trashed secret and apply Doppler value, preserving previous value in versions.
          groups.push([
            ...versionStatements(db, secret, encVal, editorMemberUuid, now),
            db
              .update(schema.smSecrets)
              .set({
                key: encKey,
                value: encVal,
                note: encNote,
                deletedAt: null,
                updatedAt: now,
              })
              .where(eq(schema.smSecrets.uuid, secret.uuid)),
            db
              .delete(schema.smSecretsProjects)
              .where(eq(schema.smSecretsProjects.secretUuid, secret.uuid)),
            db
              .insert(schema.smSecretsProjects)
              .values({ secretUuid: secret.uuid, projectUuid: config.projectUuid }),
            db
              .update(schema.smDopplerSyncItems)
              .set({
                secretUuid: secret.uuid,
                lastDopplerValueHash: nextValHash,
                lastSyncedCiphertextHash: cHash,
                lastSyncedRevisionAt: now,
                status: 'synced',
                conflictReason: null,
                conflictDetectedAt: null,
                pendingDopplerValueHash: null,
                lastSyncedAt: now,
                updatedAt: now,
              })
              .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
            syncEventStatement(
              db,
              config.organizationUuid,
              EventType.SecretRestored,
              secret.uuid,
              actingUserUuid,
              now,
            ),
            syncEventStatement(
              db,
              config.organizationUuid,
              EventType.SecretEdited,
              secret.uuid,
              actingUserUuid,
              now,
            ),
          ])
        } else {
          const newSecretUuid = crypto.randomUUID()
          groups.push([
            db.insert(schema.smSecrets).values({
              uuid: newSecretUuid,
              organizationUuid: config.organizationUuid,
              key: encKey,
              value: encVal,
              note: encNote,
              createdAt: now,
              updatedAt: now,
            }),
            db
              .insert(schema.smSecretsProjects)
              .values({ secretUuid: newSecretUuid, projectUuid: config.projectUuid }),
            db
              .update(schema.smDopplerSyncItems)
              .set({
                secretUuid: newSecretUuid,
                lastDopplerValueHash: nextValHash,
                lastSyncedCiphertextHash: cHash,
                lastSyncedRevisionAt: now,
                status: 'synced',
                conflictReason: null,
                conflictDetectedAt: null,
                pendingDopplerValueHash: null,
                lastSyncedAt: now,
                updatedAt: now,
              })
              .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
            syncEventStatement(
              db,
              config.organizationUuid,
              EventType.SecretCreated,
              newSecretUuid,
              actingUserUuid,
              now,
            ),
          ])
        }
        overwrittenCount++
        secretsChanged = true
        continue
      }

      // Case 2: Secret was moved out of the synced project locally.
      if (!projectSecretIds.has(secret.uuid)) {
        if (!isForced(dopplerKey)) {
          const detectedAt =
            item.conflictReason === 'locally_moved' && item.conflictDetectedAt
              ? item.conflictDetectedAt
              : now
          conflicts.push({
            dopplerKey,
            secretId: secret.uuid,
            reason: 'locally_moved',
            upstreamChanged,
            detectedAt: new Date(detectedAt).toISOString(),
          })
          groups.push([
            db
              .update(schema.smDopplerSyncItems)
              .set({
                status: 'conflict',
                conflictReason: 'locally_moved',
                conflictDetectedAt: detectedAt,
                pendingDopplerValueHash: nextValHash,
                updatedAt: now,
              })
              .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
          ])
          continue
        }

        const encKey = await encryptType2(dopplerKey, orgKey)
        const encVal = await encryptType2(dopplerValue, orgKey)
        const encNote = await encryptType2(noteText, orgKey)
        const cHash = await ciphertextHash(encKey, encVal, encNote)
        groups.push([
          ...versionStatements(db, secret, encVal, editorMemberUuid, now),
          db
            .update(schema.smSecrets)
            .set({ key: encKey, value: encVal, note: encNote, updatedAt: now })
            .where(eq(schema.smSecrets.uuid, secret.uuid)),
          db
            .delete(schema.smSecretsProjects)
            .where(eq(schema.smSecretsProjects.secretUuid, secret.uuid)),
          db
            .insert(schema.smSecretsProjects)
            .values({ secretUuid: secret.uuid, projectUuid: config.projectUuid }),
          db
            .update(schema.smDopplerSyncItems)
            .set({
              lastDopplerValueHash: nextValHash,
              lastSyncedCiphertextHash: cHash,
              lastSyncedRevisionAt: now,
              status: 'synced',
              conflictReason: null,
              conflictDetectedAt: null,
              pendingDopplerValueHash: null,
              lastSyncedAt: now,
              updatedAt: now,
            })
            .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
          syncEventStatement(
            db,
            config.organizationUuid,
            EventType.SecretEdited,
            secret.uuid,
            actingUserUuid,
            now,
          ),
        ])
        overwrittenCount++
        secretsChanged = true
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
              : now
          conflicts.push({
            dopplerKey,
            secretId: secret.uuid,
            reason,
            upstreamChanged,
            detectedAt: new Date(detectedAt).toISOString(),
          })
          groups.push([
            db
              .update(schema.smDopplerSyncItems)
              .set({
                status: 'conflict',
                conflictReason: reason,
                conflictDetectedAt: detectedAt,
                pendingDopplerValueHash: nextValHash,
                updatedAt: now,
              })
              .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
          ])
          continue
        }

        const encKey = await encryptType2(dopplerKey, orgKey)
        const encVal = await encryptType2(dopplerValue, orgKey)
        const encNote = await encryptType2(noteText, orgKey)
        const cHash = await ciphertextHash(encKey, encVal, encNote)
        groups.push([
          ...versionStatements(db, secret, encVal, editorMemberUuid, now),
          db
            .update(schema.smSecrets)
            .set({ key: encKey, value: encVal, note: encNote, updatedAt: now })
            .where(eq(schema.smSecrets.uuid, secret.uuid)),
          db
            .update(schema.smDopplerSyncItems)
            .set({
              lastDopplerValueHash: nextValHash,
              lastSyncedCiphertextHash: cHash,
              lastSyncedRevisionAt: now,
              status: 'synced',
              conflictReason: null,
              conflictDetectedAt: null,
              pendingDopplerValueHash: null,
              lastSyncedAt: now,
              updatedAt: now,
            })
            .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
          syncEventStatement(
            db,
            config.organizationUuid,
            EventType.SecretEdited,
            secret.uuid,
            actingUserUuid,
            now,
          ),
        ])
        overwrittenCount++
        secretsChanged = true
        continue
      }

      // Case 4: Clean (not locally edited). Check if Doppler changed.
      if (!upstreamChanged) {
        unchangedCount++
        if (item.status !== 'synced' || item.conflictReason !== null) {
          groups.push([
            db
              .update(schema.smDopplerSyncItems)
              .set({
                status: 'synced',
                conflictReason: null,
                conflictDetectedAt: null,
                pendingDopplerValueHash: null,
                lastSyncedAt: now,
                updatedAt: now,
              })
              .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
          ])
        }
        continue
      }

      // Upstream changed and no local edits: safe one-way update with version history.
      const encKey = await encryptType2(dopplerKey, orgKey)
      const encVal = await encryptType2(dopplerValue, orgKey)
      const encNote = await encryptType2(noteText, orgKey)
      const cHash = await ciphertextHash(encKey, encVal, encNote)
      groups.push([
        ...versionStatements(db, secret, encVal, editorMemberUuid, now),
        db
          .update(schema.smSecrets)
          .set({ key: encKey, value: encVal, note: encNote, updatedAt: now })
          .where(eq(schema.smSecrets.uuid, secret.uuid)),
        db
          .update(schema.smDopplerSyncItems)
          .set({
            lastDopplerValueHash: nextValHash,
            lastSyncedCiphertextHash: cHash,
            lastSyncedRevisionAt: now,
            status: 'synced',
            conflictReason: null,
            conflictDetectedAt: null,
            pendingDopplerValueHash: null,
            lastSyncedAt: now,
            updatedAt: now,
          })
          .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
        syncEventStatement(
          db,
          config.organizationUuid,
          EventType.SecretEdited,
          secret.uuid,
          actingUserUuid,
          now,
        ),
      ])
      updatedCount++
      secretsChanged = true
    }

    // Track keys that were previously synced but are no longer present in Doppler (never auto-delete).
    const removedUpstream: string[] = []
    for (const item of existingItems) {
      if (seenKeys.has(item.dopplerKey)) continue
      removedUpstream.push(item.dopplerKey)
      if (item.status !== 'removed_upstream') {
        groups.push([
          db
            .update(schema.smDopplerSyncItems)
            .set({
              status: 'removed_upstream',
              conflictReason: null,
              conflictDetectedAt: null,
              pendingDopplerValueHash: null,
              updatedAt: now,
            })
            .where(eq(schema.smDopplerSyncItems.uuid, item.uuid)),
        ])
      }
    }
    removedUpstream.sort()

    const finishedAt = options.now ?? Date.now()
    const status = conflicts.length > 0 ? 'succeeded_with_conflicts' : 'succeeded'
    const runRow: DopplerSyncRunRow = {
      uuid: runUuid,
      syncConfigUuid: config.uuid,
      organizationUuid: config.organizationUuid,
      trigger: options.trigger,
      triggeredByUserUuid: actingUserUuid,
      status,
      createdCount,
      updatedCount,
      unchangedCount,
      overwrittenCount,
      conflictCount: conflicts.length,
      removedUpstreamCount: removedUpstream.length,
      conflictsJson: JSON.stringify(conflicts),
      removedUpstreamJson: JSON.stringify(removedUpstream),
      error: null,
      startedAt,
      finishedAt,
    }

    const nextSyncAt =
      options.trigger === 'scheduled'
        ? nextScheduledSync(config.enabled, config.scheduleCron, finishedAt)
        : config.nextSyncAt

    const resealed = opened.stale
      ? await sealDopplerSecrets(env, config.uuid, {
          serviceToken: opened.serviceToken,
          organizationKey: opened.organizationKey,
        })
      : undefined

    const tail: unknown[] = [
      ...(secretsChanged ? [bumpSecretsRevision(db, config.organizationUuid, now)] : []),
      db.insert(schema.smDopplerSyncRuns).values(runRow),
      pruneRunsStatement(db, config.uuid),
      db
        .update(schema.smDopplerSyncConfigs)
        .set({
          ...(resealed ? { sealedSecrets: resealed } : {}),
          lastSyncAt: finishedAt,
          lastSyncStatus: status,
          lastSyncError: null,
          lastConflictCount: conflicts.length,
          failureCount: 0,
          nextSyncAt,
          leaseUntil: 0,
          updatedAt: finishedAt,
        })
        .where(eq(schema.smDopplerSyncConfigs.uuid, config.uuid)),
    ]

    await executeGroups(db, groups, tail)
    leaseReleased = true
    return runJson(runRow)
  } catch (err) {
    const finishedAt = options.now ?? Date.now()
    const message = sanitizeError(err)
    const failures = config.failureCount + 1
    const scheduledNext =
      options.trigger === 'scheduled'
        ? nextScheduledSync(config.enabled, config.scheduleCron, finishedAt)
        : config.nextSyncAt
    const backoffNext =
      options.trigger === 'scheduled' && scheduledNext !== null
        ? Math.max(scheduledNext, finishedAt + dopplerBackoffMs(failures))
        : scheduledNext

    const failedRun: DopplerSyncRunRow = {
      uuid: runUuid,
      syncConfigUuid: config.uuid,
      organizationUuid: config.organizationUuid,
      trigger: options.trigger,
      triggeredByUserUuid: actingUserUuid,
      status: 'failed',
      createdCount: 0,
      updatedCount: 0,
      unchangedCount: 0,
      overwrittenCount: 0,
      conflictCount: 0,
      removedUpstreamCount: 0,
      conflictsJson: '[]',
      removedUpstreamJson: '[]',
      error: message,
      startedAt,
      finishedAt,
    }

    await runBatch(db, [
      db.insert(schema.smDopplerSyncRuns).values(failedRun),
      pruneRunsStatement(db, config.uuid),
      db
        .update(schema.smDopplerSyncConfigs)
        .set({
          lastSyncAt: finishedAt,
          lastSyncStatus: 'failed',
          lastSyncError: message,
          failureCount: failures,
          nextSyncAt: backoffNext,
          leaseUntil: 0,
          updatedAt: finishedAt,
        })
        .where(eq(schema.smDopplerSyncConfigs.uuid, config.uuid)),
    ])
    leaseReleased = true
    log(
      'warn',
      'doppler_sync.run_failed',
      {
        config: config.uuid,
        organization: config.organizationUuid,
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
        .set({ leaseUntil: 0 })
        .where(eq(schema.smDopplerSyncConfigs.uuid, config.uuid))
        .catch(() => {})
    }
  }
}

/** Cron entry: runs every enabled, due Doppler sync pair within the per-invocation budget. */
export async function sweepDopplerSyncs(
  env: Bindings,
  options: { fetcher?: DopplerFetcher; now?: number } = {},
): Promise<number> {
  const now = options.now ?? Date.now()
  const deadline = Date.now() + SWEEP_BUDGET_MS
  const db = createDb(env.DB)
  const due = await db
    .select()
    .from(schema.smDopplerSyncConfigs)
    .where(
      and(
        eq(schema.smDopplerSyncConfigs.enabled, true),
        sql`${schema.smDopplerSyncConfigs.nextSyncAt} is not null and ${schema.smDopplerSyncConfigs.nextSyncAt} <= ${now}`,
        lte(schema.smDopplerSyncConfigs.leaseUntil, now),
      ),
    )
    .orderBy(schema.smDopplerSyncConfigs.nextSyncAt)
    .limit(MAX_CONFIGS_PER_SWEEP)

  let ran = 0
  const queue = [...due]
  const worker = async () => {
    for (let row = queue.shift(); row; row = queue.shift()) {
      if (Date.now() >= deadline) return
      try {
        await syncDopplerConfig(env, row, {
          trigger: 'scheduled',
          fetcher: options.fetcher,
          now,
        })
        ran++
      } catch (err) {
        if (err instanceof DopplerSyncBusyError) continue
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
