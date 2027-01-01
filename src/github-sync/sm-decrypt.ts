// Secrets Manager access token verification and Type 2 EncString decryption (mo-5pc8yw).
// Trust boundary: storing the full machine access token (including its 16-byte decryption seed)
// allows Cloudwarden to unwrap `sm_access_tokens.encrypted_payload` and recover the organisation
// symmetric key. This feature uses server-side decryption, not zero-knowledge storage.
// Per-machine-account access policies (`sm_access_policies`) and token revocation or expiry are
// enforced on every run; operators should use a dedicated, expiring machine access token scoped
// only to the required projects or secrets.
import { and, eq, inArray, isNull } from 'drizzle-orm'
import { safeEqualStrings, sha256B64u, timingSafeEqual, utf8 } from '../auth/crypto'
import type { Db } from '../db'
import { schema } from '../db'
import { loadContext, namespacesForProjects, secretAccess } from '../sm/access'
import { isUuid } from '../sm/auth'
import { inChunks, projectsOfSecrets } from '../sm/data'
import {
  evaluateBoundProjectListAccess,
  evaluateProxyOnlyAccess,
  type NamespaceRow,
} from '../sm/project-namespace'
import type { SyncMapping } from './validation'

const DUMMY_HASH = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'

export class SmDecryptError extends Error {}

export interface ParsedSmAccessToken {
  tokenUuid: string
  clientSecret: string
  seed: Uint8Array
}

function decodeBase64Strict(s: string): Uint8Array | null {
  if (!s || !/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) return null
  try {
    const bin = atob(s)
    return Uint8Array.from(bin, (ch) => ch.charCodeAt(0))
  } catch {
    return null
  }
}

/** Parses `0.<tokenUuid>.<clientSecret>:<seedBase64>` into its validated parts. */
export function parseSmAccessToken(raw: string): ParsedSmAccessToken {
  const colon = raw.indexOf(':')
  if (colon === -1 || raw.indexOf(':', colon + 1) !== -1) {
    throw new SmDecryptError('Secrets Manager access token is malformed.')
  }
  const head = raw.slice(0, colon)
  const seedB64 = raw.slice(colon + 1)
  const parts = head.split('.')
  if (parts.length !== 3 || parts[0] !== '0' || !parts[1] || !parts[2]) {
    throw new SmDecryptError('Secrets Manager access token is malformed.')
  }
  const tokenUuid = parts[1].toLowerCase()
  const clientSecret = parts[2]
  if (!isUuid(tokenUuid)) {
    throw new SmDecryptError('Secrets Manager access token id is invalid.')
  }
  const seed = decodeBase64Strict(seedB64)
  if (!seed) {
    throw new SmDecryptError('Secrets Manager access token key must be 16 bytes.')
  }
  if (seed.length !== 16) {
    throw new SmDecryptError('Secrets Manager access token key must be 16 bytes.')
  }
  return { tokenUuid, clientSecret, seed }
}

/** Derives the 64-byte token key from a 16-byte seed: HMAC-SHA256 then HKDF-Expand (RFC 5869). */
export async function deriveSmTokenKey(seed: Uint8Array): Promise<Uint8Array> {
  if (seed.length !== 16) throw new SmDecryptError('Access token seed must be 16 bytes.')
  const hmacKey = await crypto.subtle.importKey(
    'raw',
    utf8('bitwarden-accesstoken'),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const prk = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, seed))
  const prkKey = await crypto.subtle.importKey(
    'raw',
    prk,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const info = utf8('sm-access-token')

  const t1Input = new Uint8Array(info.length + 1)
  t1Input.set(info, 0)
  t1Input[info.length] = 1
  const t1 = new Uint8Array(await crypto.subtle.sign('HMAC', prkKey, t1Input))

  const t2Input = new Uint8Array(t1.length + info.length + 1)
  t2Input.set(t1, 0)
  t2Input.set(info, t1.length)
  t2Input[t1.length + info.length] = 2
  const t2 = new Uint8Array(await crypto.subtle.sign('HMAC', prkKey, t2Input))

  const out = new Uint8Array(64)
  out.set(t1, 0)
  out.set(t2, 32)
  return out
}

/**
 * Decrypts a Bitwarden Type 2 EncString (`2.<iv>|<ct>|<mac>`) with a 64-byte symmetric key
 * (32-byte AES-256-CBC key + 32-byte HMAC-SHA256 MAC key). Verifies the MAC in constant time
 * before decrypting.
 */
export async function decryptEncStringType2(encString: string, key64: Uint8Array): Promise<string> {
  if (key64.length !== 64) throw new SmDecryptError('Symmetric key must be 64 bytes.')
  if (!encString.startsWith('2.')) {
    throw new SmDecryptError('Unsupported EncString type; expected type 2.')
  }
  const parts = encString.slice(2).split('|')
  if (parts.length !== 3) throw new SmDecryptError('Malformed EncString.')
  const iv = decodeBase64Strict(parts[0] ?? '')
  const ct = decodeBase64Strict(parts[1] ?? '')
  const mac = decodeBase64Strict(parts[2] ?? '')
  if (!iv || !ct || !mac || iv.length !== 16 || ct.length === 0 || mac.length !== 32) {
    throw new SmDecryptError('Malformed EncString fields.')
  }

  const macInput = new Uint8Array(iv.length + ct.length)
  macInput.set(iv, 0)
  macInput.set(ct, iv.length)
  const macKey = await crypto.subtle.importKey(
    'raw',
    key64.subarray(32, 64),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const expectedMac = new Uint8Array(await crypto.subtle.sign('HMAC', macKey, macInput))
  if (!timingSafeEqual(expectedMac, mac)) {
    throw new SmDecryptError('EncString MAC verification failed.')
  }

  const aesKey = await crypto.subtle.importKey(
    'raw',
    key64.subarray(0, 32),
    { name: 'AES-CBC' },
    false,
    ['decrypt'],
  )
  let plainBuf: ArrayBuffer
  try {
    plainBuf = await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, aesKey, ct)
  } catch {
    throw new SmDecryptError('EncString decryption failed.')
  }
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(plainBuf)
}

export interface VerifiedSmSession {
  serviceAccountUuid: string
  accessTokenUuid: string
  orgKey: Uint8Array
}

/**
 * Verifies a Secrets Manager access token against D1 for `organizationUuid`, checks revocation
 * and expiry, and decrypts the organisation symmetric key from `sm_access_tokens.encrypted_payload`.
 */
export async function verifySmAccessToken(
  db: Db,
  organizationUuid: string,
  rawAccessToken: string,
  now = Date.now(),
): Promise<VerifiedSmSession> {
  const parsed = parseSmAccessToken(rawAccessToken)
  const [row] = await db
    .select({ t: schema.smAccessTokens, sa: schema.smServiceAccounts })
    .from(schema.smAccessTokens)
    .innerJoin(
      schema.smServiceAccounts,
      eq(schema.smServiceAccounts.uuid, schema.smAccessTokens.serviceAccountUuid),
    )
    .where(eq(schema.smAccessTokens.uuid, parsed.tokenUuid))
    .limit(1)

  const secretHash = await sha256B64u(parsed.clientSecret)
  const hashMatches = safeEqualStrings(row?.t.clientSecretHash ?? DUMMY_HASH, secretHash)
  if (!row || !hashMatches || row.sa.organizationUuid !== organizationUuid) {
    throw new SmDecryptError('Secrets Manager access token is invalid or revoked.')
  }
  if (row.t.expiresAt !== null && row.t.expiresAt <= now) {
    throw new SmDecryptError('Secrets Manager access token has expired.')
  }

  const tokenKey = await deriveSmTokenKey(parsed.seed)
  let payloadText: string
  try {
    payloadText = await decryptEncStringType2(row.t.encryptedPayload, tokenKey)
  } catch {
    throw new SmDecryptError('Secrets Manager access token key could not decrypt its payload.')
  }
  let encryptionKeyB64: unknown
  try {
    encryptionKeyB64 = (JSON.parse(payloadText) as { encryptionKey?: unknown }).encryptionKey
  } catch {
    throw new SmDecryptError('Secrets Manager access token payload is malformed.')
  }
  if (typeof encryptionKeyB64 !== 'string') {
    throw new SmDecryptError('Secrets Manager access token payload lacks an encryption key.')
  }
  const orgKey = decodeBase64Strict(encryptionKeyB64)
  if (!orgKey) {
    throw new SmDecryptError('Organisation encryption key in access token payload is invalid.')
  }
  if (orgKey.length !== 64) {
    throw new SmDecryptError('Organisation encryption key in access token payload is invalid.')
  }

  return {
    serviceAccountUuid: row.sa.uuid,
    accessTokenUuid: row.t.uuid,
    orgKey,
  }
}

export interface DecryptedSmSecret {
  uuid: string
  key: string
  value: string
  projectUuids: string[]
}

export interface ResolvedMappingSecret {
  mapping: SyncMapping
  secret?: DecryptedSmSecret
  error?: string
  /** Namespaces bound to the resolved secret (used for `secret_sync` audit rows). */
  namespaces?: NamespaceRow[]
  /** Namespaces and reason code when access to a bound secret was denied. */
  denied?: {
    namespaces: NamespaceRow[]
    reasonCode: string
  }
}

interface ReadableSecretEntry {
  row: typeof schema.smSecrets.$inferSelect
  projectUuids: string[]
}

/**
 * Resolves and decrypts only the Secrets Manager entries needed by `mappings`, honouring
 * `sm_access_policies` for `session`'s machine account.
 *
 * - For `secretId` mappings, only the mapped secret rows are fetched (when no `sourceKey`
 *   mappings are present) and only their values are decrypted.
 * - For `sourceKey` mappings, keys are decrypted first and values are decrypted only for the
 *   unique matching secret.
 * - Decryption errors are isolated per secret so one malformed secret never aborts unrelated
 *   mappings.
 */
export async function resolveMappedSmSecrets(
  db: Db,
  organizationUuid: string,
  session: VerifiedSmSession,
  mappings: SyncMapping[],
  options: { namespaceLeaseId?: string } = {},
): Promise<ResolvedMappingSecret[]> {
  if (mappings.length === 0) return []

  const smCtx = await loadContext(
    db,
    {
      kind: 'machine',
      serviceAccountUuid: session.serviceAccountUuid,
      organizationUuid,
      accessTokenUuid: session.accessTokenUuid,
    },
    organizationUuid,
    options.namespaceLeaseId,
  )

  const hasSourceKeyMappings = mappings.some((m) => Boolean(m.sourceKey))
  const mappedSecretIds = [
    ...new Set(mappings.filter((m) => m.secretId).map((m) => m.secretId as string)),
  ]

  const rows =
    !hasSourceKeyMappings && mappedSecretIds.length > 0
      ? await inChunks(mappedSecretIds, (part) =>
          db
            .select()
            .from(schema.smSecrets)
            .where(
              and(
                eq(schema.smSecrets.organizationUuid, organizationUuid),
                isNull(schema.smSecrets.deletedAt),
                inArray(schema.smSecrets.uuid, part),
              ),
            ),
        )
      : await db
          .select()
          .from(schema.smSecrets)
          .where(
            and(
              eq(schema.smSecrets.organizationUuid, organizationUuid),
              isNull(schema.smSecrets.deletedAt),
            ),
          )
  const projectMap =
    rows.length > 0
      ? await projectsOfSecrets(
          db,
          rows.map((r) => r.uuid),
        )
      : new Map<string, { id: string }[]>()

  const readableEntries: ReadableSecretEntry[] = []
  const readableById = new Map<string, ReadableSecretEntry>()
  const unreadableById = new Map<string, ReadableSecretEntry>()
  const deniedEntries: Array<{
    entry: ReadableSecretEntry
    namespaces: NamespaceRow[]
    reasonCode: string
  }> = []

  const hasBaseReadGrant = (row: typeof schema.smSecrets.$inferSelect, projectUuids: string[]) => {
    if (smCtx.admin) return true
    if (smCtx.secrets.get(row.uuid)?.read) return true
    return projectUuids.some((p) => smCtx.projects.get(p)?.read)
  }

  for (const row of rows) {
    const projectUuids = (projectMap.get(row.uuid) ?? []).map((p) => p.id)
    const entry = { row, projectUuids }
    if (!secretAccess(smCtx, row.uuid, projectUuids, row.key, row.proxyOnly).read) {
      unreadableById.set(row.uuid, entry)
      const nsRows = namespacesForProjects(smCtx, projectUuids)
      if (nsRows.length > 0 && hasBaseReadGrant(row, projectUuids)) {
        const nsDecision = evaluateBoundProjectListAccess(
          smCtx,
          nsRows,
          smCtx.namespaceLease,
          'read',
        )
        const reasonCode = !nsDecision.allowed
          ? nsDecision.reasonCode
          : !evaluateProxyOnlyAccess(smCtx, undefined, nsRows, row.proxyOnly).allowed
            ? 'proxy_only_operation_required'
            : 'access_denied'
        deniedEntries.push({ entry, namespaces: nsRows, reasonCode })
      }
      continue
    }
    readableEntries.push(entry)
    readableById.set(row.uuid, entry)
  }

  const keyCache = new Map<string, { ok: true; key: string } | { ok: false }>()
  const valueCache = new Map<string, { ok: true; value: string } | { ok: false }>()

  const decryptKey = async (entry: ReadableSecretEntry): Promise<string | null> => {
    const cached = keyCache.get(entry.row.uuid)
    if (cached) return cached.ok ? cached.key : null
    try {
      const key = await decryptEncStringType2(entry.row.key, session.orgKey)
      keyCache.set(entry.row.uuid, { ok: true, key })
      return key
    } catch {
      keyCache.set(entry.row.uuid, { ok: false })
      return null
    }
  }

  const decryptValue = async (entry: ReadableSecretEntry): Promise<string | null> => {
    const cached = valueCache.get(entry.row.uuid)
    if (cached) return cached.ok ? cached.value : null
    try {
      const value = await decryptEncStringType2(entry.row.value, session.orgKey)
      valueCache.set(entry.row.uuid, { ok: true, value })
      return value
    } catch {
      valueCache.set(entry.row.uuid, { ok: false })
      return null
    }
  }

  const out: ResolvedMappingSecret[] = []
  for (const mapping of mappings) {
    if (mapping.secretId) {
      const entry = readableById.get(mapping.secretId)
      if (!entry) {
        const deniedEntry = unreadableById.get(mapping.secretId)
        if (deniedEntry) {
          const nsRows = namespacesForProjects(smCtx, deniedEntry.projectUuids)
          if (nsRows.length > 0) {
            const nsDecision = evaluateBoundProjectListAccess(
              smCtx,
              nsRows,
              smCtx.namespaceLease,
              'read',
            )
            const reasonCode = !nsDecision.allowed
              ? nsDecision.reasonCode
              : !evaluateProxyOnlyAccess(smCtx, undefined, nsRows, deniedEntry.row.proxyOnly)
                    .allowed
                ? 'proxy_only_operation_required'
                : 'access_denied'
            out.push({
              mapping,
              error: 'Secrets Manager secret not found or not readable.',
              denied: { namespaces: nsRows, reasonCode },
            })
            continue
          }
        }
        out.push({ mapping, error: 'Secrets Manager secret not found or not readable.' })
        continue
      }
      const nsRows = namespacesForProjects(smCtx, entry.projectUuids)
      const key = await decryptKey(entry)
      if (key === null) {
        // Fail closed: an undecryptable key cannot be verified against the proxy_only suffix rule.
        out.push({
          mapping,
          error: 'Secrets Manager secret key could not be decrypted.',
          ...(nsRows.length > 0
            ? { denied: { namespaces: nsRows, reasonCode: 'key_decrypt_failed' } }
            : {}),
        })
        continue
      }
      const proxyDecision = evaluateProxyOnlyAccess(smCtx, key, nsRows, entry.row.proxyOnly)
      if (!proxyDecision.allowed) {
        out.push({
          mapping,
          error: 'Secrets Manager secret not found or not readable.',
          ...(nsRows.length > 0
            ? { denied: { namespaces: nsRows, reasonCode: proxyDecision.reasonCode } }
            : {}),
        })
        continue
      }
      const value = await decryptValue(entry)
      if (value === null) {
        out.push({ mapping, error: 'Secrets Manager secret could not be decrypted.' })
        continue
      }
      out.push({
        mapping,
        secret: {
          uuid: entry.row.uuid,
          key: '',
          value,
          projectUuids: entry.projectUuids,
        },
        ...(nsRows.length > 0 ? { namespaces: nsRows } : {}),
      })
      continue
    }

    const matches: ReadableSecretEntry[] = []
    for (const entry of readableEntries) {
      if (mapping.projectId && !entry.projectUuids.includes(mapping.projectId)) continue
      const key = await decryptKey(entry)
      if (key === mapping.sourceKey) {
        matches.push(entry)
      }
    }

    if (matches.length === 0) {
      let matchedDenied: (typeof deniedEntries)[number] | null = null
      let undecryptableDenied: (typeof deniedEntries)[number] | null = null
      for (const denied of deniedEntries) {
        if (mapping.projectId && !denied.entry.projectUuids.includes(mapping.projectId)) continue
        const key = await decryptKey(denied.entry)
        if (key === null) {
          if (!undecryptableDenied) undecryptableDenied = denied
          continue
        }
        if (key === mapping.sourceKey) {
          matchedDenied = denied
          break
        }
      }
      if (matchedDenied) {
        out.push({
          mapping,
          error: 'Secrets Manager key not found or not readable.',
          denied: { namespaces: matchedDenied.namespaces, reasonCode: matchedDenied.reasonCode },
        })
        continue
      }
      if (undecryptableDenied) {
        out.push({
          mapping,
          error: 'Secrets Manager key not found or not readable.',
          denied: {
            namespaces: undecryptableDenied.namespaces,
            reasonCode: 'key_decrypt_failed',
          },
        })
        continue
      }
      out.push({ mapping, error: 'Secrets Manager key not found or not readable.' })
      continue
    }
    if (matches.length > 1) {
      out.push({
        mapping,
        error: 'Multiple Secrets Manager secrets match this key; specify projectId or secretId.',
      })
      continue
    }

    const match = matches[0] as ReadableSecretEntry
    const matchNsRows = namespacesForProjects(smCtx, match.projectUuids)
    const matchProxyDecision = evaluateProxyOnlyAccess(
      smCtx,
      mapping.sourceKey,
      matchNsRows,
      match.row.proxyOnly,
    )
    if (!matchProxyDecision.allowed) {
      out.push({
        mapping,
        error: 'Secrets Manager key not found or not readable.',
        ...(matchNsRows.length > 0
          ? { denied: { namespaces: matchNsRows, reasonCode: matchProxyDecision.reasonCode } }
          : {}),
      })
      continue
    }
    const value = await decryptValue(match)
    if (value === null) {
      out.push({ mapping, error: 'Secrets Manager secret could not be decrypted.' })
      continue
    }
    out.push({
      mapping,
      secret: {
        uuid: match.row.uuid,
        key: mapping.sourceKey ?? '',
        value,
        projectUuids: match.projectUuids,
      },
      ...(matchNsRows.length > 0 ? { namespaces: matchNsRows } : {}),
    })
  }

  return out
}
