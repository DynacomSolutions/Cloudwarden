// Secrets Manager access token verification and Type 2 EncString decryption (mo-5pc8yw).
// Uses standard Bitwarden Secrets Manager access tokens (`0.<tokenId>.<clientSecret>:<seed>`) so
// outbound sync obeys per-machine-account access policies, instant token revocation, and never
// requires storing an organisation key outside the opt-in sync target's sealed credentials.
import { and, eq, isNull } from 'drizzle-orm'
import { safeEqualStrings, sha256B64u, timingSafeEqual, utf8 } from '../auth/crypto'
import type { Db } from '../db'
import { schema } from '../db'
import { loadContext, secretAccess } from '../sm/access'
import { isUuid } from '../sm/auth'
import { projectsOfSecrets } from '../sm/data'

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

/**
 * Loads and decrypts all non-deleted Secrets Manager secrets readable by `session`'s machine
 * account inside `organizationUuid`, honouring Secrets Manager access policies.
 */
export async function loadReadableSmSecrets(
  db: Db,
  organizationUuid: string,
  session: VerifiedSmSession,
): Promise<DecryptedSmSecret[]> {
  const smCtx = await loadContext(
    db,
    {
      kind: 'machine',
      serviceAccountUuid: session.serviceAccountUuid,
      organizationUuid,
      accessTokenUuid: session.accessTokenUuid,
    },
    organizationUuid,
  )

  const rows = await db
    .select()
    .from(schema.smSecrets)
    .where(
      and(
        eq(schema.smSecrets.organizationUuid, organizationUuid),
        isNull(schema.smSecrets.deletedAt),
      ),
    )

  if (rows.length === 0) return []
  const projectMap = await projectsOfSecrets(
    db,
    rows.map((r) => r.uuid),
  )

  const out: DecryptedSmSecret[] = []
  for (const row of rows) {
    const projectUuids = (projectMap.get(row.uuid) ?? []).map((p) => p.id)
    if (!secretAccess(smCtx, row.uuid, projectUuids).read) continue
    const [key, value] = await Promise.all([
      decryptEncStringType2(row.key, session.orgKey),
      decryptEncStringType2(row.value, session.orgKey),
    ])
    out.push({ uuid: row.uuid, key, value, projectUuids })
  }
  return out
}
