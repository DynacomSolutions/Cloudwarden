// Encryption at rest for server-held secrets (TASKS #270): organisation API keys, SCIM keys and
// integration tokens. AES-256-GCM under a key derived with HKDF-SHA256 from `DATA_ENCRYPTION_KEY`
// (a Worker secret). Without it the key is derived from `JWT_SECRET` under a different label, so a
// deployment keeps working; setting `DATA_ENCRYPTION_KEY` later still opens old values because each
// value records which source sealed it.

import { fromB64u, toB64u, utf8 } from '../auth/crypto'
import { signingSecret, verificationSecrets } from '../auth/jwt'
import type { Bindings } from '../env'

const INFO = 'cloudwarden-sealed-v1'
type Source = 'd' | 'j'

export class MissingDataEncryptionKeyError extends Error {
  constructor() {
    super('DATA_ENCRYPTION_KEY must be configured (at least 32 characters).')
  }
}

/** Returns DATA_ENCRYPTION_KEY or throws when unset or shorter than 32 characters. */
export function assertDataEncryptionKey(env: Bindings): string {
  const dek = env.DATA_ENCRYPTION_KEY
  if (!dek || dek.length < 32) {
    throw new MissingDataEncryptionKeyError()
  }
  return dek
}

export interface SealOptions {
  /** Require DATA_ENCRYPTION_KEY and refuse to fall back to JWT_SECRET. */
  requireDek?: boolean
}

async function keyFor(env: Bindings, source: Source, jwtSecret?: string): Promise<CryptoKey> {
  const material =
    source === 'd' ? env.DATA_ENCRYPTION_KEY : `jwt-derived:${jwtSecret ?? signingSecret(env)}`
  if (!material || material.length < 32) {
    throw new MissingDataEncryptionKeyError()
  }
  const base = await crypto.subtle.importKey('raw', utf8(material), 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: utf8(INFO) },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

const currentSource = (env: Bindings): Source => (env.DATA_ENCRYPTION_KEY ? 'd' : 'j')

/** `v1.<source>.<iv>.<ciphertext>`; the purpose is bound as additional data. */
export async function seal(
  env: Bindings,
  purpose: string,
  plaintext: string,
  opts?: SealOptions,
): Promise<string> {
  if (opts?.requireDek) assertDataEncryptionKey(env)
  const source: Source = opts?.requireDek ? 'd' : currentSource(env)
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8(purpose) },
    await keyFor(env, source),
    utf8(plaintext),
  )
  return `v1.${source}.${toB64u(iv)}.${toB64u(new Uint8Array(ct))}`
}

/**
 * Opens a sealed value; throws when it was tampered with or sealed for another purpose. A value
 * sealed under the `JWT_SECRET` fallback also opens with `JWT_SECRET_PREVIOUS` (ADR 0003 rotation);
 * `stale` then tells the caller to seal it again under the current secret.
 * When `opts.requireDek` is set, only values sealed under `DATA_ENCRYPTION_KEY` are accepted.
 */
export async function unsealWithInfo(
  env: Bindings,
  purpose: string,
  sealed: string,
  opts?: SealOptions,
): Promise<{ value: string; stale: boolean }> {
  if (opts?.requireDek) assertDataEncryptionKey(env)
  const [v, source, ivPart, ctPart] = sealed.split('.')
  const iv = fromB64u(ivPart ?? '')
  const ct = fromB64u(ctPart ?? '')
  if (v !== 'v1' || (source !== 'd' && source !== 'j') || !iv || !ct) {
    throw new Error('Malformed sealed value')
  }
  if (opts?.requireDek && source !== 'd') {
    throw new Error('Sealed value must be encrypted under DATA_ENCRYPTION_KEY')
  }
  const secrets = source === 'j' ? verificationSecrets(env) : [undefined]
  let lastError: unknown
  for (const [i, secret] of secrets.entries()) {
    try {
      const pt = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv, additionalData: utf8(purpose) },
        await keyFor(env, source, secret),
        ct,
      )
      return {
        value: new TextDecoder().decode(pt),
        stale: i > 0 || source !== currentSource(env),
      }
    } catch (err) {
      lastError = err
    }
  }
  throw lastError
}

export async function unseal(env: Bindings, purpose: string, sealed: string): Promise<string> {
  return (await unsealWithInfo(env, purpose, sealed)).value
}
