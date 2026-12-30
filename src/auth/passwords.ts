import { env } from 'cloudflare:workers'
import type { PasswordKdf } from '../do/password-kdf'
import { fromB64u, pbkdf2Sha256, timingSafeEqual, toB64u } from './crypto'

/** Workers cap PBKDF2 at 100000 iterations. See docs/adr/0002-password-hashing.md. */
export const SERVER_PBKDF2_ITERATIONS = 100_000

export interface StoredPassword {
  passwordHash: string
  salt: string
  passwordIterations: number
}

function derive(input: string, salt: Uint8Array, iterations: number) {
  if (env.WORKERS_FREE !== 'true') return pbkdf2Sha256(input, salt, iterations)
  // One independent invocation per derivation. Never cache password material or a decision.
  // Fail closed on RPC errors. Retrying on this Worker would exceed its own CPU limit.
  // cf/config infers only the untyped namespace for a same-Worker binding.
  const ns = env.PASSWORD_KDF as DurableObjectNamespace<PasswordKdf>
  return ns.get(ns.newUniqueId()).derive(input, salt, iterations)
}

/** Re-hashes the client-supplied masterPasswordHash for storage. */
export async function hashMasterPassword(masterPasswordHash: string): Promise<StoredPassword> {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const hash = await derive(masterPasswordHash, salt, SERVER_PBKDF2_ITERATIONS)
  return {
    passwordHash: toB64u(hash),
    salt: toB64u(salt),
    passwordIterations: SERVER_PBKDF2_ITERATIONS,
  }
}

// Constants (no global-scope randomness on Workers). Used so unknown accounts cost the same as known ones (no timing oracle).
const DUMMY_SALT = new Uint8Array(16).fill(0x5a)
const DUMMY_HASH = new Uint8Array(32).fill(0xa5)

/** Constant-time verification. Pass null for an unknown account; it always returns false. */
export async function verifyMasterPassword(
  input: StoredPassword | null,
  masterPasswordHash: string,
): Promise<boolean> {
  // Accounts without a master password (SSO, TASKS #283) never match; do the same work anyway.
  const stored = input && input.passwordHash !== '' ? input : null
  const salt = (stored && fromB64u(stored.salt)) || DUMMY_SALT
  const expected = (stored && fromB64u(stored.passwordHash)) || DUMMY_HASH
  const derived = await derive(
    masterPasswordHash,
    salt,
    stored?.passwordIterations ?? SERVER_PBKDF2_ITERATIONS,
  )
  return timingSafeEqual(derived, expected) && stored !== null
}
