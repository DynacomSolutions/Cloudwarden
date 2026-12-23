import type { Context } from 'hono'
import type { z } from 'zod'
import type { Env } from './env'
import { ApiError } from './errors'

const lowerFirst = (k: string) => k.charAt(0).toLowerCase() + k.slice(1)

/** Lowercases the first letter of keys (clients vary between camelCase and PascalCase). */
export function normalizeKeys(value: unknown, depth = 2): unknown {
  if (Array.isArray(value)) return value.map((v) => normalizeKeys(v, depth))
  if (value && typeof value === 'object' && depth > 0) {
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [lowerFirst(k), normalizeKeys(v, depth - 1)]),
    )
  }
  return value
}

/** Default maximum size for JSON request bodies (1 MiB). */
export const DEFAULT_MAX_JSON_BYTES = 1024 * 1024

/** Minimum PBKDF2 iterations for new accounts and KDF changes (OWASP / Bitwarden floor). */
export const MIN_PBKDF2_ITERATIONS = 600_000
/** Lower PBKDF2 bound kept only for existing legacy accounts. */
export const LEGACY_MIN_PBKDF2_ITERATIONS = 5000

const measuredBodyBytes = new WeakMap<Request, number>()

/**
 * Refuses a body over `max` bytes before it is read: by Content-Length, and for bodies without
 * one by counting a copy of the stream, which stops at the cap. Hono keeps the body for later
 * reads, and repeated checks on the same request reuse the measured byte count.
 */
export async function assertBodyWithin(
  c: Context<Env>,
  max: number,
  tooBig: () => Error = () => new ApiError(400, 'You cannot import this much data at once.'),
) {
  const declared = c.req.header('Content-Length')
  if (declared != null) {
    const trimmed = declared.trim()
    if (/^\d+$/.test(trimmed)) {
      if (Number(trimmed) > max) throw tooBig()
      return
    }
  }
  if (!c.req.raw.body) return
  const cached = measuredBodyBytes.get(c.req.raw)
  if (cached !== undefined) {
    if (cached > max) throw tooBig()
    return
  }
  if (c.req.raw.bodyUsed) return
  const reader = c.req.raw.clone().body?.getReader()
  let seen = 0
  while (reader) {
    const { done, value } = await reader.read()
    if (done) break
    seen += value.byteLength
    if (seen > max) {
      await reader.cancel()
      throw tooBig()
    }
  }
  measuredBodyBytes.set(c.req.raw, seen)
}

export const bodyTooLarge = () => new ApiError(413, 'Request body is too large.')

/** Parses and validates a JSON body. Throws ApiError 400 with field errors or 413 if oversized. */
export async function parseBody<S extends z.ZodType>(
  c: Context<Env>,
  schema: S,
  maxBytes?: number,
): Promise<z.infer<S>> {
  if (maxBytes != null) {
    await assertBodyWithin(c, maxBytes)
  } else {
    await assertBodyWithin(c, DEFAULT_MAX_JSON_BYTES, bodyTooLarge)
  }
  const raw = await c.req.json().catch(() => null)
  const parsed = schema.safeParse(normalizeKeys(raw))
  if (!parsed.success) {
    const errors: Record<string, string[]> = {}
    for (const issue of parsed.error.issues) {
      const key = issue.path.join('.') || 'body'
      errors[key] = [...(errors[key] ?? []), issue.message]
    }
    throw new ApiError(400, 'The request is invalid.', errors)
  }
  return parsed.data
}

export interface KdfParams {
  kdf: number
  kdfIterations: number
  kdfMemory?: number | null
  kdfParallelism?: number | null
}

export interface StoredKdf {
  kdfType: number
  kdfIterations: number
  kdfMemory?: number | null
  kdfParallelism?: number | null
}

/** True when `k` matches an account's stored KDF settings. */
export function sameKdf(k: KdfParams, stored: StoredKdf): boolean {
  return (
    k.kdf === stored.kdfType &&
    k.kdfIterations === stored.kdfIterations &&
    (k.kdf !== 1 ||
      ((k.kdfMemory ?? null) === (stored.kdfMemory ?? null) &&
        (k.kdfParallelism ?? null) === (stored.kdfParallelism ?? null)))
  )
}

/** Returns an error message if the KDF settings are outside the accepted bounds. */
export function kdfProblem(
  k: KdfParams,
  opts?: { allowLegacy?: boolean; storedKdf?: StoredKdf },
): string | null {
  if (k.kdf === 0) {
    const legacy = opts?.allowLegacy || (opts?.storedKdf != null && sameKdf(k, opts.storedKdf))
    const min = legacy ? LEGACY_MIN_PBKDF2_ITERATIONS : MIN_PBKDF2_ITERATIONS
    if (k.kdfIterations < min || k.kdfIterations > 2_000_000) {
      return `KDF iterations must be between ${min} and 2000000.`
    }
    return null
  }
  if (k.kdf === 1) {
    if (k.kdfIterations < 2 || k.kdfIterations > 10)
      return 'KDF iterations must be between 2 and 10.'
    if (!k.kdfMemory || k.kdfMemory < 15 || k.kdfMemory > 1024) {
      return 'KDF memory must be between 15 and 1024 MB.'
    }
    if (!k.kdfParallelism || k.kdfParallelism < 1 || k.kdfParallelism > 16) {
      return 'KDF parallelism must be between 1 and 16.'
    }
    return null
  }
  return 'Unsupported KDF type.'
}
