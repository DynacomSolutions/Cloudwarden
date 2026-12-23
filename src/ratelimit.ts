import type { Context, MiddlewareHandler } from 'hono'
import { rateLimit as d1Window } from './admin/security'
import { loadSsoRateLimit } from './admin/sso-rate-limit'
import type { Env } from './env'
import { errorBody } from './errors'

/**
 * Limit key for a client address: IPv4 unchanged, IPv6 reduced to its normalised /64 prefix
 * (an attacker controls a whole /64, so per-address buckets are free to rotate). IPv4-mapped
 * IPv6 counts as IPv4. Unparseable input is returned unchanged.
 */
export function ipKey(ip: string): string {
  const raw = ip.trim().toLowerCase().split('%')[0] ?? ''
  if (!raw.includes(':')) return raw
  let text = raw
  const v4 = /(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text)
  if (v4) {
    const [a, b, c, d] = v4.slice(1).map(Number) as [number, number, number, number]
    if ([a, b, c, d].some((n) => n > 255)) return ip
    text = text.slice(0, v4.index) + `${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`
  }
  const halves = text.split('::')
  if (halves.length > 2) return ip
  const [head, tail] = halves.map((h) => (h ? h.split(':') : [])) as [
    string[],
    string[] | undefined,
  ]
  const missing = 8 - head.length - (tail?.length ?? 0)
  if (tail ? missing < 1 : missing !== 0) return ip
  const parts = [...head, ...(tail ? Array<string>(missing).fill('0') : []), ...(tail ?? [])]
  if (!parts.every((h) => /^[0-9a-f]{1,4}$/.test(h))) return ip
  const n = parts.map((h) => Number.parseInt(h, 16)) as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ]
  if (n.slice(0, 5).every((x) => x === 0) && n[5] === 0xffff) {
    return `${n[6] >> 8}.${n[6] & 255}.${n[7] >> 8}.${n[7] & 255}`
  }
  return `${n
    .slice(0, 4)
    .map((x) => x.toString(16))
    .join(':')}::/64`
}

/** The `CF-Connecting-IP` address as a limit key (see `ipKey`), or undefined when absent. */
export const clientKey = (c: Context<Env>): string | undefined => {
  const ip = c.req.header('CF-Connecting-IP')
  return ip === undefined ? undefined : ipKey(ip)
}

export type RateLimitBinding = 'LOGIN_LIMITER' | 'ICON_LIMITER'

/**
 * Per-client-address rate limit using a Workers Rate Limiting binding (`LOGIN_LIMITER` by default).
 * `scope` separates counters between routes. Falls back to a D1 fixed window when unbound and
 * `d1Fallback` is set.
 */
export const rateLimit =
  (
    scope: string,
    d1Fallback?: number,
    binding: RateLimitBinding = 'LOGIN_LIMITER',
  ): MiddlewareHandler<Env> =>
  async (c, next) => {
    const limiter = c.env[binding]
    const header = clientKey(c)
    // An admin set SSO limit replaces the binding (its limit is fixed): enforce it in D1.
    const custom = scope === 'sso' ? await loadSsoRateLimit(c.env) : null
    if (custom && header) {
      if (!(await d1Window(c.env.DB, `${scope}:${header}`, custom, 60_000, Date.now()))) {
        return tooManyRequests(c)
      }
      return next()
    }
    if (!limiter && d1Fallback && header) {
      // No limiter bound: fall back to the D1 fixed window (per address, 60 s).
      if (!(await d1Window(c.env.DB, `${scope}:${header}`, d1Fallback, 60_000, Date.now()))) {
        return tooManyRequests(c)
      }
    }
    if (limiter) {
      const { success } = await limiter.limit({ key: `${scope}:${header ?? 'unknown'}` })
      if (!success) {
        return c.json(errorBody('Too many requests. Try again later.'), 429, {
          'Retry-After': '60',
        })
      }
    }
    await next()
  }

/**
 * Counts one attempt against the limiter for `scope` and `subject` (for example a user id).
 * Returns true when the caller is over the limit. Without the binding it uses a D1 window.
 */
export async function overLimit(c: Context<Env>, scope: string, subject: string): Promise<boolean> {
  const limiter = c.env.LOGIN_LIMITER
  if (!limiter) {
    // Fail safe for second factor paths: count in D1 (20 per subject per minute).
    return !(await d1Window(c.env.DB, `${scope}:${subject}`, 20, 60_000, Date.now()))
  }
  const { success } = await limiter.limit({ key: `${scope}:${subject}` })
  return !success
}

export const tooManyRequests = (c: Context<Env>, retryAfterSeconds = 60) =>
  c.json(errorBody('Too many requests. Try again later.'), 429, {
    'Retry-After': String(Math.max(1, Math.ceil(retryAfterSeconds))),
  })

export const FAILURE_BUDGET = 10
export const FAILURE_WINDOW_MS = 15 * 60_000

/** Per-(IP + email) failed password attempts allowed before exponential backoff begins. */
export const LOGIN_PAIR_FREE_ATTEMPTS = 5
/** Initial exponential backoff duration (ms) applied once `LOGIN_PAIR_FREE_ATTEMPTS` is reached. */
export const LOGIN_BACKOFF_BASE_MS = 15_000
/** Maximum exponential backoff duration (ms) per (IP + email) pair. */
export const LOGIN_BACKOFF_MAX_MS = 15 * 60_000
/** Per-IP failed password attempts allowed across all emails within `FAILURE_WINDOW_MS`. */
export const LOGIN_IP_FAILURE_BUDGET = 20

export const loginPairKey = (ip: string, email: string) => `pwfail:pair:${ip}:${email}`
export const loginUntilKey = (ip: string, email: string) => `pwfail:until:${ip}:${email}`
export const loginIpKey = (ip: string) => `pwfail:ip:${ip}`

export type LoginThrottleResult =
  | { allowed: true; windowStart: number }
  | { allowed: false; retryAfterSeconds: number }

/**
 * Durable password-login failure throttling in D1:
 * 1. Per-(IP + email) failure counter with exponential backoff (15s, 30s, 60s, 120s, 240s, 480s,
 *    capped at 15m) after `LOGIN_PAIR_FREE_ATTEMPTS`, so a remote attacker cannot lock out a
 *    victim signing in from another IP.
 * 2. Per-IP failure budget (`LOGIN_IP_FAILURE_BUDGET` per 15m) bounding password spraying across
 *    many emails from one IP.
 *
 * Spends atomically before password verification so parallel attempts cannot overshoot, and keys
 * identically whether or not the account exists. Call `resetLoginThrottle` on password success.
 */
export async function spendLoginThrottle(
  db: D1Database,
  ip: string | undefined,
  email: string,
  now = Date.now(),
): Promise<LoginThrottleResult> {
  const windowStart = Math.floor(now / FAILURE_WINDOW_MS) * FAILURE_WINDOW_MS
  const pairIp = ip ?? 'unknown'
  const pairKey = loginPairKey(pairIp, email)
  const untilKey = loginUntilKey(pairIp, email)

  // Step 1: Atomically claim a per-(IP + email) attempt and schedule exponential backoff once the
  // free attempts are spent. Running all three statements in one D1 batch keeps the check and the
  // backoff write in a single transaction so parallel attempts cannot overshoot.
  const [pairRes, , untilRes] = await db.batch([
    db
      .prepare(
        `INSERT INTO admin_rate_limits (key, window_start, count)
         SELECT ?1, ?2, 1
         WHERE NOT EXISTS (
           SELECT 1 FROM admin_rate_limits WHERE key = ?3 AND count > ?4
         )
         ON CONFLICT (key, window_start) DO UPDATE SET count = count + 1
         RETURNING count`,
      )
      .bind(pairKey, windowStart, untilKey, now),
    db
      .prepare(
        `INSERT INTO admin_rate_limits (key, window_start, count)
         SELECT ?3, ?2, ?4 + CASE
           WHEN count = ?5 THEN ${LOGIN_BACKOFF_BASE_MS}
           WHEN count = ?5 + 1 THEN ${LOGIN_BACKOFF_BASE_MS * 2}
           WHEN count = ?5 + 2 THEN ${LOGIN_BACKOFF_BASE_MS * 4}
           WHEN count = ?5 + 3 THEN ${LOGIN_BACKOFF_BASE_MS * 8}
           WHEN count = ?5 + 4 THEN ${LOGIN_BACKOFF_BASE_MS * 16}
           WHEN count = ?5 + 5 THEN ${LOGIN_BACKOFF_BASE_MS * 32}
           ELSE ${LOGIN_BACKOFF_MAX_MS}
         END
         FROM admin_rate_limits
         WHERE key = ?1 AND window_start = ?2 AND count >= ?5
         ON CONFLICT (key, window_start) DO UPDATE SET count = excluded.count
         WHERE admin_rate_limits.count <= ?4`,
      )
      .bind(pairKey, windowStart, untilKey, now, LOGIN_PAIR_FREE_ATTEMPTS),
    db
      .prepare('SELECT MAX(count) AS blocked_until FROM admin_rate_limits WHERE key = ?1')
      .bind(untilKey),
  ])

  const pairCount = (pairRes?.results as { count: number }[] | undefined)?.[0]?.count
  if (pairCount === undefined) {
    const blockedUntil =
      (untilRes?.results as { blocked_until: number | null }[] | undefined)?.[0]?.blocked_until ??
      now + LOGIN_BACKOFF_BASE_MS
    const retryAfterSeconds = Math.max(1, Math.ceil((blockedUntil - now) / 1000))
    return { allowed: false, retryAfterSeconds }
  }

  // Step 2: Enforce the per-IP spray budget across all emails when client IP is present
  // (always set by Cloudflare in production via CF-Connecting-IP).
  let ipAllowed = true
  if (ip) {
    const ipRow = await db
      .prepare(
        `INSERT INTO admin_rate_limits (key, window_start, count) VALUES (?1, ?2, 1)
         ON CONFLICT (key, window_start) DO UPDATE SET count = count + 1
         WHERE count < ?3
         RETURNING count`,
      )
      .bind(loginIpKey(ip), windowStart, LOGIN_IP_FAILURE_BUDGET)
      .first<{ count: number }>()
    ipAllowed = ipRow !== null
  }

  if (Math.random() < 0.05) {
    await db
      .prepare('DELETE FROM admin_rate_limits WHERE window_start < ?1')
      .bind(now - 24 * 3600_000)
      .run()
  }

  if (!ipAllowed) {
    const retryAfterSeconds = Math.max(1, Math.ceil((windowStart + FAILURE_WINDOW_MS - now) / 1000))
    return { allowed: false, retryAfterSeconds }
  }

  return { allowed: true, windowStart }
}

/**
 * Resets the per-(IP + email) failure/backoff state after a successful password login and refunds
 * the single per-IP attempt spent for this request (without clearing prior failures from the IP).
 */
export async function resetLoginThrottle(
  db: D1Database,
  ip: string | undefined,
  email: string,
  windowStart: number,
): Promise<void> {
  const pairIp = ip ?? 'unknown'
  const stmts: D1PreparedStatement[] = [
    db
      .prepare('DELETE FROM admin_rate_limits WHERE key IN (?1, ?2)')
      .bind(loginPairKey(pairIp, email), loginUntilKey(pairIp, email)),
  ]
  if (ip) {
    stmts.push(
      db
        .prepare(
          'UPDATE admin_rate_limits SET count = MAX(0, count - 1) WHERE key = ?1 AND window_start = ?2',
        )
        .bind(loginIpKey(ip), windowStart),
    )
  }
  await db.batch(stmts)
}

/**
 * Durable failure budget in D1, independent of the location-local limiter binding. Spends one
 * attempt atomically before the check and returns true while the attempt is within `limit`, so
 * parallel attempts cannot overshoot. Call `resetBudget` on success. The lockout lasts to the end
 * of the fixed window. Key by a normalised identifier whether or not the account exists.
 */
export const spendBudget = (
  db: D1Database,
  key: string,
  limit = FAILURE_BUDGET,
  windowMs = FAILURE_WINDOW_MS,
): Promise<boolean> => d1Window(db, key, limit, windowMs, Date.now())

/** Clears a failure budget after a success. */
export async function resetBudget(db: D1Database, key: string): Promise<void> {
  await db.prepare('DELETE FROM admin_rate_limits WHERE key = ?1').bind(key).run()
}
