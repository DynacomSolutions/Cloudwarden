import { SELF } from 'cloudflare:test'
import { env } from 'cloudflare:workers'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  FAILURE_WINDOW_MS,
  LOGIN_BACKOFF_BASE_MS,
  LOGIN_IP_FAILURE_BUDGET,
  LOGIN_PAIR_FREE_ATTEMPTS,
} from '../src/ratelimit'
import { BASE, registerUser } from './helpers'

const PW = 'client-derived-hash'
const ATTACKER_IP = '203.0.113.10'
const VICTIM_IP = '198.51.100.20'

const loginFromIp = (
  ip: string,
  email: string,
  password = PW,
  extra: Record<string, string> = {},
) =>
  SELF.fetch(`${BASE}/identity/connect/token`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'CF-Connecting-IP': ip,
    },
    body: new URLSearchParams({
      grant_type: 'password',
      username: email,
      password,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '9',
      deviceName: 'chrome',
      deviceIdentifier: 'device-1',
      ...extra,
    }).toString(),
  })

beforeEach(async () => {
  await env.DB.prepare(
    "DELETE FROM admin_rate_limits WHERE key LIKE 'pwfail:%' OR key LIKE 'token:%'",
  ).run()
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.setSystemTime(Math.floor(Date.now() / FAILURE_WINDOW_MS) * FAILURE_WINDOW_MS + 60_000)
})

afterEach(() => vi.useRealTimers())

describe('F-29: per-(IP + email) exponential backoff and per-IP login rate limit', () => {
  it('throttles attacker (IP + email) with exponential backoff while victim on another IP still logs in', async () => {
    const email = 'victim@example.com'
    await registerUser(email)

    // Attacker exhausts free attempts for victim@example.com from ATTACKER_IP.
    for (let i = 0; i < LOGIN_PAIR_FREE_ATTEMPTS; i++) {
      const res = await loginFromIp(ATTACKER_IP, email, 'wrong-password')
      expect(res.status).toBe(400)
    }

    // Immediate next attempt from ATTACKER_IP gets 429 with initial backoff Retry-After (15s).
    const first429 = await loginFromIp(ATTACKER_IP, email, 'wrong-password')
    expect(first429.status).toBe(429)
    expect(Number(first429.headers.get('Retry-After'))).toBe(LOGIN_BACKOFF_BASE_MS / 1000)

    // Victim on VICTIM_IP can still log in with the correct password (200, never locked out).
    const victimRes = await loginFromIp(VICTIM_IP, email, PW)
    expect(victimRes.status).toBe(200)

    // Advance past first backoff (15s): attacker gets 1 attempt, fails, backoff doubles to 30s.
    vi.setSystemTime(Date.now() + LOGIN_BACKOFF_BASE_MS)
    const afterFirstBackoff = await loginFromIp(ATTACKER_IP, email, 'wrong-password')
    expect(afterFirstBackoff.status).toBe(400)

    const second429 = await loginFromIp(ATTACKER_IP, email, 'wrong-password')
    expect(second429.status).toBe(429)
    expect(Number(second429.headers.get('Retry-After'))).toBe((LOGIN_BACKOFF_BASE_MS * 2) / 1000)

    // Advance past second backoff (30s): attacker fails again, backoff doubles to 60s.
    vi.setSystemTime(Date.now() + LOGIN_BACKOFF_BASE_MS * 2)
    const afterSecondBackoff = await loginFromIp(ATTACKER_IP, email, 'wrong-password')
    expect(afterSecondBackoff.status).toBe(400)

    const third429 = await loginFromIp(ATTACKER_IP, email, 'wrong-password')
    expect(third429.status).toBe(429)
    expect(Number(third429.headers.get('Retry-After'))).toBe((LOGIN_BACKOFF_BASE_MS * 4) / 1000)

    // Victim on VICTIM_IP is still completely unaffected.
    expect((await loginFromIp(VICTIM_IP, email, PW)).status).toBe(200)
  })

  it('bounds password spraying across multiple emails from one IP with per-IP 429', async () => {
    // Spray LOGIN_IP_FAILURE_BUDGET distinct emails from ATTACKER_IP.
    for (let i = 0; i < LOGIN_IP_FAILURE_BUDGET; i++) {
      const res = await loginFromIp(ATTACKER_IP, `spray-${i}@example.com`, 'wrong-password')
      expect(res.status).toBe(400)
    }

    // Next distinct email from ATTACKER_IP hits the per-IP failure budget and gets 429.
    const blocked = await loginFromIp(ATTACKER_IP, 'spray-over@example.com', 'wrong-password')
    expect(blocked.status).toBe(429)
    const retryAfter = Number(blocked.headers.get('Retry-After'))
    expect(retryAfter).toBeGreaterThan(0)
    expect(retryAfter).toBeLessThanOrEqual(FAILURE_WINDOW_MS / 1000)

    // A legitimate user on VICTIM_IP is unaffected by ATTACKER_IP hitting its spray limit.
    await registerUser('spray-victim@example.com')
    expect((await loginFromIp(VICTIM_IP, 'spray-victim@example.com', PW)).status).toBe(200)
  })

  it('resets per-(IP + email) backoff state after a successful login', async () => {
    const email = 'reset-backoff@example.com'
    await registerUser(email)

    // Exhaust free attempts to enter the first backoff window.
    for (let i = 0; i < LOGIN_PAIR_FREE_ATTEMPTS; i++) {
      expect((await loginFromIp(VICTIM_IP, email, 'wrong-password')).status).toBe(400)
    }
    expect((await loginFromIp(VICTIM_IP, email, PW)).status).toBe(429)

    // Wait for backoff to expire, then succeed with the right password.
    vi.setSystemTime(Date.now() + LOGIN_BACKOFF_BASE_MS)
    expect((await loginFromIp(VICTIM_IP, email, PW)).status).toBe(200)

    // Backoff state is reset: the full set of free attempts is available again before 429.
    for (let i = 0; i < LOGIN_PAIR_FREE_ATTEMPTS; i++) {
      expect((await loginFromIp(VICTIM_IP, email, 'wrong-password')).status).toBe(400)
    }
    const afterReset429 = await loginFromIp(VICTIM_IP, email, 'wrong-password')
    expect(afterReset429.status).toBe(429)
    expect(Number(afterReset429.headers.get('Retry-After'))).toBe(LOGIN_BACKOFF_BASE_MS / 1000)
  })

  it('applies identical rate-limit and backoff behaviour to non-existent emails (no enumeration oracle)', async () => {
    const existing = 'oracle-known@example.com'
    const missing = 'oracle-missing@example.com'
    await registerUser(existing)

    const runSequence = async (ip: string, email: string) => {
      const results: { status: number; retryAfter: string | null }[] = []
      for (let i = 0; i < LOGIN_PAIR_FREE_ATTEMPTS + 1; i++) {
        const res = await loginFromIp(ip, email, 'wrong-password')
        results.push({ status: res.status, retryAfter: res.headers.get('Retry-After') })
      }
      vi.setSystemTime(Date.now() + LOGIN_BACKOFF_BASE_MS)
      for (let i = 0; i < 2; i++) {
        const res = await loginFromIp(ip, email, 'wrong-password')
        results.push({ status: res.status, retryAfter: res.headers.get('Retry-After') })
      }
      return results
    }

    const start = Date.now()
    const knownSeq = await runSequence(ATTACKER_IP, existing)
    vi.setSystemTime(start)
    const missingSeq = await runSequence(VICTIM_IP, missing)

    expect(missingSeq).toEqual(knownSeq)
    expect(missingSeq[LOGIN_PAIR_FREE_ATTEMPTS]).toEqual({
      status: 429,
      retryAfter: String(LOGIN_BACKOFF_BASE_MS / 1000),
    })
    expect(missingSeq[LOGIN_PAIR_FREE_ATTEMPTS + 2]).toEqual({
      status: 429,
      retryAfter: String((LOGIN_BACKOFF_BASE_MS * 2) / 1000),
    })
  })
})
