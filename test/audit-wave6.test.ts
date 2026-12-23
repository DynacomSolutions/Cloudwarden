// Audit Wave 6 regression tests (mo-z98bad):
// - F-02: Multi-part backup restore FK ordering and per-part defer_foreign_keys pragma
// - F-13: SQL event_type filtering and time-budgeted integration delivery
// - F-14: Post-restore integration cursor reset and runtime self-healing
// - F-21: Shared minute-cron deadline, PAM priority, stale GH sync run cleanup and ordering
// - F-39: Include send_uuid (`sendId`) in delivered integration events
import { env } from 'cloudflare:workers'
import { eq } from 'drizzle-orm'
import { beforeAll, describe, expect, it } from 'vitest'
import {
  chunk,
  DEFER_FK_PRAGMA,
  insertStatement,
  orderTablesByFk,
  RESET_INTEGRATION_CURSORS_SQL,
} from '../scripts/restore-backup.mjs'
import { createDb, schema } from '../src/db'
import {
  LEASE_MS as GH_LEASE_MS,
  MIN_SYNC_BUDGET_MS as GH_MIN_SYNC_BUDGET_MS,
  sealTargetCredentials,
  sweepGithubActionsSync,
} from '../src/github-sync/engine'
import { deriveSmTokenKey } from '../src/github-sync/sm-decrypt'
import {
  backoffMs,
  DELIVERY_CRON,
  deliverIntegrations,
  MIN_DELIVERY_BUDGET_MS,
} from '../src/integrations/deliver'
import { LeaseStatus, RequestStatus } from '../src/pam/constants'
import { MINUTE_CRON_BUDGET_MS, runMinuteCron, scheduled } from '../src/scheduled'
import {
  MIN_SYNC_BUDGET_MS as DOPPLER_MIN_SYNC_BUDGET_MS,
  sealDopplerSecrets,
  sweepDopplerSyncs,
} from '../src/sm/doppler'
import { encryptType2 } from '../src/sm/encstring'
import { type Actor, actor, createOrg } from './org-helpers'

const PUBLIC_IP = [9, 9, 9, 9].join('.')
const publicDns = async () => [PUBLIC_IP]
const TEST_DEK = 'k'.repeat(40)

interface SentRequest {
  url: string
  init: RequestInit
}

function fakeFetch(onRequest?: (url: string, init?: RequestInit) => Response | Promise<Response>) {
  const sent: SentRequest[] = []
  const fetcher = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    sent.push({ url, init: init ?? {} })
    if (onRequest) return onRequest(url, init)
    return new Response('ok', { status: 200 })
  }
  return { sent, fetcher }
}

let owner: Actor
let orgId: string
const integrationsUrl = () => `/api/organizations/${orgId}/event-integrations`

beforeAll(async () => {
  owner = await actor('wave6-owner@example.com')
  orgId = (await createOrg(owner, 'Wave 6 Audit Org')).id
})

describe('F-02: multi-part backup restore FK ordering and per-part pragma', () => {
  it('orders parent tables before child tables and prepends defer_foreign_keys to every part', () => {
    const fkDeps = new Map<string, Set<string>>([
      ['users', new Set()],
      ['organizations', new Set()],
      ['ciphers', new Set(['users', 'organizations'])],
      ['attachments', new Set(['ciphers'])],
    ])
    // Deliberately alphabetical (child before parent).
    const tables = [
      { name: 'attachments', rows: 2, parts: [] },
      { name: 'ciphers', rows: 2, parts: [] },
      { name: 'organizations', rows: 1, parts: [] },
      { name: 'users', rows: 1, parts: [] },
    ]
    const ordered = orderTablesByFk(tables, fkDeps).map((t: { name: string }) => t.name)
    expect(ordered.indexOf('users')).toBeLessThan(ordered.indexOf('ciphers'))
    expect(ordered.indexOf('organizations')).toBeLessThan(ordered.indexOf('ciphers'))
    expect(ordered.indexOf('ciphers')).toBeLessThan(ordered.indexOf('attachments'))

    const now = Date.now()
    const statements = [
      DEFER_FK_PRAGMA,
      insertStatement('users', {
        uuid: 'u-f02',
        email: 'f02@example.com',
        name: 'F02',
        password_hash: 'h',
        salt: 's',
        password_iterations: 600000,
        akey: 'k',
        security_stamp: 'st',
        created_at: now,
        updated_at: now,
      }),
      insertStatement('ciphers', {
        uuid: 'c-f02',
        user_uuid: 'u-f02',
        organization_uuid: null,
        atype: 1,
        name: 'n',
        data: '{}',
        created_at: now,
        updated_at: now,
      }),
      insertStatement('attachments', {
        id: 'a-f02',
        cipher_uuid: 'c-f02',
        file_name: 'f',
        file_size: 10,
        akey: 'ak',
        r2_key: 'attachments/c-f02/a-f02',
        created_at: now,
      }),
    ]
    const parts = chunk(statements, 250)
    expect(parts.length).toBeGreaterThanOrEqual(3)
    for (const part of parts) {
      expect(part[0]).toBe(DEFER_FK_PRAGMA)
    }
  })
})

describe('F-13: SQL event_type filtering and time-budgeted delivery', () => {
  it('filters in SQL and delivers more than 5 matching webhook events in one run', async () => {
    const hook = await owner.json(integrationsUrl(), 'POST', {
      type: 'webhook',
      name: 'Wave6 Filter Hook',
      config: { url: 'https://f13-filter.example.com/hook' },
      eventTypes: [1402],
    })
    const now = Date.now()
    const db = createDb(env.DB)

    // Insert 15 non-matching events (type 1400) followed by 8 matching events (type 1402).
    const rows = [
      ...Array.from({ length: 15 }, (_, i) => ({
        uuid: crypto.randomUUID(),
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: now + i,
      })),
      ...Array.from({ length: 8 }, (_, i) => ({
        uuid: crypto.randomUUID(),
        eventType: 1402,
        organizationUuid: orgId,
        groupUuid: `grp-${i}`,
        eventDate: now + 100 + i,
      })),
    ]
    for (const r of rows) await db.insert(schema.events).values(r)

    const net = fakeFetch()
    const delivered = await deliverIntegrations(env, {
      resolve: publicDns,
      fetcher: net.fetcher,
      now: now + 500,
    })
    expect(delivered).toBe(8)
    const hookCalls = net.sent.filter((s) => s.url === 'https://f13-filter.example.com/hook')
    expect(hookCalls).toHaveLength(8)
    expect(hookCalls.map((s) => JSON.parse(String(s.init.body)).type)).toEqual(Array(8).fill(1402))
    await owner.call(`${integrationsUrl()}/${hook.id}`, 'DELETE')
  })

  it('stops delivering when the time budget is reached and resumes cleanly on the next run', async () => {
    const hook = await owner.json(integrationsUrl(), 'POST', {
      type: 'webhook',
      name: 'Wave6 Budget Hook',
      config: { url: 'https://f13-budget.example.com/hook' },
    })
    const baseTime = Date.now()
    const db = createDb(env.DB)
    const expectedIds: string[] = []
    for (let i = 0; i < 6; i++) {
      const id = crypto.randomUUID()
      expectedIds.push(id)
      await db.insert(schema.events).values({
        uuid: id,
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: baseTime + i,
      })
    }

    let currentMs = baseTime
    const deadline = baseTime + 3_500
    const firstNet = fakeFetch(() => {
      // Each delivery consumes 1_000 ms; after 3 deliveries remaining is 500 ms < MIN_DELIVERY_BUDGET_MS.
      currentMs += 1_000
      return new Response('ok', { status: 200 })
    })
    const firstCount = await deliverIntegrations(env, {
      resolve: publicDns,
      fetcher: firstNet.fetcher,
      now: baseTime,
      clock: () => currentMs,
      deadline,
    })
    expect(firstCount).toBe(3)

    // Next run delivers the remaining 3 events with no duplicates.
    const secondNet = fakeFetch()
    const secondCount = await deliverIntegrations(env, {
      resolve: publicDns,
      fetcher: secondNet.fetcher,
      now: baseTime + 60_000,
    })
    expect(secondCount).toBe(3)
    const allIds = [...firstNet.sent, ...secondNet.sent]
      .filter((s) => s.url === 'https://f13-budget.example.com/hook')
      .map((s) => JSON.parse(String(s.init.body)).id)
    expect(allIds).toEqual(expectedIds)
    await owner.call(`${integrationsUrl()}/${hook.id}`, 'DELETE')
  })

  it('resets failure count to 1 when a rate-limited receiver already delivered events in the run', async () => {
    const hook = await owner.json(integrationsUrl(), 'POST', {
      type: 'webhook',
      name: 'Wave6 Rate Limit Hook',
      config: { url: 'https://f13-ratelimit.example.com/hook' },
    })
    const db = createDb(env.DB)
    const now = Date.now()
    // Simulate prior consecutive failures so escalating would reach failureCount = 5 (8 min backoff).
    await db
      .update(schema.orgIntegrations)
      .set({ failureCount: 4, nextAttemptAt: 0 })
      .where(eq(schema.orgIntegrations.uuid, hook.id))

    for (let i = 0; i < 4; i++) {
      await db.insert(schema.events).values({
        uuid: crypto.randomUUID(),
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: now + i,
      })
    }

    let calls = 0
    const net = fakeFetch(() => {
      calls++
      if (calls <= 2) return new Response('ok', { status: 200 })
      return new Response('rate limited', { status: 429 })
    })

    try {
      const delivered = await deliverIntegrations(env, {
        resolve: publicDns,
        fetcher: net.fetcher,
        now,
      })
      expect(delivered).toBe(2)

      const [updated] = await db
        .select({
          failureCount: schema.orgIntegrations.failureCount,
          nextAttemptAt: schema.orgIntegrations.nextAttemptAt,
          lastSuccessAt: schema.orgIntegrations.lastSuccessAt,
        })
        .from(schema.orgIntegrations)
        .where(eq(schema.orgIntegrations.uuid, hook.id))
      expect(updated?.failureCount).toBe(1)
      expect(updated?.nextAttemptAt).toBe(now + backoffMs(1))
      expect(updated?.lastSuccessAt).toBe(now)
    } finally {
      await owner.call(`${integrationsUrl()}/${hook.id}`, 'DELETE')
    }
  })

  it('delivers fairly across multiple busy webhooks via round-robin pages', async () => {
    const hookCount = 8
    const hooks: { id: string; url: string }[] = []
    for (let i = 0; i < hookCount; i++) {
      const url = `https://f13-fair-${i}.example.com/hook`
      const hook = await owner.json(integrationsUrl(), 'POST', {
        type: 'webhook',
        name: `Wave6 Fair Hook ${i}`,
        config: { url },
      })
      hooks.push({ id: hook.id, url })
    }

    const baseTime = Date.now()
    const db = createDb(env.DB)
    for (let i = 0; i < 15; i++) {
      await db.insert(schema.events).values({
        uuid: crypto.randomUUID(),
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: baseTime + i,
      })
    }

    let currentMs = baseTime
    // Enough budget for one full 10-event round across all 8 webhooks (80 * 10 ms = 800 ms,
    // leaving 1_050 ms >= MIN_DELIVERY_BUDGET_MS), but not enough to drain all 8 * 15 = 120 events.
    const deadline = baseTime + 1_850
    const net = fakeFetch(() => {
      currentMs += 10
      return new Response('ok', { status: 200 })
    })

    try {
      const delivered = await deliverIntegrations(env, {
        resolve: publicDns,
        fetcher: net.fetcher,
        now: baseTime,
        clock: () => currentMs,
        deadline,
      })
      expect(delivered).toBeGreaterThanOrEqual(hookCount * 10)
      for (const h of hooks) {
        const count = net.sent.filter((s) => s.url === h.url).length
        expect(count).toBeGreaterThanOrEqual(10)
      }
    } finally {
      for (const h of hooks) {
        await owner.call(`${integrationsUrl()}/${h.id}`, 'DELETE')
      }
    }
  })

  it('delivers all 25 events when 10 more arrive mid-run without stale-cursor self-heal skipping them', async () => {
    const hook = await owner.json(integrationsUrl(), 'POST', {
      type: 'webhook',
      name: 'Wave6 Mid-Run Arrival Hook',
      config: { url: 'https://f13-midrun.example.com/hook' },
    })
    const db = createDb(env.DB)
    const baseTime = Date.now()
    const expectedIds: string[] = []

    for (let i = 0; i < 15; i++) {
      const id = crypto.randomUUID()
      expectedIds.push(id)
      await db.insert(schema.events).values({
        uuid: id,
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: baseTime + i,
      })
    }

    let insertedMidRun = false
    let callCount = 0
    const net = fakeFetch(async () => {
      callCount++
      if (!insertedMidRun && callCount === 5) {
        insertedMidRun = true
        for (let i = 0; i < 10; i++) {
          const id = crypto.randomUUID()
          expectedIds.push(id)
          await db.insert(schema.events).values({
            uuid: id,
            eventType: 1400,
            organizationUuid: orgId,
            eventDate: baseTime + 100 + i,
          })
        }
      }
      return new Response('ok', { status: 200 })
    })

    try {
      const delivered = await deliverIntegrations(env, {
        resolve: publicDns,
        fetcher: net.fetcher,
        now: baseTime + 500,
      })
      expect(delivered).toBe(25)
      const deliveredIds = net.sent
        .filter((s) => s.url === 'https://f13-midrun.example.com/hook')
        .map((s) => JSON.parse(String(s.init.body)).id)
      expect(deliveredIds).toEqual(expectedIds)
    } finally {
      await owner.call(`${integrationsUrl()}/${hook.id}`, 'DELETE')
    }
  })

  it('does not let 50 idle integrations crowd out an older active integration on the first run', async () => {
    const db = createDb(env.DB)
    const now = Date.now()
    const idleOrgId = (await createOrg(owner, 'Wave 6 Idle Org')).id
    const idleIds: string[] = []

    const activeHook = await owner.json(integrationsUrl(), 'POST', {
      type: 'webhook',
      name: 'Wave6 Active Hook Behind Idle',
      config: { url: 'https://f13-active-behind-idle.example.com/hook' },
    })

    // Give the active integration a later nextAttemptAt/lastSuccessAt so idle ones would sort first.
    await db
      .update(schema.orgIntegrations)
      .set({ nextAttemptAt: 100, lastSuccessAt: 100 })
      .where(eq(schema.orgIntegrations.uuid, activeHook.id))

    const [activeRow] = await db
      .select({ sealedSecrets: schema.orgIntegrations.sealedSecrets })
      .from(schema.orgIntegrations)
      .where(eq(schema.orgIntegrations.uuid, activeHook.id))

    for (let i = 0; i < 50; i++) {
      const id = crypto.randomUUID()
      idleIds.push(id)
      await db.insert(schema.orgIntegrations).values({
        uuid: id,
        organizationUuid: idleOrgId,
        atype: 'webhook',
        name: `Idle Hook ${i}`,
        enabled: true,
        config: JSON.stringify({ url: `https://f13-idle-${i}.example.com/hook` }),
        sealedSecrets: activeRow?.sealedSecrets ?? '',
        eventTypes: null,
        cursor: 0,
        failureCount: 0,
        nextAttemptAt: 0,
        lastError: null,
        lastSuccessAt: 0,
        createdAt: now - 10_000,
        updatedAt: now - 10_000,
      })
    }

    const expectedIds = [crypto.randomUUID(), crypto.randomUUID()]
    for (let i = 0; i < expectedIds.length; i++) {
      await db.insert(schema.events).values({
        uuid: expectedIds[i] as string,
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: now + i,
      })
    }

    try {
      const net = fakeFetch()
      const delivered = await deliverIntegrations(env, {
        resolve: publicDns,
        fetcher: net.fetcher,
        now: now + 1_000,
      })
      expect(delivered).toBe(2)
      const activeIds = net.sent
        .filter((s) => s.url === 'https://f13-active-behind-idle.example.com/hook')
        .map((s) => JSON.parse(String(s.init.body)).id)
      expect(activeIds).toEqual(expectedIds)
    } finally {
      await owner.call(`${integrationsUrl()}/${activeHook.id}`, 'DELETE')
      for (const id of idleIds) {
        await db.delete(schema.orgIntegrations).where(eq(schema.orgIntegrations.uuid, id))
      }
      await db.delete(schema.organizations).where(eq(schema.organizations.uuid, idleOrgId))
    }
  })

  it('preserves failureCount and backoff when the deadline expires after lease acquisition before any attempt', async () => {
    const hook = await owner.json(integrationsUrl(), 'POST', {
      type: 'webhook',
      name: 'Wave6 Preserve Backoff Hook',
      config: { url: 'https://f13-preserve-backoff.example.com/hook' },
    })
    const db = createDb(env.DB)
    const baseTime = Date.now()
    const priorNextAttemptAt = baseTime - 5_000
    const priorError = 'The webhook receiver answered HTTP 503.'

    await db
      .update(schema.orgIntegrations)
      .set({
        failureCount: 8,
        nextAttemptAt: priorNextAttemptAt,
        lastError: priorError,
      })
      .where(eq(schema.orgIntegrations.uuid, hook.id))

    await db.insert(schema.events).values({
      uuid: crypto.randomUUID(),
      eventType: 1400,
      organizationUuid: orgId,
      eventDate: baseTime,
    })

    // First 3 clock reads pass the entry, loop and worker budget checks so the lease is acquired;
    // the 4th read happens immediately after lease acquisition inside deliverOnePage and expires.
    const deadline = baseTime + 25_000
    let clockCalls = 0
    const clock = () => {
      clockCalls++
      return clockCalls <= 3 ? baseTime : deadline - MIN_DELIVERY_BUDGET_MS + 1
    }

    try {
      const net = fakeFetch()
      const delivered = await deliverIntegrations(env, {
        resolve: publicDns,
        fetcher: net.fetcher,
        now: baseTime,
        clock,
        deadline,
      })
      expect(delivered).toBe(0)
      expect(net.sent).toHaveLength(0)

      const [updated] = await db
        .select({
          failureCount: schema.orgIntegrations.failureCount,
          nextAttemptAt: schema.orgIntegrations.nextAttemptAt,
          lastError: schema.orgIntegrations.lastError,
        })
        .from(schema.orgIntegrations)
        .where(eq(schema.orgIntegrations.uuid, hook.id))
      expect(updated?.failureCount).toBe(8)
      expect(updated?.nextAttemptAt).toBe(priorNextAttemptAt)
      expect(updated?.lastError).toBe(priorError)
    } finally {
      await owner.call(`${integrationsUrl()}/${hook.id}`, 'DELETE')
    }
  })
})

describe('F-14: post-restore integration cursors', () => {
  it('resets stale cursors via restore SQL and self-heals stale cursors at delivery time', async () => {
    const hook = await owner.json(integrationsUrl(), 'POST', {
      type: 'webhook',
      name: 'Wave6 Restore Cursor Hook',
      config: { url: 'https://f14-cursor.example.com/hook' },
    })
    const db = createDb(env.DB)

    // Simulate a backup restore where stored cursor is much higher than the restored events rowid.
    await db
      .update(schema.orgIntegrations)
      .set({ cursor: 999_999 })
      .where(eq(schema.orgIntegrations.uuid, hook.id))

    // 1. Running the restore script's cursor reset SQL lowers the cursor to the org's max rowid.
    await env.DB.prepare(RESET_INTEGRATION_CURSORS_SQL).run()
    const [afterSql] = await db
      .select({ cursor: schema.orgIntegrations.cursor })
      .from(schema.orgIntegrations)
      .where(eq(schema.orgIntegrations.uuid, hook.id))
    expect(afterSql?.cursor).toBeLessThan(999_999)

    // New event after restore SQL is delivered immediately.
    const postSqlEventId = crypto.randomUUID()
    await db.insert(schema.events).values({
      uuid: postSqlEventId,
      eventType: 1400,
      organizationUuid: orgId,
      eventDate: Date.now(),
    })
    const net1 = fakeFetch()
    await deliverIntegrations(env, { resolve: publicDns, fetcher: net1.fetcher })
    const sent1 = net1.sent
      .filter((s) => s.url === 'https://f14-cursor.example.com/hook')
      .map((s) => JSON.parse(String(s.init.body)).id)
    expect(sent1).toEqual([postSqlEventId])

    // 2. Even without running the restore SQL, deliverIntegrations self-heals a stale cursor.
    await db
      .update(schema.orgIntegrations)
      .set({ cursor: 888_888 })
      .where(eq(schema.orgIntegrations.uuid, hook.id))
    const net2 = fakeFetch()
    await deliverIntegrations(env, { resolve: publicDns, fetcher: net2.fetcher })
    const [healed] = await db
      .select({ cursor: schema.orgIntegrations.cursor })
      .from(schema.orgIntegrations)
      .where(eq(schema.orgIntegrations.uuid, hook.id))
    expect(healed?.cursor).toBeLessThan(888_888)

    const postHealEventId = crypto.randomUUID()
    await db.insert(schema.events).values({
      uuid: postHealEventId,
      eventType: 1400,
      organizationUuid: orgId,
      eventDate: Date.now(),
    })
    const net3 = fakeFetch()
    await deliverIntegrations(env, { resolve: publicDns, fetcher: net3.fetcher })
    const sent3 = net3.sent
      .filter((s) => s.url === 'https://f14-cursor.example.com/hook')
      .map((s) => JSON.parse(String(s.init.body)).id)
    expect(sent3).toEqual([postHealEventId])

    await owner.call(`${integrationsUrl()}/${hook.id}`, 'DELETE')
  })
})

describe('F-39: send_uuid in integration events', () => {
  it('includes sendId in delivered webhook event payloads', async () => {
    const hook = await owner.json(integrationsUrl(), 'POST', {
      type: 'webhook',
      name: 'Wave6 Send Hook',
      config: { url: 'https://f39-send.example.com/hook' },
    })
    const db = createDb(env.DB)
    const sendUuid = crypto.randomUUID()
    await db.insert(schema.events).values({
      uuid: crypto.randomUUID(),
      eventType: 2500,
      organizationUuid: orgId,
      userUuid: owner.uuid,
      actingUserUuid: owner.uuid,
      sendUuid,
      eventDate: Date.now(),
    })

    const net = fakeFetch()
    await deliverIntegrations(env, { resolve: publicDns, fetcher: net.fetcher })
    const sent = net.sent.filter((s) => s.url === 'https://f39-send.example.com/hook')
    expect(sent).toHaveLength(1)
    const payload = JSON.parse(String(sent[0]?.init.body))
    expect(payload.type).toBe(2500)
    expect(payload.sendId).toBe(sendUuid)
    await owner.call(`${integrationsUrl()}/${hook.id}`, 'DELETE')
  })
})

describe('F-21: shared cron budget, PAM priority, stale GH runs and candidate ordering', () => {
  it('honours an expired shared deadline across integrations, GitHub sync and Doppler sync', async () => {
    const envWithDek = { ...env, DATA_ENCRYPTION_KEY: TEST_DEK }
    const now = Date.now()
    const expiredDeadline = now - 1
    const net = fakeFetch()

    expect(
      await deliverIntegrations(envWithDek, {
        fetcher: net.fetcher,
        resolve: publicDns,
        now,
        clock: () => now,
        deadline: expiredDeadline,
      }),
    ).toBe(0)
    expect(
      await sweepGithubActionsSync(envWithDek, {
        fetcher: net.fetcher,
        resolve: publicDns,
        now,
        clock: () => now,
        deadline: expiredDeadline,
      }),
    ).toBe(0)
    expect(
      await sweepDopplerSyncs(envWithDek, {
        fetcher: net.fetcher,
        now,
        clock: () => now,
        deadline: expiredDeadline,
      }),
    ).toBe(0)
    expect(net.sent).toHaveLength(0)
  })

  it('closes stale started GitHub sync runs as failed with backoff and orders candidates by nextRunAt', async () => {
    const envWithDek = { ...env, DATA_ENCRYPTION_KEY: TEST_DEK }
    const db = createDb(env.DB)
    const now = Date.now()
    const staleTargetId = crypto.randomUUID()
    const staleRunId = crypto.randomUUID()
    const sealed = await sealTargetCredentials(envWithDek, staleTargetId, {
      githubToken: 'ghp_testtoken1234567890',
      smAccessToken: '0.00000000-0000-4000-8000-000000000000.secret:key',
    })

    // Insert a target whose lease expired and left an abandoned `started` run.
    await db.insert(schema.ghActionsSyncTargets).values({
      uuid: staleTargetId,
      organizationUuid: orgId,
      name: 'Stale Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'stale-repo',
      apiBaseUrl: 'https://api.github.com',
      sealedCredentials: sealed,
      mappings: JSON.stringify([{ kind: 'variable', smSecretName: 'S', targetName: 'T' }]),
      enabled: true,
      scheduleCron: '*/5 * * * *',
      syncOnChange: false,
      nextRunAt: now - 60_000,
      leaseUntil: now - 1_000,
      leaseToken: 'abandoned-lease-token',
      failureCount: 0,
      configRevision: 1,
      createdAt: now - GH_LEASE_MS - 10_000,
      updatedAt: now - GH_LEASE_MS - 10_000,
    })
    await db.insert(schema.ghActionsSyncRuns).values({
      uuid: staleRunId,
      organizationUuid: orgId,
      targetUuid: staleTargetId,
      trigger: 'scheduled',
      actorUuid: null,
      status: 'started',
      secretsSynced: 0,
      variablesSynced: 0,
      failedCount: 0,
      items: null,
      destination: JSON.stringify({
        host: 'api.github.com',
        scope: 'repository',
        owner: 'example-org',
        repo: 'stale-repo',
      }),
      changedFields: null,
      error: null,
      startedAt: now - GH_LEASE_MS - 5_000,
      finishedAt: null,
    })

    // Insert two due targets out of order: later target inserted before earlier target.
    const laterTargetId = crypto.randomUUID()
    const earlierTargetId = crypto.randomUUID()
    const laterSealed = await sealTargetCredentials(envWithDek, laterTargetId, {
      githubToken: 'ghp_testtoken1234567890',
      smAccessToken: '0.00000000-0000-4000-8000-000000000001.secret:key',
    })
    const earlierSealed = await sealTargetCredentials(envWithDek, earlierTargetId, {
      githubToken: 'ghp_testtoken1234567890',
      smAccessToken: '0.00000000-0000-4000-8000-000000000002.secret:key',
    })
    await db.insert(schema.ghActionsSyncTargets).values([
      {
        uuid: laterTargetId,
        organizationUuid: orgId,
        name: 'Later Target',
        scope: 'repository',
        owner: 'example-org',
        repo: 'later-repo',
        apiBaseUrl: 'https://api.github.com',
        sealedCredentials: laterSealed,
        mappings: JSON.stringify([{ kind: 'variable', smSecretName: 'S', targetName: 'T' }]),
        enabled: true,
        scheduleCron: '*/5 * * * *',
        syncOnChange: false,
        nextRunAt: now - 10_000,
        leaseUntil: 0,
        leaseToken: null,
        failureCount: 0,
        configRevision: 1,
        createdAt: now - 60_000,
        updatedAt: now - 60_000,
      },
      {
        uuid: earlierTargetId,
        organizationUuid: orgId,
        name: 'Earlier Target',
        scope: 'repository',
        owner: 'example-org',
        repo: 'earlier-repo',
        apiBaseUrl: 'https://api.github.com',
        sealedCredentials: earlierSealed,
        mappings: JSON.stringify([{ kind: 'variable', smSecretName: 'S', targetName: 'T' }]),
        enabled: true,
        scheduleCron: '*/5 * * * *',
        syncOnChange: false,
        nextRunAt: now - 120_000,
        leaseUntil: 0,
        leaseToken: null,
        failureCount: 0,
        configRevision: 1,
        createdAt: now - 60_000,
        updatedAt: now - 60_000,
      },
    ])

    try {
      const net = fakeFetch()
      // Give just enough budget for the sweep to run; staleTarget should be closed and backed off
      // (not re-run), while earlierTarget and laterTarget are attempted in nextRunAt order.
      let tick = now
      const processed = await sweepGithubActionsSync(envWithDek, {
        fetcher: net.fetcher,
        resolve: publicDns,
        clock: () => {
          tick += 1
          return tick
        },
        deadline: now + 5_000,
      })
      // Both due targets were attempted (and failed SM token check without hitting GitHub); stale
      // target was backed off so processed === 2 (not 3).
      expect(processed).toBe(2)

      const [closedRun] = await db
        .select()
        .from(schema.ghActionsSyncRuns)
        .where(eq(schema.ghActionsSyncRuns.uuid, staleRunId))
      expect(closedRun?.status).toBe('failed')
      expect(closedRun?.finishedAt).not.toBeNull()

      const [staleTarget] = await db
        .select()
        .from(schema.ghActionsSyncTargets)
        .where(eq(schema.ghActionsSyncTargets.uuid, staleTargetId))
      expect(staleTarget?.failureCount).toBe(1)
      expect(staleTarget?.leaseToken).toBeNull()
      expect(staleTarget?.nextRunAt).toBeGreaterThan(now)

      // Verify earlierTarget ran before laterTarget by comparing their run startedAt timestamps.
      const [earlierRun] = await db
        .select()
        .from(schema.ghActionsSyncRuns)
        .where(eq(schema.ghActionsSyncRuns.targetUuid, earlierTargetId))
      const [laterRun] = await db
        .select()
        .from(schema.ghActionsSyncRuns)
        .where(eq(schema.ghActionsSyncRuns.targetUuid, laterTargetId))
      expect(earlierRun).toBeDefined()
      expect(laterRun).toBeDefined()
      expect(earlierRun?.startedAt ?? Number.POSITIVE_INFINITY).toBeLessThanOrEqual(
        laterRun?.startedAt ?? Number.NEGATIVE_INFINITY,
      )
    } finally {
      await db
        .delete(schema.ghActionsSyncRuns)
        .where(eq(schema.ghActionsSyncRuns.organizationUuid, orgId))
      await db
        .delete(schema.ghActionsSyncTargets)
        .where(eq(schema.ghActionsSyncTargets.organizationUuid, orgId))
    }
  })

  it('runs PAM sweeps first on the minute cron trigger in strict phase order', async () => {
    const order: string[] = []
    await runMinuteCron(env, {
      sweepAccess: async () => {
        order.push('pam:access')
      },
      sweepRotation: async () => {
        order.push('pam:rotation')
      },
      deliverIntegrations: async () => {
        order.push('integrations')
        return 0
      },
      sweepGithubActionsSync: async () => {
        order.push('github')
        return 0
      },
      sweepDopplerSyncs: async () => {
        order.push('doppler')
        return 0
      },
    })
    expect(order.slice(0, 2)).toEqual(['pam:access', 'pam:rotation'])
    expect(new Set(order.slice(2))).toEqual(new Set(['integrations', 'github', 'doppler']))
    expect(order).toHaveLength(5)

    const db = createDb(env.DB)
    const now = Date.now()
    const cipherId = crypto.randomUUID()
    const collectionId = crypto.randomUUID()
    const ruleId = crypto.randomUUID()
    const requestId = crypto.randomUUID()
    const leaseId = crypto.randomUUID()

    await db.insert(schema.ciphers).values({
      uuid: cipherId,
      organizationUuid: orgId,
      userUuid: null,
      atype: 1,
      name: 'PAM Test Cipher',
      data: '{}',
      createdAt: now - 60_000,
      updatedAt: now - 60_000,
    })
    await db.insert(schema.pamAccessRequests).values({
      uuid: requestId,
      organizationUuid: orgId,
      cipherUuid: cipherId,
      collectionUuid: collectionId,
      ruleUuid: ruleId,
      requesterUuid: owner.uuid,
      status: RequestStatus.Approved,
      durationSeconds: 600,
      submittedAt: now - 20_000,
      expiresAt: now + 60_000,
      createdAt: now - 20_000,
      updatedAt: now - 20_000,
    })
    await db.insert(schema.pamLeases).values({
      uuid: leaseId,
      requestUuid: requestId,
      organizationUuid: orgId,
      cipherUuid: cipherId,
      collectionUuid: collectionId,
      requesterUuid: owner.uuid,
      status: LeaseStatus.Active,
      notBefore: now - 20_000,
      notAfter: now - 1_000,
      createdAt: now - 20_000,
    })

    const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext
    const controller = {
      scheduledTime: now,
      cron: DELIVERY_CRON,
      type: 'scheduled',
      noRetry() {},
    } as ScheduledController

    try {
      await scheduled(controller, env, ctx)
      const [lease] = await db
        .select({ status: schema.pamLeases.status })
        .from(schema.pamLeases)
        .where(eq(schema.pamLeases.uuid, leaseId))
      expect(lease?.status).toBe(LeaseStatus.Expired)
    } finally {
      await db.delete(schema.pamLeases).where(eq(schema.pamLeases.uuid, leaseId))
      await db.delete(schema.pamAccessRequests).where(eq(schema.pamAccessRequests.uuid, requestId))
      await db.delete(schema.ciphers).where(eq(schema.ciphers.uuid, cipherId))
    }
  })

  it('runs outbound sweeps concurrently so a slow webhook never starves GitHub or Doppler sync', async () => {
    const hook = await owner.json(integrationsUrl(), 'POST', {
      type: 'webhook',
      name: 'Wave6 Slow Webhook',
      config: { url: 'https://f21-slow-webhook.example.com/hook' },
    })
    const db = createDb(env.DB)
    const startMs = Date.now()
    await db.insert(schema.events).values({
      uuid: crypto.randomUUID(),
      eventType: 1400,
      organizationUuid: orgId,
      eventDate: startMs,
    })

    const timeline: string[] = []
    const observedDeadlines: Record<string, number> = {}
    let releaseWebhook!: () => void
    const webhookHold = new Promise<void>((resolve) => {
      releaseWebhook = resolve
    })

    const slowNet = fakeFetch(async (_url, init) => {
      timeline.push('webhook:start')
      await new Promise<void>((resolve, reject) => {
        const onAbort = () => reject(new DOMException('Aborted', 'AbortError'))
        if (init?.signal?.aborted) {
          onAbort()
          return
        }
        init?.signal?.addEventListener('abort', onAbort, { once: true })
        void webhookHold.then(() => {
          init?.signal?.removeEventListener('abort', onAbort)
          resolve()
        })
      })
      timeline.push('webhook:end')
      return new Response('ok', { status: 200 })
    })

    try {
      await runMinuteCron(env, {
        sweepAccess: async () => {
          timeline.push('pam:access')
        },
        sweepRotation: async () => {
          timeline.push('pam:rotation')
        },
        deliverIntegrations: async (e, opts) => {
          observedDeadlines.integrations = opts?.deadline ?? 0
          return deliverIntegrations(e, {
            ...opts,
            resolve: publicDns,
            fetcher: slowNet.fetcher,
          })
        },
        sweepGithubActionsSync: async (_e, opts) => {
          observedDeadlines.github = opts?.deadline ?? 0
          timeline.push('github:done')
          return 1
        },
        sweepDopplerSyncs: async (_e, opts) => {
          observedDeadlines.doppler = opts?.deadline ?? 0
          timeline.push('doppler:done')
          // Release the delayed webhook only after both downstream syncs have completed.
          releaseWebhook()
          return 1
        },
      })

      expect(timeline.slice(0, 2)).toEqual(['pam:access', 'pam:rotation'])
      expect(timeline.indexOf('github:done')).toBeGreaterThan(1)
      expect(timeline.indexOf('doppler:done')).toBeGreaterThan(1)
      expect(timeline.indexOf('github:done')).toBeLessThan(timeline.indexOf('webhook:end'))
      expect(timeline.indexOf('doppler:done')).toBeLessThan(timeline.indexOf('webhook:end'))
      expect(observedDeadlines.integrations).toBe(observedDeadlines.github)
      expect(observedDeadlines.github).toBe(observedDeadlines.doppler)
      expect((observedDeadlines.github ?? 0) - startMs).toBeGreaterThanOrEqual(
        MINUTE_CRON_BUDGET_MS - 1_000,
      )
    } finally {
      releaseWebhook()
      await owner.call(`${integrationsUrl()}/${hook.id}`, 'DELETE')
    }
  })

  it('clamps outbound webhook fetch timeout to the remaining delivery deadline without penalising healthy slow receivers', async () => {
    const hook = await owner.json(integrationsUrl(), 'POST', {
      type: 'webhook',
      name: 'Wave6 Clamped Timeout Hook',
      config: { url: 'https://f21-clamped-timeout.example.com/hook' },
    })
    const db = createDb(env.DB)
    const startMs = Date.now()
    await db.insert(schema.events).values({
      uuid: crypto.randomUUID(),
      eventType: 1400,
      organizationUuid: orgId,
      eventDate: startMs,
    })

    const hangingNet = fakeFetch(
      (_url, init) =>
        new Promise<Response>((_resolve, reject) => {
          const onAbort = () => reject(new DOMException('Aborted', 'AbortError'))
          if (init?.signal?.aborted) {
            onAbort()
            return
          }
          init?.signal?.addEventListener('abort', onAbort, { once: true })
        }),
    )

    try {
      const delivered = await deliverIntegrations(env, {
        resolve: publicDns,
        fetcher: hangingNet.fetcher,
        now: startMs,
        deadline: startMs + 1_100,
      })
      const elapsedMs = Date.now() - startMs
      expect(delivered).toBe(0)
      expect(elapsedMs).toBeLessThan(4_000)

      const [updated] = await db
        .select({
          failureCount: schema.orgIntegrations.failureCount,
          lastError: schema.orgIntegrations.lastError,
          nextAttemptAt: schema.orgIntegrations.nextAttemptAt,
        })
        .from(schema.orgIntegrations)
        .where(eq(schema.orgIntegrations.uuid, hook.id))
      expect(updated?.failureCount).toBe(0)
      expect(updated?.lastError).toBeNull()
      expect(updated?.nextAttemptAt).toBe(0)
    } finally {
      await owner.call(`${integrationsUrl()}/${hook.id}`, 'DELETE')
    }
  })

  it('bounds concurrency so 6 slow webhooks cannot starve a due GitHub sync under a 6-connection semaphore', async () => {
    const envWithDek = { ...env, DATA_ENCRYPTION_KEY: TEST_DEK }
    const db = createDb(env.DB)
    const now = Date.now()

    // Create 6 enabled slow webhooks for the org.
    const hookIds: string[] = []
    for (let i = 0; i < 6; i++) {
      const hook = await owner.json(integrationsUrl(), 'POST', {
        type: 'webhook',
        name: `Wave6 Slow Semaphore Hook ${i + 1}`,
        config: { url: `https://f21-sem-hook-${i + 1}.example.com/hook` },
      })
      hookIds.push(hook.id as string)
    }
    await db.insert(schema.events).values({
      uuid: crypto.randomUUID(),
      eventType: 1400,
      organizationUuid: orgId,
      eventDate: now,
    })

    // Seed a real Secrets Manager project, secret, service account and machine token so
    // sweepGithubActionsSync makes a genuine outbound GitHub API call and succeeds.
    const orgKey = crypto.getRandomValues(new Uint8Array(64))
    const toStdB64 = (bytes: Uint8Array) => {
      let bin = ''
      for (const b of bytes) bin += String.fromCharCode(b)
      return btoa(bin)
    }
    const proj = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('Wave6 Sem Project', orgKey),
    })
    const secretRes = await owner.json(`/api/organizations/${orgId}/secrets`, 'POST', {
      key: await encryptType2('SEM_VAR', orgKey),
      value: await encryptType2('sem-ok', orgKey),
      note: await encryptType2('', orgKey),
      projectIds: [proj.id],
    })
    const sa = await owner.json(`/api/organizations/${orgId}/service-accounts`, 'POST', {
      name: await encryptType2('wave6-sem-sa', orgKey),
    })
    const seed = crypto.getRandomValues(new Uint8Array(16))
    const tokenKey = await deriveSmTokenKey(seed)
    const encryptedPayload = await encryptType2(
      JSON.stringify({ encryptionKey: toStdB64(orgKey) }),
      tokenKey,
    )
    const tok = await owner.json(`/api/service-accounts/${sa.id}/access-tokens`, 'POST', {
      name: await encryptType2('wave6-sem-tok', tokenKey),
      encryptedPayload,
      key: await encryptType2('wrapped-key', tokenKey),
      expireAt: null,
    })
    const policyRes = await owner.call(
      `/api/projects/${proj.id}/access-policies/service-accounts`,
      'PUT',
      { serviceAccountAccessPolicyRequests: [{ granteeId: sa.id, read: true, write: false }] },
    )
    expect(policyRes.status).toBe(200)
    const rawSmToken = `0.${tok.id}.${tok.clientSecret}:${toStdB64(seed)}`

    const targetId = crypto.randomUUID()
    const ghSealed = await sealTargetCredentials(envWithDek, targetId, {
      githubToken: 'ghp_testtoken1234567890',
      smAccessToken: rawSmToken,
    })
    await db.insert(schema.ghActionsSyncTargets).values({
      uuid: targetId,
      organizationUuid: orgId,
      name: 'Wave6 Semaphore GH Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'sem-repo',
      apiBaseUrl: 'https://api.github.com',
      sealedCredentials: ghSealed,
      mappings: JSON.stringify([{ kind: 'variable', sourceKey: 'SEM_VAR', targetName: 'V' }]),
      enabled: true,
      scheduleCron: '*/5 * * * *',
      syncOnChange: false,
      nextRunAt: now - 5_000,
      leaseUntil: 0,
      leaseToken: null,
      failureCount: 0,
      configRevision: 1,
      createdAt: now - 60_000,
      updatedAt: now - 60_000,
    })

    // Simulated Cloudflare Workers 6-simultaneous-open-connections semaphore.
    const MAX_CONNECTIONS = 6
    let activeConnections = 0
    let maxConcurrent = 0
    let activeWebhooks = 0
    let maxWebhookConcurrent = 0
    const waiters: (() => void)[] = []

    const acquireSlot = async (signal?: AbortSignal | null): Promise<void> => {
      if (activeConnections < MAX_CONNECTIONS) {
        activeConnections++
        if (activeConnections > maxConcurrent) maxConcurrent = activeConnections
        return
      }
      await new Promise<void>((resolve, reject) => {
        const grant = () => {
          signal?.removeEventListener('abort', onAbort)
          activeConnections++
          if (activeConnections > maxConcurrent) maxConcurrent = activeConnections
          resolve()
        }
        const onAbort = () => {
          const idx = waiters.indexOf(grant)
          if (idx !== -1) waiters.splice(idx, 1)
          reject(new DOMException('Aborted while waiting for connection slot', 'AbortError'))
        }
        if (signal?.aborted) {
          onAbort()
          return
        }
        signal?.addEventListener('abort', onAbort, { once: true })
        waiters.push(grant)
      })
    }

    const releaseSlot = () => {
      activeConnections--
      const next = waiters.shift()
      if (next) next()
    }

    let webhooksReleased = false
    let releaseWebhooks!: () => void
    const webhookHold = new Promise<void>((resolve) => {
      releaseWebhooks = () => {
        webhooksReleased = true
        resolve()
      }
    })

    const slowWebhookNet = fakeFetch(async (_url, init) => {
      await acquireSlot(init?.signal)
      activeWebhooks++
      if (activeWebhooks > maxWebhookConcurrent) maxWebhookConcurrent = activeWebhooks
      try {
        await new Promise<void>((resolve, reject) => {
          const onAbort = () => reject(new DOMException('Aborted', 'AbortError'))
          if (init?.signal?.aborted) {
            onAbort()
            return
          }
          init?.signal?.addEventListener('abort', onAbort, { once: true })
          void webhookHold.then(() => {
            init?.signal?.removeEventListener('abort', onAbort)
            resolve()
          })
        })
        return new Response('ok', { status: 200 })
      } finally {
        activeWebhooks--
        releaseSlot()
      }
    })

    const ghNet = fakeFetch(async (_url, init) => {
      await acquireSlot(init?.signal)
      try {
        return new Response(null, { status: 201 })
      } finally {
        releaseSlot()
      }
    })

    let ghProcessed = 0
    let ghCompletedBeforeWebhooksReleased = false

    try {
      await runMinuteCron(envWithDek, {
        sweepAccess: async () => {},
        sweepRotation: async () => {},
        deliverIntegrations: (e, opts) =>
          deliverIntegrations(e, {
            ...opts,
            resolve: publicDns,
            fetcher: slowWebhookNet.fetcher,
          }),
        sweepGithubActionsSync: async (e, opts) => {
          const count = await sweepGithubActionsSync(e, {
            ...opts,
            resolve: publicDns,
            fetcher: ghNet.fetcher,
          })
          ghProcessed = count
          ghCompletedBeforeWebhooksReleased = !webhooksReleased
          // Release the 6 slow webhooks only after GitHub sync has succeeded.
          releaseWebhooks()
          return count
        },
        sweepDopplerSyncs: async () => 0,
      })

      expect(ghProcessed).toBe(1)
      expect(ghCompletedBeforeWebhooksReleased).toBe(true)
      expect(maxWebhookConcurrent).toBeLessThanOrEqual(2)
      expect(maxConcurrent).toBeLessThanOrEqual(MAX_CONNECTIONS)
      expect(ghNet.sent).toHaveLength(1)

      const [ghRun] = await db
        .select({
          status: schema.ghActionsSyncRuns.status,
          variablesSynced: schema.ghActionsSyncRuns.variablesSynced,
        })
        .from(schema.ghActionsSyncRuns)
        .where(eq(schema.ghActionsSyncRuns.targetUuid, targetId))
      expect(ghRun?.status).toBe('succeeded')
      expect(ghRun?.variablesSynced).toBe(1)
    } finally {
      releaseWebhooks()
      for (const id of hookIds) {
        await owner.call(`${integrationsUrl()}/${id}`, 'DELETE')
      }
      await db
        .delete(schema.ghActionsSyncRuns)
        .where(eq(schema.ghActionsSyncRuns.targetUuid, targetId))
      await db
        .delete(schema.ghActionsSyncTargets)
        .where(eq(schema.ghActionsSyncTargets.uuid, targetId))
      await db.delete(schema.smAccessTokens).where(eq(schema.smAccessTokens.uuid, tok.id as string))
      await db
        .delete(schema.smServiceAccounts)
        .where(eq(schema.smServiceAccounts.uuid, sa.id as string))
      await db.delete(schema.smSecrets).where(eq(schema.smSecrets.uuid, secretRes.id as string))
      await db.delete(schema.smProjects).where(eq(schema.smProjects.uuid, proj.id as string))
    }
  })

  it('skips starting GitHub and Doppler syncs when remaining budget is below minimum threshold', async () => {
    const envWithDek = { ...env, DATA_ENCRYPTION_KEY: TEST_DEK }
    const db = createDb(env.DB)
    const now = Date.now()

    const targetId = crypto.randomUUID()
    const ghSealed = await sealTargetCredentials(envWithDek, targetId, {
      githubToken: 'ghp_testtoken1234567890',
      smAccessToken: '0.00000000-0000-4000-8000-000000000003.secret:key',
    })
    const ghDueAt = now - 5_000
    await db.insert(schema.ghActionsSyncTargets).values({
      uuid: targetId,
      organizationUuid: orgId,
      name: 'Low Budget GH Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'low-budget-repo',
      apiBaseUrl: 'https://api.github.com',
      sealedCredentials: ghSealed,
      mappings: JSON.stringify([{ kind: 'variable', smSecretName: 'S', targetName: 'T' }]),
      enabled: true,
      scheduleCron: '*/5 * * * *',
      syncOnChange: false,
      nextRunAt: ghDueAt,
      leaseUntil: 0,
      leaseToken: null,
      failureCount: 0,
      configRevision: 1,
      createdAt: now - 60_000,
      updatedAt: now - 60_000,
    })

    const projectId = crypto.randomUUID()
    const configId = crypto.randomUUID()
    const orgKeyB64 = btoa(String.fromCharCode(...new Uint8Array(64).fill(7)))
    const dopplerSealed = await sealDopplerSecrets(envWithDek, configId, {
      serviceToken: 'dp.st.prd.testtoken1234567890',
      organizationKey: orgKeyB64,
    })
    const dopplerDueAt = now - 5_000
    await db.insert(schema.smProjects).values({
      uuid: projectId,
      organizationUuid: orgId,
      name: '2.abc|def|ghi',
      createdAt: now,
      updatedAt: now,
    })
    await db.insert(schema.smDopplerSyncConfigs).values({
      uuid: configId,
      organizationUuid: orgId,
      projectUuid: projectId,
      name: 'Low Budget Doppler',
      dopplerProject: 'proj',
      dopplerConfig: 'prd',
      sealedSecrets: dopplerSealed,
      enabled: true,
      scheduleCron: '*/5 * * * *',
      nextSyncAt: dopplerDueAt,
      leaseUntil: 0,
      leaseOwner: null,
      failureCount: 0,
      createdAt: now,
      updatedAt: now,
    })

    try {
      const net = fakeFetch()
      const ghProcessed = await sweepGithubActionsSync(envWithDek, {
        fetcher: net.fetcher,
        resolve: publicDns,
        now,
        clock: () => now,
        deadline: now + GH_MIN_SYNC_BUDGET_MS - 1,
      })
      const dopplerProcessed = await sweepDopplerSyncs(envWithDek, {
        fetcher: net.fetcher,
        now,
        clock: () => now,
        deadline: now + DOPPLER_MIN_SYNC_BUDGET_MS - 1,
      })

      expect(ghProcessed).toBe(0)
      expect(dopplerProcessed).toBe(0)
      expect(net.sent).toHaveLength(0)

      const [ghTarget] = await db
        .select({
          failureCount: schema.ghActionsSyncTargets.failureCount,
          nextRunAt: schema.ghActionsSyncTargets.nextRunAt,
          lastStatus: schema.ghActionsSyncTargets.lastStatus,
        })
        .from(schema.ghActionsSyncTargets)
        .where(eq(schema.ghActionsSyncTargets.uuid, targetId))
      expect(ghTarget?.failureCount).toBe(0)
      expect(ghTarget?.nextRunAt).toBe(ghDueAt)
      expect(ghTarget?.lastStatus).toBeNull()

      const ghRuns = await db
        .select({ uuid: schema.ghActionsSyncRuns.uuid })
        .from(schema.ghActionsSyncRuns)
        .where(eq(schema.ghActionsSyncRuns.targetUuid, targetId))
      expect(ghRuns).toHaveLength(0)

      const [dopplerCfg] = await db
        .select({
          failureCount: schema.smDopplerSyncConfigs.failureCount,
          nextSyncAt: schema.smDopplerSyncConfigs.nextSyncAt,
          lastSyncStatus: schema.smDopplerSyncConfigs.lastSyncStatus,
        })
        .from(schema.smDopplerSyncConfigs)
        .where(eq(schema.smDopplerSyncConfigs.uuid, configId))
      expect(dopplerCfg?.failureCount).toBe(0)
      expect(dopplerCfg?.nextSyncAt).toBe(dopplerDueAt)
      expect(dopplerCfg?.lastSyncStatus).toBe('never')

      const dopplerRuns = await db
        .select({ uuid: schema.smDopplerSyncRuns.uuid })
        .from(schema.smDopplerSyncRuns)
        .where(eq(schema.smDopplerSyncRuns.syncConfigUuid, configId))
      expect(dopplerRuns).toHaveLength(0)
    } finally {
      await db
        .delete(schema.ghActionsSyncRuns)
        .where(eq(schema.ghActionsSyncRuns.targetUuid, targetId))
      await db
        .delete(schema.ghActionsSyncTargets)
        .where(eq(schema.ghActionsSyncTargets.uuid, targetId))
      await db
        .delete(schema.smDopplerSyncRuns)
        .where(eq(schema.smDopplerSyncRuns.syncConfigUuid, configId))
      await db
        .delete(schema.smDopplerSyncConfigs)
        .where(eq(schema.smDopplerSyncConfigs.uuid, configId))
      await db.delete(schema.smProjects).where(eq(schema.smProjects.uuid, projectId))
    }
  })

  it('passes remaining deadline budget to Doppler sync configs without hanging', async () => {
    const envWithDek = { ...env, DATA_ENCRYPTION_KEY: TEST_DEK }
    const db = createDb(env.DB)
    const now = Date.now()
    const projectId = crypto.randomUUID()
    const configId = crypto.randomUUID()
    const orgKeyB64 = btoa(String.fromCharCode(...new Uint8Array(64).fill(7)))
    const sealed = await sealDopplerSecrets(envWithDek, configId, {
      serviceToken: 'dp.st.prd.testtoken1234567890',
      organizationKey: orgKeyB64,
    })

    await db.insert(schema.smProjects).values({
      uuid: projectId,
      organizationUuid: orgId,
      name: '2.abc|def|ghi',
      createdAt: now,
      updatedAt: now,
    })
    await db.insert(schema.smDopplerSyncConfigs).values({
      uuid: configId,
      organizationUuid: orgId,
      projectUuid: projectId,
      name: 'Budget Doppler',
      dopplerProject: 'proj',
      dopplerConfig: 'prd',
      sealedSecrets: sealed,
      enabled: true,
      scheduleCron: '*/5 * * * *',
      nextSyncAt: now - 5_000,
      leaseUntil: 0,
      leaseOwner: null,
      createdAt: now,
      updatedAt: now,
    })

    try {
      const net = fakeFetch()
      const ran = await sweepDopplerSyncs(envWithDek, {
        fetcher: net.fetcher,
        now,
        clock: () => now,
        deadline: now,
      })
      expect(ran).toBe(0)
      expect(net.sent).toHaveLength(0)
    } finally {
      await db
        .delete(schema.smDopplerSyncConfigs)
        .where(eq(schema.smDopplerSyncConfigs.uuid, configId))
      await db.delete(schema.smProjects).where(eq(schema.smProjects.uuid, projectId))
    }
  })

  it('prioritises a recovering integration with past nextAttemptAt over recently succeeded slow webhooks', async () => {
    const db = createDb(env.DB)
    const now = Date.now()
    const slow1Url = 'https://f21-starve-slow-1.example.com/hook'
    const slow2Url = 'https://f21-starve-slow-2.example.com/hook'
    const recoveringUrl = 'https://f21-starve-recovering.example.com/hook'

    const slow1 = await owner.json(integrationsUrl(), 'POST', {
      type: 'webhook',
      name: 'Wave6 Starve Slow 1',
      config: { url: slow1Url },
    })
    const slow2 = await owner.json(integrationsUrl(), 'POST', {
      type: 'webhook',
      name: 'Wave6 Starve Slow 2',
      config: { url: slow2Url },
    })
    const recovering = await owner.json(integrationsUrl(), 'POST', {
      type: 'webhook',
      name: 'Wave6 Starve Recovering',
      config: { url: recoveringUrl },
    })

    await db.insert(schema.events).values({
      uuid: crypto.randomUUID(),
      eventType: 1400,
      organizationUuid: orgId,
      eventDate: now,
    })

    await db
      .update(schema.orgIntegrations)
      .set({ nextAttemptAt: 0, lastSuccessAt: now - 1_000, failureCount: 0 })
      .where(eq(schema.orgIntegrations.uuid, slow1.id))
    await db
      .update(schema.orgIntegrations)
      .set({ nextAttemptAt: 0, lastSuccessAt: now - 2_000, failureCount: 0 })
      .where(eq(schema.orgIntegrations.uuid, slow2.id))
    await db
      .update(schema.orgIntegrations)
      .set({ nextAttemptAt: now - 10_000, lastSuccessAt: now - 60_000, failureCount: 2 })
      .where(eq(schema.orgIntegrations.uuid, recovering.id))

    let clockMs = now
    const calledUrls: string[] = []
    const net = fakeFetch(async (url, init) => {
      calledUrls.push(url)
      if (url === recoveringUrl) {
        return new Response('ok', { status: 200 })
      }
      return await new Promise<Response>((_resolve, reject) => {
        const onAbort = () => {
          clockMs = now + 1_100
          reject(new DOMException('Aborted', 'AbortError'))
        }
        if (init?.signal?.aborted) {
          onAbort()
          return
        }
        init?.signal?.addEventListener('abort', onAbort, { once: true })
      })
    })

    try {
      const delivered = await deliverIntegrations(env, {
        resolve: publicDns,
        fetcher: net.fetcher,
        now,
        clock: () => clockMs,
        deadline: now + 1_100,
      })

      expect(delivered).toBe(1)
      expect(calledUrls).toContain(recoveringUrl)

      const [updated] = await db
        .select({
          failureCount: schema.orgIntegrations.failureCount,
          nextAttemptAt: schema.orgIntegrations.nextAttemptAt,
          lastSuccessAt: schema.orgIntegrations.lastSuccessAt,
          lastError: schema.orgIntegrations.lastError,
        })
        .from(schema.orgIntegrations)
        .where(eq(schema.orgIntegrations.uuid, recovering.id))
      expect(updated?.failureCount).toBe(0)
      expect(updated?.nextAttemptAt).toBe(0)
      expect(updated?.lastSuccessAt).toBe(now)
      expect(updated?.lastError).toBeNull()
    } finally {
      for (const id of [slow1.id, slow2.id, recovering.id]) {
        await owner.call(`${integrationsUrl()}/${id}`, 'DELETE')
      }
    }
  })
})
