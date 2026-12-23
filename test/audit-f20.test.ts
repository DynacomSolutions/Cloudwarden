// Audit Finding F-20 regression tests (mo-z98bad):
// - Configurable audit event retention pruning (EVENT_RETENTION_DAYS, bounded batches, cursor safety)
// - Scalable and resumable multi-invocation D1-to-R2 backup pagination with R2 checkpointing
import { env } from 'cloudflare:workers'
import { eq } from 'drizzle-orm'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import {
  BACKUP_CHECKPOINT_KEY,
  BACKUP_CRON,
  type BackupCheckpoint,
  PAGE_SIZE,
  resumeBackupIfPending,
  runBackup,
} from '../src/backup'
import { createDb, schema } from '../src/db'
import { deliverIntegrations } from '../src/integrations/deliver'
import {
  DEFAULT_EVENT_RETENTION_DAYS,
  parseEventRetentionDays,
  pruneExpiredEvents,
} from '../src/orgs/events'
import { scheduled } from '../src/scheduled'
import { type Actor, actor, createOrg } from './org-helpers'

const DAY_MS = 24 * 60 * 60 * 1000
const PUBLIC_IP = [9, 9, 9, 9].join('.')
const publicDns = async () => [PUBLIC_IP]

let owner: Actor
let orgId: string
const integrationsUrl = () => `/api/organizations/${orgId}/event-integrations`

async function readJsonl(key: string) {
  const text = await (await env.ATTACHMENTS.get(key))?.text()
  return (text ?? '')
    .split('\n')
    .filter(Boolean)
    .map((line) => JSON.parse(line) as Record<string, unknown>)
}

async function clearAllEvents() {
  await env.DB.prepare('DELETE FROM events').run()
}

beforeAll(async () => {
  owner = await actor('f20-owner@example.com')
  orgId = (await createOrg(owner, 'F20 Audit Org')).id
})

describe('F-20: audit event retention pruning', () => {
  it('parses EVENT_RETENTION_DAYS safely with default 365, 0 disabled, and warning fallback on invalid input', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      expect(parseEventRetentionDays(undefined)).toBe(DEFAULT_EVENT_RETENTION_DAYS)
      expect(parseEventRetentionDays('')).toBe(DEFAULT_EVENT_RETENTION_DAYS)
      expect(parseEventRetentionDays('   ')).toBe(DEFAULT_EVENT_RETENTION_DAYS)
      expect(parseEventRetentionDays('0')).toBe(0)
      expect(parseEventRetentionDays('30')).toBe(30)
      expect(parseEventRetentionDays(' 90 ')).toBe(90)
      expect(warn).not.toHaveBeenCalled()

      for (const bad of [
        '-1',
        '-365',
        'abc',
        '30.5',
        '1e5',
        'NaN',
        'Infinity',
        '99999999999999999999',
      ]) {
        expect(parseEventRetentionDays(bad)).toBe(DEFAULT_EVENT_RETENTION_DAYS)
      }
      expect(warn).toHaveBeenCalledTimes(8)
    } finally {
      warn.mockRestore()
    }
  })

  it('prunes events older than 365 days by default in bounded batches and preserves newer events', async () => {
    await clearAllEvents()
    const now = Date.parse('2026-12-24T03:17:00Z')
    const db = createDb(env.DB)

    // 7 expired events (>365 days old) and 3 recent events (<=365 days old).
    const oldIds = Array.from({ length: 7 }, () => crypto.randomUUID())
    const keepIds = Array.from({ length: 3 }, () => crypto.randomUUID())
    for (let i = 0; i < oldIds.length; i++) {
      await db.insert(schema.events).values({
        uuid: oldIds[i] as string,
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: now - (366 + i) * DAY_MS,
      })
    }
    const keepOffsets = [364, 30, 0]
    for (let i = 0; i < keepIds.length; i++) {
      await db.insert(schema.events).values({
        uuid: keepIds[i] as string,
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: now - (keepOffsets[i] as number) * DAY_MS,
      })
    }

    // First run with batchSize=3, maxBatches=2 deletes 6 rows and reports hasMore=true.
    const first = await pruneExpiredEvents({ ...env, EVENT_RETENTION_DAYS: undefined }, now, {
      batchSize: 3,
      maxBatches: 2,
    })
    expect(first).toEqual({
      retentionDays: 365,
      deleted: 6,
      batches: 2,
      hasMore: true,
    })

    // Second run finishes the remaining 1 expired row and leaves all 3 recent rows intact.
    const second = await pruneExpiredEvents({ ...env, EVENT_RETENTION_DAYS: undefined }, now, {
      batchSize: 3,
      maxBatches: 2,
    })
    expect(second).toEqual({
      retentionDays: 365,
      deleted: 1,
      batches: 1,
      hasMore: false,
    })

    const remaining = await db.select({ uuid: schema.events.uuid }).from(schema.events)
    expect(remaining.map((r) => r.uuid).sort()).toEqual([...keepIds].sort())
  })

  it('disables pruning completely when EVENT_RETENTION_DAYS is 0', async () => {
    await clearAllEvents()
    const now = Date.parse('2026-12-24T03:17:00Z')
    const db = createDb(env.DB)
    const ancientId = crypto.randomUUID()
    await db.insert(schema.events).values({
      uuid: ancientId,
      eventType: 1400,
      organizationUuid: orgId,
      eventDate: now - 1000 * DAY_MS,
    })

    const res = await pruneExpiredEvents({ ...env, EVENT_RETENTION_DAYS: '0' }, now)
    expect(res).toEqual({ retentionDays: 0, deleted: 0, batches: 0, hasMore: false })

    const remaining = await db.select({ uuid: schema.events.uuid }).from(schema.events)
    expect(remaining.map((r) => r.uuid)).toEqual([ancientId])
  })

  it('respects custom EVENT_RETENTION_DAYS=30', async () => {
    await clearAllEvents()
    const now = Date.parse('2026-12-24T03:17:00Z')
    const db = createDb(env.DB)
    const olderThan30 = crypto.randomUUID()
    const within30 = crypto.randomUUID()
    await db.insert(schema.events).values([
      {
        uuid: olderThan30,
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: now - 31 * DAY_MS,
      },
      {
        uuid: within30,
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: now - 29 * DAY_MS,
      },
    ])

    const res = await pruneExpiredEvents({ ...env, EVENT_RETENTION_DAYS: '30' }, now)
    expect(res.retentionDays).toBe(30)
    expect(res.deleted).toBe(1)

    const remaining = await db.select({ uuid: schema.events.uuid }).from(schema.events)
    expect(remaining.map((r) => r.uuid)).toEqual([within30])
  })

  it('falls back to 365 days on invalid EVENT_RETENTION_DAYS without mass deleting recent events', async () => {
    await clearAllEvents()
    const now = Date.parse('2026-12-24T03:17:00Z')
    const db = createDb(env.DB)
    const recentId = crypto.randomUUID()
    const expiredId = crypto.randomUUID()
    await db.insert(schema.events).values([
      {
        uuid: recentId,
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: now - 10 * DAY_MS,
      },
      {
        uuid: expiredId,
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: now - 400 * DAY_MS,
      },
    ])

    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const res = await pruneExpiredEvents({ ...env, EVENT_RETENTION_DAYS: 'not-a-number' }, now)
      expect(res.retentionDays).toBe(365)
      expect(res.deleted).toBe(1)
      expect(warn).toHaveBeenCalled()
    } finally {
      warn.mockRestore()
    }

    const remaining = await db.select({ uuid: schema.events.uuid }).from(schema.events)
    expect(remaining.map((r) => r.uuid)).toEqual([recentId])
  })

  it('preserves org_integrations cursor delivery even when all existing events are pruned', async () => {
    await clearAllEvents()
    const now = Date.parse('2026-12-24T03:17:00Z')
    const db = createDb(env.DB)

    const hook = await owner.json(integrationsUrl(), 'POST', {
      type: 'webhook',
      name: 'F20 Cursor Safety Hook',
      config: { url: 'https://f20-cursor.example.com/hook' },
    })

    const sentIds: string[] = []
    const fetcher = async (_input: RequestInfo | URL, init?: RequestInit) => {
      sentIds.push((JSON.parse(String(init?.body)) as { id: string }).id)
      return new Response('ok', { status: 200 })
    }

    try {
      // Insert old events and deliver them so cursor advances past their rowids.
      const oldEvent1 = crypto.randomUUID()
      const oldEvent2 = crypto.randomUUID()
      await db.insert(schema.events).values([
        {
          uuid: oldEvent1,
          eventType: 1400,
          organizationUuid: orgId,
          eventDate: now - 400 * DAY_MS,
        },
        {
          uuid: oldEvent2,
          eventType: 1400,
          organizationUuid: orgId,
          eventDate: now - 399 * DAY_MS,
        },
      ])
      expect(await deliverIntegrations(env, { resolve: publicDns, fetcher, now })).toBe(2)
      expect(sentIds).toEqual([oldEvent1, oldEvent2])

      const [beforePrune] = await db
        .select({ cursor: schema.orgIntegrations.cursor })
        .from(schema.orgIntegrations)
        .where(eq(schema.orgIntegrations.uuid, hook.id))
      expect(beforePrune?.cursor).toBeGreaterThan(0)

      // Prune all expired events, emptying the table. Cursor must clamp atomically to 0.
      const pruned = await pruneExpiredEvents({ ...env, EVENT_RETENTION_DAYS: '365' }, now)
      expect(pruned.deleted).toBe(2)

      const [afterPrune] = await db
        .select({ cursor: schema.orgIntegrations.cursor })
        .from(schema.orgIntegrations)
        .where(eq(schema.orgIntegrations.uuid, hook.id))
      expect(afterPrune?.cursor).toBe(0)

      // Insert a brand-new event (SQLite reuses rowid 1) before deliverIntegrations runs.
      // Because the cursor was clamped atomically, the new event is delivered and nothing replays.
      const freshEvent = crypto.randomUUID()
      await db.insert(schema.events).values({
        uuid: freshEvent,
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: now + 1000,
      })

      sentIds.length = 0
      expect(
        await deliverIntegrations(env, { resolve: publicDns, fetcher, now: now + 60_000 }),
      ).toBe(1)
      expect(sentIds).toEqual([freshEvent])
    } finally {
      await owner.call(`${integrationsUrl()}/${hook.id}`, 'DELETE')
    }
  })
})

describe('F-20: scalable and resumable backup pagination', () => {
  const TEST_TABLE = 'zz_f20_backup_test'
  const ROW_COUNT = 650

  beforeAll(async () => {
    await env.DB.exec(
      `CREATE TABLE ${TEST_TABLE} (id INTEGER PRIMARY KEY, label TEXT, payload TEXT)`,
    )
    const stmts = Array.from({ length: ROW_COUNT }, (_, i) =>
      env.DB.prepare(`INSERT INTO ${TEST_TABLE} (id, label, payload) VALUES (?, ?, ?)`).bind(
        i + 1,
        `item-${i + 1}`,
        `value-${i + 1}`,
      ),
    )
    for (let i = 0; i < stmts.length; i += 100) await env.DB.batch(stmts.slice(i, i + 100))
  })

  afterAll(async () => {
    await env.DB.exec(`DROP TABLE IF EXISTS ${TEST_TABLE}`)
    await env.ATTACHMENTS.delete(BACKUP_CHECKPOINT_KEY)
  })

  it('uses an increased default PAGE_SIZE of 2000 rows', () => {
    expect(PAGE_SIZE).toBe(2000)
  })

  it('checkpoints when hitting a low query cap and completes cleanly across invocations with all rows intact', async () => {
    await env.ATTACHMENTS.delete(BACKUP_CHECKPOINT_KEY)
    const start = new Date('2026-12-24T03:17:00Z')

    // No pending checkpoint -> resumeBackupIfPending returns null without running a backup.
    expect(await resumeBackupIfPending(env, start)).toBeNull()

    // Inject a tight per-invocation query cap (8 queries) and small page size (100 rows) so the
    // export spans multiple invocations including mid-table checkpoints on zz_f20_backup_test.
    const first = await runBackup(env, start, { pageSize: 100, maxQueries: 8 })
    expect(first.completed).toBe(false)
    expect(first.deleted).toBe(0)

    // Checkpoint exists in R2 and manifest.json does not exist yet.
    const cpObj = await env.ATTACHMENTS.get(BACKUP_CHECKPOINT_KEY)
    expect(cpObj).not.toBeNull()
    const cp = JSON.parse((await cpObj?.text()) ?? '{}') as BackupCheckpoint
    expect(cp.prefix).toBe(first.prefix)
    expect(await env.ATTACHMENTS.get(`${first.prefix}manifest.json`)).toBeNull()

    // Resume on subsequent invocations until complete.
    let current = first
    let invocations = 1
    while (!current.completed) {
      expect(invocations).toBeLessThan(30)
      const nextTime = new Date(start.getTime() + invocations * 60 * 60 * 1000)
      const resumed = await resumeBackupIfPending(env, nextTime, { pageSize: 100, maxQueries: 8 })
      expect(resumed).not.toBeNull()
      current = resumed as typeof first
      invocations++
    }

    expect(invocations).toBeGreaterThan(2)
    expect(current.completed).toBe(true)
    expect(current.prefix).toBe(first.prefix)
    expect(await env.ATTACHMENTS.get(BACKUP_CHECKPOINT_KEY)).toBeNull()

    // Verify final manifest and every exported row of zz_f20_backup_test.
    const manifestObj = await env.ATTACHMENTS.get(`${first.prefix}manifest.json`)
    expect(manifestObj).not.toBeNull()
    const manifest = JSON.parse((await manifestObj?.text()) ?? '{}') as {
      version: number
      tables: {
        name: string
        rows: number
        parts: { key: string; rows: number; bytes: number; sha256: string }[]
      }[]
    }
    expect(manifest.version).toBe(2)

    const t = manifest.tables.find((x) => x.name === TEST_TABLE)
    expect(t).toBeDefined()
    expect(t?.rows).toBe(ROW_COUNT)

    const exportedRows: Record<string, unknown>[] = []
    for (const part of t?.parts ?? []) {
      const bytes = new Uint8Array(
        (await (await env.ATTACHMENTS.get(part.key))?.arrayBuffer()) ?? new ArrayBuffer(0),
      )
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
      const sha = Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('')
      expect(sha).toBe(part.sha256)
      exportedRows.push(...(await readJsonl(part.key)))
    }

    expect(exportedRows).toHaveLength(ROW_COUNT)
    expect(exportedRows.map((r) => r.id)).toEqual(
      Array.from({ length: ROW_COUNT }, (_, i) => i + 1),
    )
  })

  it('discards a stale checkpoint, removes its partial objects and starts a fresh backup', async () => {
    await env.ATTACHMENTS.delete(BACKUP_CHECKPOINT_KEY)
    const stalePrefix = 'backups/2026-12-20/run-1797736620/'
    await env.ATTACHMENTS.put(`${stalePrefix}users.0001.jsonl`, '{"uuid":"stale"}\n')
    const staleCheckpoint: BackupCheckpoint = {
      version: 2,
      prefix: stalePrefix,
      startedAt: '2026-12-20T03:17:00.000Z',
      updatedAt: '2026-12-20T03:17:00.000Z',
      tableNames: ['users'],
      tableIndex: 0,
      afterRowid: -1,
      completedTables: [],
      currentParts: [],
      currentRows: 0,
    }
    await env.ATTACHMENTS.put(BACKUP_CHECKPOINT_KEY, JSON.stringify(staleCheckpoint))

    const now = new Date('2026-12-24T03:17:00Z')
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const res = await runBackup(env, now)
      expect(res.completed).toBe(true)
      expect(res.prefix).not.toBe(stalePrefix)
      expect(await env.ATTACHMENTS.get(`${stalePrefix}users.0001.jsonl`)).toBeNull()
      expect(await env.ATTACHMENTS.get(BACKUP_CHECKPOINT_KEY)).toBeNull()
      expect(await env.ATTACHMENTS.get(`${res.prefix}manifest.json`)).not.toBeNull()
      expect(warn).toHaveBeenCalled()
    } finally {
      warn.mockRestore()
    }
  })

  it('daily scheduled cron prunes expired events before backing up', async () => {
    await clearAllEvents()
    await env.ATTACHMENTS.delete(BACKUP_CHECKPOINT_KEY)
    const now = new Date('2026-12-24T03:17:00Z')
    const db = createDb(env.DB)
    const expiredId = crypto.randomUUID()
    const recentId = crypto.randomUUID()
    await db.insert(schema.events).values([
      {
        uuid: expiredId,
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: now.getTime() - 400 * DAY_MS,
      },
      {
        uuid: recentId,
        eventType: 1400,
        organizationUuid: orgId,
        eventDate: now.getTime() - 5 * DAY_MS,
      },
    ])

    const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext
    const controller = {
      scheduledTime: now.getTime(),
      cron: BACKUP_CRON,
      type: 'scheduled',
      noRetry() {},
    } as ScheduledController

    await scheduled(controller, env, ctx)

    const remaining = await db.select({ uuid: schema.events.uuid }).from(schema.events)
    expect(remaining.map((r) => r.uuid)).toEqual([recentId])
  })
})
