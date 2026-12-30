import { env } from 'cloudflare:workers'
import { afterEach, describe, expect, it } from 'vitest'
import {
  BACKUP_CHECKPOINT_KEY,
  BACKUP_CRON,
  type BackupCheckpoint,
  FREE_CRON_QUERIES,
  listTables,
  type Manifest,
  queryLimit,
  resumeBackupIfPending,
  runFreeBackupStep,
} from '../src/backup'
import { FREE_MAINTENANCE_CRON, HOURLY_CRON } from '../src/backup-schedule'
import { LEASE_MS } from '../src/github-sync/engine'
import { DELIVERY_CRON } from '../src/integrations/deliver'
import { CLAIM_LEASE_MS, RequestStatus } from '../src/pam/constants'
import { minuteCronHasWork, scheduled } from '../src/scheduled'
import { countStatements } from './statement-count'

const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext
const now = Date.parse('2026-10-01T03:17:00Z')
const free = { ...env, WORKERS_FREE: 'true' }

async function tick(cron: string, scheduledTime = now) {
  const meter = countStatements(env.DB)
  // Meter both sides of the RPC. The real object binding is exercised separately.
  const bindings = { ...free, DB: meter.db }
  bindings.BACKUP_RUNNER = {
    getByName: () => ({ run: (time: number) => runFreeBackupStep(bindings, time) }),
  } as unknown as DurableObjectNamespace
  await scheduled({ cron, scheduledTime } as ScheduledController, bindings, ctx)
  return meter.used()
}

const run = (sql: string, ...values: unknown[]) =>
  env.DB.prepare(sql)
    .bind(...values)
    .run()
const due = () => minuteCronHasWork(env, now)
const org = `INSERT INTO organizations (uuid, name, billing_email, created_at, updated_at, secrets_revision_date)
  VALUES ('o', 'test', 'owner@example.com', 0, 0, 1)`

describe('one statement on the idle minute trigger', () => {
  afterEach(async () => {
    await run("DELETE FROM organizations WHERE uuid = 'o'")
    await run("DELETE FROM users WHERE uuid = 'u'")
    await run("DELETE FROM gh_actions_sync_runs WHERE uuid = 's'")
  })

  it('runs no other phase on an empty database and falls back to the sweepers on probe failure', async () => {
    expect(await tick(DELIVERY_CRON)).toBe(1)
    let attempts = 0
    const db = {
      prepare(sql: string) {
        if (++attempts === 1) throw new Error('schema in transition')
        return env.DB.prepare(sql)
      },
      batch: env.DB.batch.bind(env.DB),
    } as D1Database
    await scheduled(
      { cron: DELIVERY_CRON, scheduledTime: now } as ScheduledController,
      { ...free, DB: db },
      ctx,
    )
    expect(attempts).toBeGreaterThan(1)
  })

  it('does not suppress lease starts and expiry, abandoned claims or overdue rotations', async () => {
    await run(org)
    await run(`INSERT INTO users (uuid, email, name, password_hash, salt, password_iterations, akey, security_stamp, created_at, updated_at)
      VALUES ('u', 'test@example.com', 'test', 'h', 's', 1, 'k', 'st', 0, 0)`)
    await run(`INSERT INTO ciphers (uuid, organization_uuid, atype, name, data, created_at, updated_at)
      VALUES ('c', 'o', 1, 'name', '{}', 0, 0)`)
    await run(`INSERT INTO pam_access_requests (uuid, organization_uuid, cipher_uuid, collection_uuid,
      rule_uuid, requester_uuid, duration_seconds, submitted_at, expires_at, created_at, updated_at)
      VALUES ('r','o','c','collection','rule','u',60,0,0,0,0)`)
    expect(await due()).toBe(true)
    expect(await tick(DELIVERY_CRON)).toBeGreaterThan(1)
    expect(await env.DB.prepare('SELECT status FROM pam_access_requests').first('status')).toBe(
      RequestStatus.Expired,
    )
    await run('UPDATE pam_access_requests SET status = ?', RequestStatus.Approved)
    await run(
      `INSERT INTO pam_leases (uuid, request_uuid, organization_uuid, cipher_uuid, collection_uuid,
      requester_uuid, not_before, not_after, created_at) VALUES ('l','r','o','c','collection','u',?,?,0)`,
      now,
      now + 1,
    )
    expect(await due()).toBe(true)
    await run('UPDATE pam_leases SET start_notified_at = ?', now)
    expect(await due()).toBe(false)
    expect(await minuteCronHasWork(env, now + 1)).toBe(true)
    await run(
      "INSERT INTO pam_target_systems (uuid,organization_uuid,name,method,created_at,updated_at) VALUES ('t','o','target',0,0,0)",
    )
    await run(
      `INSERT INTO pam_rotation_configs (uuid,organization_uuid,cipher_uuid,target_system_uuid,
      sealed_data,wrapped_key,created_at,updated_at,next_rotation_at) VALUES ('cfg','o','c','t','data','key',0,0,?)`,
      now,
    )
    expect(await due()).toBe(true)
    await run('UPDATE pam_rotation_configs SET next_rotation_at = NULL, rotate_after_job = 1')
    expect(await due()).toBe(true)
    await run('UPDATE pam_rotation_configs SET rotate_after_job = 0')
    await run(
      `INSERT INTO pam_rotation_jobs (uuid,config_uuid,organization_uuid,target_system_uuid,
      source,status,claimed_at,next_claimable_at,expires_at,created_at) VALUES ('j','cfg','o','t',0,1,?,0,?,0)`,
      now - CLAIM_LEASE_MS + 1,
      now + 1,
    )
    expect(await due()).toBe(false)
    await run('UPDATE pam_rotation_jobs SET claimed_at = ?', now - CLAIM_LEASE_MS)
    expect(await due()).toBe(true)
    await run('UPDATE pam_rotation_jobs SET status = 0, expires_at = ?', now)
    expect(await due()).toBe(true)
  })

  it('checks event cursors, pending syncs, leases, backoff and recovery without outbound calls', async () => {
    await run(org)
    await run(`INSERT INTO org_integrations (uuid,organization_uuid,atype,name,config,sealed_secrets,created_at,updated_at)
      VALUES ('i','o','test','name','{}','sealed',0,0)`)
    expect(await due()).toBe(false)
    await run(
      "INSERT INTO events (uuid,event_type,organization_uuid,event_date) VALUES ('e',1000,'o',0)",
    )
    expect(await due()).toBe(true)
    await run('UPDATE org_integrations SET cursor = (SELECT max(rowid) FROM events)')
    expect(await due()).toBe(false)
    await run('DELETE FROM events')
    expect(await due()).toBe(true)
    await run('UPDATE org_integrations SET next_attempt_at = ?', now + 1)
    await run(`INSERT INTO gh_actions_sync_targets (uuid,organization_uuid,name,scope,owner,mappings,
      sealed_credentials,sync_on_change,created_at,updated_at) VALUES ('g','o','test','repo','test','[]','sealed',1,0,0)`)
    expect(await due()).toBe(true)
    await run('UPDATE gh_actions_sync_targets SET failure_count = 1, next_run_at = ?', now + 1)
    expect(await due()).toBe(false)
    await run('UPDATE gh_actions_sync_targets SET last_synced_revision = 1, next_run_at = ?', now)
    expect(await due()).toBe(true)
    await run('UPDATE gh_actions_sync_targets SET lease_until = ?', now + 1)
    expect(await due()).toBe(false)
    await run(
      `INSERT INTO gh_actions_sync_runs (uuid,organization_uuid,target_uuid,trigger,status,started_at)
      VALUES ('s','o','g','scheduled','started',?)`,
      now - LEASE_MS,
    )
    expect(await due()).toBe(true)
    await run("UPDATE gh_actions_sync_runs SET status = 'succeeded'")
    await run(
      "INSERT INTO sm_projects (uuid,organization_uuid,name,created_at,updated_at) VALUES ('p','o','test',0,0)",
    )
    await run(
      `INSERT INTO sm_doppler_sync_configs (uuid,organization_uuid,project_uuid,name,doppler_project,
      doppler_config,sealed_secrets,created_at,updated_at,next_sync_at)
      VALUES ('d','o','p','test','test','test','sealed',0,0,?)`,
      now,
    )
    expect(await due()).toBe(true)
    await run('UPDATE sm_doppler_sync_configs SET lease_until = ?', now + 1)
    expect(await due()).toBe(false)
  })
})

describe('scheduled backup budgets', () => {
  it('validates limits against the plan and preserves the paid defaults', () => {
    for (const invalid of ['1', '01', '02', '2.0', '4e1', '33', '500', '-3', 'NaN']) {
      expect(queryLimit({ ...free, BACKUP_MAX_QUERIES: invalid }, 600)).toBe(32)
    }
    expect(queryLimit({ ...free, BACKUP_MAX_QUERIES: '17' }, 600)).toBe(17)
    expect(queryLimit(env, 600)).toBe(600)
    expect(queryLimit(env, 400)).toBe(400)
  })

  it('runs the Free export over RPC and keeps maintenance separate from each resume', async () => {
    const invoke = (cron: string, scheduledTime: number) =>
      scheduled({ cron, scheduledTime } as ScheduledController, free, ctx)
    await invoke(HOURLY_CRON, now - 3_600_000)
    expect(await env.ATTACHMENTS.head(BACKUP_CHECKPOINT_KEY)).toBeNull()
    await invoke(HOURLY_CRON, now)
    const first = await env.ATTACHMENTS.head(BACKUP_CHECKPOINT_KEY)
    expect(first).toBeTruthy()
    await invoke(FREE_MAINTENANCE_CRON, now + 1_800_000)
    expect((await env.ATTACHMENTS.head(BACKUP_CHECKPOINT_KEY))?.etag).toBe(first?.etag)
    await invoke(HOURLY_CRON, now + 3_600_000)
    expect((await env.ATTACHMENTS.head(BACKUP_CHECKPOINT_KEY))?.etag).not.toBe(first?.etag)
    await invoke(HOURLY_CRON, now + 7_200_000)
    expect(await env.ATTACHMENTS.head(BACKUP_CHECKPOINT_KEY)).toBeNull()
    const objects = await env.ATTACHMENTS.list({ prefix: 'backups/' })
    expect(objects.objects.filter((o) => o.key.endsWith('/manifest.json'))).toHaveLength(1)
  })

  it('includes retention and guarded legacy writes and publishes one complete manifest', async () => {
    await run(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<3000)
      INSERT INTO events (uuid,event_type,event_date) SELECT 'e'||i,1000,0 FROM n`)
    await run(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<35)
      INSERT INTO users (uuid,email,name,password_hash,salt,password_iterations,akey,security_stamp,api_key,created_at,updated_at)
      SELECT 'u'||i,i||'@example.com','test','h','s',1,'k','st','legacy-'||i,0,0 FROM n`)
    const tables = await listTables(env.DB)
    const daily = await tick(BACKUP_CRON)
    expect(daily).toBeGreaterThan(0)
    expect(daily).toBeLessThanOrEqual(FREE_CRON_QUERIES)
    expect(await env.DB.prepare('SELECT count(*) FROM events').first('count(*)')).toBe(0)
    const saved = await env.ATTACHMENTS.get(BACKUP_CHECKPOINT_KEY)
    if (!saved) throw new Error('No checkpoint')
    const { prefix } = await saved.json<BackupCheckpoint>()
    const key = `${prefix}manifest.json`
    expect(await env.ATTACHMENTS.head(key)).toBeNull()
    expect(await resumeBackupIfPending(free, new Date(now), { maxQueries: 1 })).toBeNull()
    expect((await env.ATTACHMENTS.head(BACKUP_CHECKPOINT_KEY))?.etag).toBe(saved?.etag)
    for (let hour = 1; hour < 24; hour++) {
      const used = await tick(HOURLY_CRON, now + hour * 3_600_000)
      expect(used).toBeGreaterThan(0)
      expect(used).toBeLessThanOrEqual(FREE_CRON_QUERIES)
      if (!(await env.ATTACHMENTS.head(BACKUP_CHECKPOINT_KEY))) break
      expect(await env.ATTACHMENTS.head(key)).toBeNull()
    }
    expect(await env.ATTACHMENTS.head(BACKUP_CHECKPOINT_KEY)).toBeNull()
    const manifest = await (await env.ATTACHMENTS.get(key))?.json<Manifest>()
    expect(manifest?.tables.map((t) => t.name)).toEqual(tables)
    const users = manifest?.tables.find((t) => t.name === 'users')
    expect(users?.rows).toBe(35)
    const ids = new Set<string>()
    for (const part of users?.parts ?? []) {
      const lines = await (await env.ATTACHMENTS.get(part.key))?.text()
      expect(lines).not.toContain('legacy-')
      for (const line of lines?.trim().split('\n') ?? []) ids.add(JSON.parse(line).uuid)
    }
    expect(ids.size).toBe(35)
    expect(
      await env.DB.prepare("SELECT count(*) AS n FROM users WHERE api_key LIKE 'legacy-%'").first(
        'n',
      ),
    ).toBe(0)
  })
})
