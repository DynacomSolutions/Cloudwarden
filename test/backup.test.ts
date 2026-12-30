import { env } from 'cloudflare:workers'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  BACKUP_CRON,
  backupQueryLimit,
  EXCLUDED_TABLES,
  exportDatabase,
  listTables,
  pruneBackups,
  runBackup,
} from '../src/backup'
import { scheduled } from '../src/scheduled'

const NOW = new Date('2026-10-01T03:17:00Z')

async function readJsonl(key: string) {
  const text = await (await env.ATTACHMENTS.get(key))?.text()
  return (text ?? '')
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l) as Record<string, unknown>)
}

describe('D1 export to R2', () => {
  it('accepts a bounded deployment D1 query budget and rejects invalid values', () => {
    expect(backupQueryLimit('32', 400)).toBe(32)
    expect(backupQueryLimit(undefined, 400)).toBe(400)
    expect(backupQueryLimit('0', 400)).toBe(400)
    expect(backupQueryLimit('1001', 400)).toBe(400)
    expect(backupQueryLimit('not-a-number', 400)).toBe(400)
  })

  beforeAll(async () => {
    await env.DB.exec(
      'CREATE TABLE zz_backup_test (id INTEGER PRIMARY KEY, label TEXT, n REAL, b BLOB)',
    )
    const stmts = Array.from({ length: 1203 }, (_, i) =>
      env.DB.prepare('INSERT INTO zz_backup_test (id, label, n, b) VALUES (?, ?, ?, ?)').bind(
        i + 1,
        i === 0 ? "it's" : `row ${i}`,
        i / 2,
        i === 1 ? new Uint8Array([1, 2, 3]) : null,
      ),
    )
    for (let i = 0; i < stmts.length; i += 100) await env.DB.batch(stmts.slice(i, i + 100))
  })
  afterAll(async () => {
    await env.DB.exec('DROP TABLE zz_backup_test')
  })

  it('lists every table except migrations bookkeeping and ephemeral auth state', async () => {
    const tables = await listTables(env.DB)
    expect(tables).toContain('users')
    expect(tables).toContain('zz_backup_test')
    expect(tables).not.toContain('d1_migrations')
    for (const t of EXCLUDED_TABLES) expect(tables).not.toContain(t)
  })

  it('exports all rows across pages and part files with a manifest', async () => {
    // Tiny part size forces many parts, proving no whole-table buffering.
    const { prefix, manifest } = await exportDatabase(env.DB, env.ATTACHMENTS, NOW, 100, 4096)
    expect(prefix).toMatch(/^backups\/2026-10-01\/run-1790824620-[0-9a-f]+\/$/)
    const t = manifest.tables.find((x) => x.name === 'zz_backup_test')
    expect(t?.rows).toBe(1203)
    expect(t?.parts.length ?? 0).toBeGreaterThan(3)
    for (const p of t?.parts ?? []) expect(p.bytes).toBeLessThan(4096 + 200)
    const rows: Record<string, unknown>[] = []
    for (const p of t?.parts ?? []) {
      const bytes = new Uint8Array(
        (await (await env.ATTACHMENTS.get(p.key))?.arrayBuffer()) ?? new ArrayBuffer(0),
      )
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
      expect(Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('')).toBe(p.sha256)
      rows.push(...(await readJsonl(p.key)))
    }
    expect(rows.length).toBe(1203)
    expect(rows[0]).toEqual({ id: 1, label: "it's", n: 0, b: null })
    expect(rows[1]?.b).toEqual({ $blob: 'AQID' })
    expect(rows.at(-1)?.id).toBe(1203)
    expect('__rowid' in (rows[0] ?? {})).toBe(false)
    expect(t?.parts.reduce((n, p) => n + p.rows, 0)).toBe(1203)

    const stored = JSON.parse(
      (await (await env.ATTACHMENTS.get(`${prefix}manifest.json`))?.text()) ?? '{}',
    )
    expect(stored.version).toBe(2)
    expect(stored.tables.length).toBe(manifest.tables.length)
  })

  it('writes no parts for empty tables', async () => {
    const { manifest } = await exportDatabase(env.DB, env.ATTACHMENTS, NOW)
    expect(manifest.tables.find((t) => t.name === 'folders')?.parts).toEqual([])
  })

  it('redacts the email change token, encrypts legacy secrets and omits auth requests', async () => {
    const now = Date.now()
    await env.DB.prepare(
      "INSERT INTO users (uuid, email, name, password_hash, salt, password_iterations, akey, security_stamp, totp_recover, api_key, email_new_token, created_at, updated_at) VALUES ('u-bk2', 'bk2@example.com', 'n', 'h', 's', 1, 'k', 'st', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 'LEGACYAPIKEY0123456789', 'TOKEN123456', ?, ?)",
    )
      .bind(now, now)
      .run()
    try {
      const { manifest } = await exportDatabase(
        env.DB,
        env.ATTACHMENTS,
        NOW,
        500,
        5 * 1024 * 1024,
        env,
      )
      expect(manifest.tables.map((t) => t.name)).not.toContain('auth_requests')
      const part = manifest.tables.find((t) => t.name === 'users')?.parts[0]
      const text = (await (await env.ATTACHMENTS.get(part?.key ?? ''))?.text()) ?? ''
      expect(text).not.toContain('TOKEN123456')
      expect(text).not.toContain('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')
      expect(text).not.toContain('LEGACYAPIKEY0123456789')
      const stored = await env.DB.prepare(
        "SELECT totp_recover r, api_key k FROM users WHERE uuid = 'u-bk2'",
      ).first<{ r: string; k: string }>()
      expect(stored?.r).toMatch(/^v1\./)
      expect(stored?.k).toMatch(/^v1\./)
    } finally {
      await env.DB.prepare("DELETE FROM users WHERE uuid = 'u-bk2'").run()
    }
  })

  it('redacts device credentials', async () => {
    const now = Date.now()
    await env.DB.prepare(
      "INSERT INTO users (uuid, email, name, password_hash, salt, password_iterations, akey, security_stamp, created_at, updated_at) VALUES ('u-bk', 'bk@example.com', 'n', 'h', 's', 1, 'k', 'st', ?, ?)",
    )
      .bind(now, now)
      .run()
    await env.DB.prepare(
      "INSERT INTO devices (uuid, user_uuid, name, type, identifier, push_token, refresh_token, twofactor_remember, created_at, updated_at) VALUES ('d-bk', 'u-bk', 'dev', 1, 'ident-bk', 'PUSHSECRET', 'REFRESHSECRET', 'REMEMBERSECRET', ?, ?)",
    )
      .bind(now, now)
      .run()
    try {
      const { manifest } = await exportDatabase(env.DB, env.ATTACHMENTS, NOW)
      const part = manifest.tables.find((t) => t.name === 'devices')?.parts[0]
      const text = (await (await env.ATTACHMENTS.get(part?.key ?? ''))?.text()) ?? ''
      expect(text).not.toContain('SECRET')
      const row = JSON.parse(text.trim().split('\n')[0] ?? '{}')
      expect(row).toMatchObject({
        uuid: 'd-bk',
        refresh_token: '',
        push_token: null,
        twofactor_remember: null,
      })
    } finally {
      await env.DB.exec("DELETE FROM users WHERE uuid = 'u-bk'")
    }
  })

  it('seals legacy 2FA secrets when env is passed and redacts unsealed 2FA secrets without env', async () => {
    const now = Date.now()
    const totpSeed = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
    const duoSecret = 'd'.repeat(40)
    const orgDuoSecret = 'e'.repeat(40)
    await env.DB.prepare(
      "INSERT INTO users (uuid, email, name, password_hash, salt, password_iterations, akey, security_stamp, created_at, updated_at) VALUES ('u-bk-2fa', 'bk-2fa@example.com', 'n', 'h', 's', 1, 'k', 'st', ?, ?)",
    )
      .bind(now, now)
      .run()
    await env.DB.prepare(
      "INSERT INTO organizations (uuid, name, billing_email, created_at, updated_at) VALUES ('o-bk-2fa', 'Org', 'o@example.com', ?, ?)",
    )
      .bind(now, now)
      .run()
    await env.DB.prepare(
      "INSERT INTO twofactor (uuid, user_uuid, atype, enabled, data, last_used) VALUES ('tf-bk-totp', 'u-bk-2fa', 0, 1, ?, 0), ('tf-bk-duo', 'u-bk-2fa', 2, 1, ?, 0)",
    )
      .bind(
        JSON.stringify({ key: totpSeed }),
        JSON.stringify({
          host: 'api-12345678.duosecurity.com',
          clientId: 'DIABCDEFGHIJKLMNOPQR',
          clientSecret: duoSecret,
        }),
      )
      .run()
    await env.DB.prepare(
      "INSERT INTO organization_twofactor (uuid, organization_uuid, atype, enabled, data) VALUES ('otf-bk-duo', 'o-bk-2fa', 6, 1, ?)",
    )
      .bind(
        JSON.stringify({
          host: 'api-12345678.duosecurity.com',
          clientId: 'DIABCDEFGHIJKLMNOPQR',
          clientSecret: orgDuoSecret,
        }),
      )
      .run()
    try {
      // Without env, plaintext 2FA secrets are redacted before export.
      const redacted = await exportDatabase(env.DB, env.ATTACHMENTS, NOW)
      const tfPart = redacted.manifest.tables.find((t) => t.name === 'twofactor')?.parts[0]
      const otfPart = redacted.manifest.tables.find((t) => t.name === 'organization_twofactor')
        ?.parts[0]
      const tfText = (await (await env.ATTACHMENTS.get(tfPart?.key ?? ''))?.text()) ?? ''
      const otfText = (await (await env.ATTACHMENTS.get(otfPart?.key ?? ''))?.text()) ?? ''
      expect(tfText).not.toContain(totpSeed)
      expect(tfText).not.toContain(duoSecret)
      expect(otfText).not.toContain(orgDuoSecret)

      // With env, legacy plaintext 2FA rows are sealed in-place before export.
      const sealed = await exportDatabase(
        env.DB,
        env.ATTACHMENTS,
        new Date(NOW.getTime() + 1000),
        500,
        5 * 1024 * 1024,
        env,
      )
      const tfPart2 = sealed.manifest.tables.find((t) => t.name === 'twofactor')?.parts[0]
      const otfPart2 = sealed.manifest.tables.find((t) => t.name === 'organization_twofactor')
        ?.parts[0]
      const tfText2 = (await (await env.ATTACHMENTS.get(tfPart2?.key ?? ''))?.text()) ?? ''
      const otfText2 = (await (await env.ATTACHMENTS.get(otfPart2?.key ?? ''))?.text()) ?? ''
      expect(tfText2).not.toContain(totpSeed)
      expect(tfText2).not.toContain(duoSecret)
      expect(otfText2).not.toContain(orgDuoSecret)

      const totpRow = await env.DB.prepare(
        "SELECT data FROM twofactor WHERE uuid = 'tf-bk-totp'",
      ).first<{ data: string }>()
      const duoRow = await env.DB.prepare(
        "SELECT data FROM twofactor WHERE uuid = 'tf-bk-duo'",
      ).first<{ data: string }>()
      const orgDuoRow = await env.DB.prepare(
        "SELECT data FROM organization_twofactor WHERE uuid = 'otf-bk-duo'",
      ).first<{ data: string }>()
      expect((JSON.parse(totpRow?.data ?? '{}') as { key?: string }).key).toMatch(/^v1\./)
      expect((JSON.parse(duoRow?.data ?? '{}') as { clientSecret?: string }).clientSecret).toMatch(
        /^v1\./,
      )
      expect(
        (JSON.parse(orgDuoRow?.data ?? '{}') as { clientSecret?: string }).clientSecret,
      ).toMatch(/^v1\./)
    } finally {
      await env.DB.prepare("DELETE FROM twofactor WHERE user_uuid = 'u-bk-2fa'").run()
      await env.DB.prepare(
        "DELETE FROM organization_twofactor WHERE organization_uuid = 'o-bk-2fa'",
      ).run()
      await env.DB.prepare("DELETE FROM organizations WHERE uuid = 'o-bk-2fa'").run()
      await env.DB.prepare("DELETE FROM users WHERE uuid = 'u-bk-2fa'").run()
    }
  })

  it('a failed run leaves no parts under its run prefix', async () => {
    const later = new Date(NOW.getTime() + 60_000)
    const prefixBase = 'backups/2026-10-01/run-1790824680-'
    const failing = {
      prepare: (sql: string) => {
        if (sql.includes('zz_backup_test') && sql.includes('rowid >')) throw new Error('boom')
        return env.DB.prepare(sql)
      },
    } as unknown as D1Database
    await expect(exportDatabase(failing, env.ATTACHMENTS, later)).rejects.toThrow('boom')
    const left = (await env.ATTACHMENTS.list({ prefix: prefixBase })).objects.map((o) => o.key)
    expect(left).toEqual([])
  })

  it('prunes backups older than 14 days and keeps the rest', async () => {
    for (const d of ['2026-09-10', '2026-09-17', '2026-09-18', '2026-09-30']) {
      await env.ATTACHMENTS.put(`backups/${d}/run-1/manifest.json`, '{}')
      await env.ATTACHMENTS.put(`backups/${d}/run-1/users.0001.jsonl`, '')
    }
    await env.ATTACHMENTS.put('attachments/keep-me', 'x')
    const deleted = await pruneBackups(env.ATTACHMENTS, NOW)
    expect(deleted).toBe(4)
    const keys = (await env.ATTACHMENTS.list({ prefix: 'backups/' })).objects.map((o) => o.key)
    expect(keys).toContain('backups/2026-09-18/run-1/manifest.json')
    expect(keys).toContain('backups/2026-09-30/run-1/users.0001.jsonl')
    expect(
      keys.some((k) => k.startsWith('backups/2026-09-10/') || k.startsWith('backups/2026-09-17/')),
    ).toBe(false)
    expect(await env.ATTACHMENTS.get('attachments/keep-me')).not.toBeNull()
  })

  const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext
  const controller = (cron: string) =>
    ({ scheduledTime: NOW.getTime(), cron, type: 'scheduled', noRetry() {} }) as ScheduledController
  const brokenEnv = {
    ...env,
    DB: {
      prepare: () => {
        throw new Error('db down')
      },
    },
  } as unknown as typeof env

  it('the daily cron awaits the export so failures surface', async () => {
    await expect(scheduled(controller(BACKUP_CRON), brokenEnv, ctx)).rejects.toThrow('db down')
  })

  it('the hourly cron runs the purge and never a backup', async () => {
    // Purge failures are logged, never thrown; no backup is attempted on the hourly trigger.
    await expect(scheduled(controller('17 * * * *'), brokenEnv, ctx)).resolves.toBeUndefined()
  })

  it('runBackup reports totals', async () => {
    const res = await runBackup(env, NOW)
    expect(res.prefix).toMatch(/^backups\/2026-10-01\/run-1790824620-[0-9a-f]+\/$/)
    expect(res.rows).toBeGreaterThanOrEqual(1203)
  })
})
