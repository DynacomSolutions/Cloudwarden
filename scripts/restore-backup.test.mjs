import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildStatements,
  chunk,
  DEFER_FK_PRAGMA,
  insertStatement,
  RESET_INTEGRATION_CURSORS_SQL,
} from './restore-backup.mjs'

const MIGRATIONS_DIR = fileURLToPath(new URL('../migrations', import.meta.url))

// files: { table: [part text, ...] }
function makeBackup(files) {
  const dir = mkdtempSync(join(tmpdir(), 'cw-backup-'))
  const tables = []
  for (const [name, texts] of Object.entries(files)) {
    const parts = texts.map((text, i) => {
      const file = `${name}.${String(i + 1).padStart(4, '0')}.jsonl`
      writeFileSync(join(dir, file), text)
      return {
        key: `backups/2026-10-01/run-1/${file}`,
        rows: text.split('\n').filter(Boolean).length,
        bytes: text.length,
        sha256: createHash('sha256').update(text).digest('hex'),
      }
    })
    tables.push({ name, rows: parts.reduce((n, p) => n + p.rows, 0), parts })
  }
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify({ version: 2, createdAt: 'x', tables }))
  return dir
}

test('escapes quotes, nulls, numbers and blobs', () => {
  const sql = insertStatement('users', { uuid: "o'brien", n: 5, x: null, b: { $blob: 'AQID' } })
  assert.equal(
    sql,
    `INSERT INTO "users" ("uuid", "n", "x", "b") VALUES ('o''brien', 5, NULL, X'010203');`,
  )
})

test('rejects hostile identifiers', () => {
  assert.throws(() => insertStatement('users"; DROP TABLE x;--', { a: 1 }))
  assert.throws(() => insertStatement('users', { 'a"b': 1 }))
})

test('builds ordered statements and verifies checksums', () => {
  const dir = makeBackup({
    folders: ['{"uuid":"f","user_uuid":"a"}\n'],
    users: ['{"uuid":"a"}\n', '{"uuid":"b"}\n'],
  })
  const stmts = buildStatements(dir)
  assert.equal(stmts[0], DEFER_FK_PRAGMA)
  assert.equal(stmts.length, 6)
  // Parent table `users` must be ordered before child table `folders`.
  const firstUser = stmts.findIndex((s) => s.startsWith('INSERT INTO "users"'))
  const firstFolder = stmts.findIndex((s) => s.startsWith('INSERT INTO "folders"'))
  assert.ok(firstUser > 0 && firstFolder > firstUser)
  assert.equal(stmts.at(-2), 'DELETE FROM "auth_requests";')
  assert.equal(stmts.at(-1), RESET_INTEGRATION_CURSORS_SQL)
})

test('detects a tampered file', () => {
  const dir = makeBackup({ users: ['{"uuid":"a"}\n'] })
  writeFileSync(join(dir, 'users.0001.jsonl'), '{"uuid":"evil"}\n')
  assert.throws(() => buildStatements(dir), /checksum mismatch/)
})

test('chunks by size and repeats defer_foreign_keys pragma on every part', () => {
  const plain = chunk(['aaaa', 'bbbb', 'cccc'], 9)
  assert.equal(plain.length, 2)

  const parts = chunk([DEFER_FK_PRAGMA, 'INSERT 1;', 'INSERT 2;', 'INSERT 3;'], 50)
  assert.ok(parts.length >= 2)
  for (const part of parts) {
    assert.equal(part[0], DEFER_FK_PRAGMA)
    assert.ok(part.length >= 2)
  }
})

test('restores a multi-part backup with foreign keys enabled and resets integration cursors', () => {
  const now = 1_700_000_000_000
  const userRows = [
    JSON.stringify({
      uuid: 'u-1',
      email: 'u1@example.com',
      name: 'User 1',
      password_hash: 'h',
      salt: 's',
      password_iterations: 600000,
      akey: 'k',
      security_stamp: 'st',
      created_at: now,
      updated_at: now,
    }),
  ]
  const orgRows = [
    JSON.stringify({
      uuid: 'org-1',
      name: 'Org 1',
      billing_email: 'org@example.com',
      created_at: now,
      updated_at: now,
    }),
  ]
  const cipherRows = Array.from({ length: 12 }, (_, i) =>
    JSON.stringify({
      uuid: `c-${i}`,
      user_uuid: 'u-1',
      organization_uuid: null,
      atype: 1,
      name: `cipher-${i}`,
      data: '{}',
      created_at: now,
      updated_at: now,
    }),
  )
  const attachmentRows = Array.from({ length: 12 }, (_, i) =>
    JSON.stringify({
      id: `att-${i}`,
      cipher_uuid: `c-${i}`,
      file_name: `f-${i}`,
      file_size: 42,
      akey: 'ak',
      r2_key: `attachments/c-${i}/att-${i}`,
      created_at: now,
    }),
  )
  const eventRows = Array.from({ length: 5 }, (_, i) =>
    JSON.stringify({
      uuid: `ev-${i}`,
      event_type: 1400,
      organization_uuid: 'org-1',
      event_date: now + i,
    }),
  )
  // Stale pre-restore cursor (99999) far higher than the 5 restored event rows.
  const integrationRows = [
    JSON.stringify({
      uuid: 'int-1',
      organization_uuid: 'org-1',
      atype: 'webhook',
      name: 'Hook',
      enabled: 1,
      config: '{"url":"https://hooks.example.com/e"}',
      sealed_secrets: 'v1.j.stub',
      cursor: 99999,
      failure_count: 0,
      next_attempt_at: 0,
      created_at: now,
      updated_at: now,
    }),
  ]

  // Deliberately list child tables (`attachments`, `org_integrations`) before parents in manifest.
  const dir = makeBackup({
    attachments: [`${attachmentRows.join('\n')}\n`],
    ciphers: [`${cipherRows.join('\n')}\n`],
    events: [`${eventRows.join('\n')}\n`],
    org_integrations: [`${integrationRows.join('\n')}\n`],
    organizations: [`${orgRows.join('\n')}\n`],
    users: [`${userRows.join('\n')}\n`],
  })

  const stmts = buildStatements(dir, { migrationsDir: MIGRATIONS_DIR })
  // Small chunk size forces multiple SQL part files.
  const parts = chunk(stmts, 700)
  assert.ok(parts.length >= 4, `expected at least 4 parts, got ${parts.length}`)

  const db = new DatabaseSync(':memory:')
  for (const f of readdirSync(MIGRATIONS_DIR)
    .filter((x) => x.endsWith('.sql'))
    .sort()) {
    db.exec(readFileSync(join(MIGRATIONS_DIR, f), 'utf8'))
  }
  db.exec('PRAGMA foreign_keys = ON;')

  for (const part of parts) {
    assert.equal(part[0], DEFER_FK_PRAGMA)
    db.exec(`BEGIN;\n${part.join('\n')}\nCOMMIT;`)
  }

  const counts = {
    users: db.prepare('SELECT COUNT(*) AS n FROM users').get().n,
    ciphers: db.prepare('SELECT COUNT(*) AS n FROM ciphers').get().n,
    attachments: db.prepare('SELECT COUNT(*) AS n FROM attachments').get().n,
  }
  assert.deepEqual(counts, { users: 1, ciphers: 12, attachments: 12 })

  const maxEventRowid = db
    .prepare("SELECT MAX(rowid) AS c FROM events WHERE organization_uuid = 'org-1'")
    .get().c
  const restoredCursor = db
    .prepare("SELECT cursor FROM org_integrations WHERE uuid = 'int-1'")
    .get().cursor
  assert.equal(maxEventRowid, 5)
  assert.equal(restoredCursor, 5)
})

test('deduplicates single and composite primary keys across resume parts and fails safely on populated DB', () => {
  const now = 1_700_000_000_000
  const userRow = JSON.stringify({
    uuid: 'u-dup',
    email: 'dup@example.com',
    name: 'Dup User',
    password_hash: 'h',
    salt: 's',
    password_iterations: 600000,
    akey: 'k',
    security_stamp: 'st',
    created_at: now,
    updated_at: now,
  })
  const folderRow = JSON.stringify({
    uuid: 'f-dup',
    user_uuid: 'u-dup',
    name: 'Folder',
    created_at: now,
    updated_at: now,
  })
  // Simulate a cipher deleted and re-inserted with the same UUID between backup resume steps:
  // part 1 holds the older copy and part 2 holds the newer copy with a higher rowid.
  const olderCipher = JSON.stringify({
    uuid: 'c-dup',
    user_uuid: 'u-dup',
    organization_uuid: null,
    atype: 1,
    name: 'old-name',
    data: '{"v":1}',
    created_at: now,
    updated_at: now,
  })
  const newerCipher = JSON.stringify({
    uuid: 'c-dup',
    user_uuid: 'u-dup',
    organization_uuid: null,
    atype: 1,
    name: 'new-name',
    data: '{"v":2}',
    created_at: now,
    updated_at: now + 60_000,
  })
  const folderCipherLink = JSON.stringify({
    cipher_uuid: 'c-dup',
    folder_uuid: 'f-dup',
  })
  const dir = makeBackup({
    users: [`${userRow}\n`],
    folders: [`${folderRow}\n`],
    ciphers: [`${olderCipher}\n`, `${newerCipher}\n`],
    folders_ciphers: [`${folderCipherLink}\n`, `${folderCipherLink}\n`],
  })

  const stmts = buildStatements(dir, { migrationsDir: MIGRATIONS_DIR })
  // Plain INSERT INTO is emitted (never INSERT OR REPLACE) and duplicate PKs are collapsed.
  const cipherInserts = stmts.filter((s) => s.startsWith('INSERT INTO "ciphers"'))
  const fcInserts = stmts.filter((s) => s.startsWith('INSERT INTO "folders_ciphers"'))
  assert.equal(cipherInserts.length, 1)
  assert.equal(fcInserts.length, 1)
  assert.ok(stmts.every((s) => !s.startsWith('INSERT OR REPLACE')))

  const db = new DatabaseSync(':memory:')
  for (const f of readdirSync(MIGRATIONS_DIR)
    .filter((x) => x.endsWith('.sql'))
    .sort()) {
    db.exec(readFileSync(join(MIGRATIONS_DIR, f), 'utf8'))
  }
  db.exec('PRAGMA foreign_keys = ON;')
  db.exec(`BEGIN;\n${stmts.join('\n')}\nCOMMIT;`)

  const row = db.prepare("SELECT name, data FROM ciphers WHERE uuid = 'c-dup'").get()
  assert.deepEqual({ ...row }, { name: 'new-name', data: '{"v":2}' })
  const linkCount = db.prepare('SELECT COUNT(*) AS n FROM folders_ciphers').get().n
  assert.equal(linkCount, 1)

  // Running restore against an already-populated database must fail safely with UNIQUE constraint
  // instead of silently cascade-deleting child rows.
  assert.throws(() => db.exec(`BEGIN;\n${stmts.join('\n')}\nCOMMIT;`), /UNIQUE constraint failed/i)
  db.exec('ROLLBACK;')
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM ciphers').get().n, 1)
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM folders_ciphers').get().n, 1)
})
