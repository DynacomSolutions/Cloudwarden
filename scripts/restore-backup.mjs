#!/usr/bin/env node

/**
 * Turn a Cloudwarden backup (see docs/backup.md) into SQL INSERT statements.
 *
 * Usage: node scripts/restore-backup.mjs <backup-dir> [--out-dir <dir>] [--chunk-bytes <n>]
 *
 * <backup-dir> holds manifest.json and the <table>.NNNN.jsonl part files downloaded from R2. Files are verified
 * against the manifest SHA-256 first. Without --out-dir the SQL goes to stdout; with it, numbered
 * part files are written so each stays small enough for one `cf d1 query --sql @part.sql` call.
 * Tables are ordered by foreign key dependency and every part starts with `PRAGMA defer_foreign_keys = on;`.
 * Run the parts in order against an empty database that already has the schema migrations applied.
 */

import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/
export const DEFER_FK_PRAGMA = 'PRAGMA defer_foreign_keys = on;'
export const RESET_INTEGRATION_CURSORS_SQL =
  'UPDATE "org_integrations" SET "cursor" = COALESCE((SELECT MAX(rowid) FROM "events" WHERE "events"."organization_uuid" = "org_integrations"."organization_uuid"), 0);'
const DEFAULT_MIGRATIONS_DIR = fileURLToPath(new URL('../migrations', import.meta.url))

/** Parse table -> Set<parentTable> foreign key edges from Drizzle/SQL migration files. */
export function parseForeignKeys(migrationsDir = DEFAULT_MIGRATIONS_DIR) {
  const deps = new Map()
  if (!migrationsDir || !existsSync(migrationsDir)) return deps
  const files = readdirSync(migrationsDir)
    .filter((f) => f.endsWith('.sql'))
    .sort()
  for (const file of files) {
    const raw = readFileSync(join(migrationsDir, file), 'utf8').replaceAll(/--[^\n]*/g, '')
    for (const stmt of raw.split(/--> statement-breakpoint|;/)) {
      const s = stmt.trim()
      if (!s) continue
      let m = /^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?/i.exec(s)
      if (m) {
        deps.delete(m[1])
        continue
      }
      m =
        /^ALTER\s+TABLE\s+[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?\s+RENAME\s+TO\s+[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?/i.exec(
          s,
        )
      if (m) {
        const prev = deps.get(m[1]) ?? new Set()
        deps.delete(m[1])
        deps.set(m[2], prev)
        continue
      }
      m = /^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?/i.exec(s)
      if (m) {
        const table = m[1]
        const parents = new Set()
        for (const ref of s.matchAll(/REFERENCES\s+[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?/gi)) {
          if (ref[1] !== table) parents.add(ref[1])
        }
        deps.set(table, parents)
        continue
      }
      m = /^ALTER\s+TABLE\s+[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?\s+ADD\b/i.exec(s)
      if (m) {
        const table = m[1]
        const parents = deps.get(table) ?? new Set()
        for (const ref of s.matchAll(/REFERENCES\s+[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?/gi)) {
          if (ref[1] !== table) parents.add(ref[1])
        }
        deps.set(table, parents)
      }
    }
  }
  return deps
}

/** Topologically sort manifest tables so parent rows are inserted before child rows. */
export function orderTablesByFk(tables, fkDeps) {
  const byName = new Map(tables.map((t) => [t.name, t]))
  const names = [...byName.keys()].sort()
  const inDegree = new Map()
  const children = new Map(names.map((n) => [n, []]))

  for (const name of names) {
    let count = 0
    for (const parent of fkDeps.get(name) ?? []) {
      if (byName.has(parent) && parent !== name) {
        count++
        children.get(parent).push(name)
      }
    }
    inDegree.set(name, count)
  }

  const ready = names.filter((n) => inDegree.get(n) === 0)
  const ordered = []
  while (ready.length > 0) {
    const cur = ready.shift()
    ordered.push(byName.get(cur))
    for (const child of children.get(cur)) {
      const next = inDegree.get(child) - 1
      inDegree.set(child, next)
      if (next === 0) {
        ready.push(child)
        ready.sort()
      }
    }
  }

  // Fallback for any tables involved in a cycle: append deterministically.
  if (ordered.length < tables.length) {
    const seen = new Set(ordered.map((t) => t.name))
    for (const name of names) {
      if (!seen.has(name)) ordered.push(byName.get(name))
    }
  }
  return ordered
}

/** Parse table -> string[] primary key column names from Drizzle/SQL migration files. */
export function parsePrimaryKeys(migrationsDir = DEFAULT_MIGRATIONS_DIR) {
  const pks = new Map()
  if (!migrationsDir || !existsSync(migrationsDir)) return pks
  const files = readdirSync(migrationsDir)
    .filter((f) => f.endsWith('.sql'))
    .sort()
  for (const file of files) {
    const raw = readFileSync(join(migrationsDir, file), 'utf8').replaceAll(/--[^\n]*/g, '')
    for (const stmt of raw.split(/--> statement-breakpoint|;/)) {
      const s = stmt.trim()
      if (!s) continue
      let m = /^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?/i.exec(s)
      if (m) {
        pks.delete(m[1])
        continue
      }
      m =
        /^ALTER\s+TABLE\s+[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?\s+RENAME\s+TO\s+[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?/i.exec(
          s,
        )
      if (m) {
        const prev = pks.get(m[1])
        pks.delete(m[1])
        if (prev) pks.set(m[2], prev)
        continue
      }
      m =
        /^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?\s*\(([\s\S]*)\)$/i.exec(
          s,
        )
      if (m) {
        const table = m[1]
        const body = m[2]
        const composite = /\bPRIMARY\s+KEY\s*\(([^)]+)\)/i.exec(body)
        if (composite) {
          const cols = composite[1]
            .split(',')
            .map((part) => {
              const colMatch = /^\s*[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?/.exec(part)
              return colMatch?.[1]
            })
            .filter(Boolean)
          if (cols.length > 0) pks.set(table, cols)
          continue
        }
        const inline =
          /(?:^|[,\n])\s*[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?\s+[^,\n]*?\bPRIMARY\s+KEY\b/i.exec(
            body,
          )
        if (inline) {
          pks.set(table, [inline[1]])
        }
      }
    }
  }
  return pks
}

/**
 * Deduplicate rows exported across resume parts by primary key, keeping the latest copy of each
 * key in export order. Allows emitting plain `INSERT INTO` so restoring into a populated database
 * fails safely with a `UNIQUE constraint failed` error instead of cascading deletes.
 */
export function deduplicateRows(rows, pkColumns) {
  if (!pkColumns || pkColumns.length === 0 || rows.length <= 1) return rows
  const byKey = new Map()
  for (const row of rows) {
    if (pkColumns.every((c) => c in row)) {
      const key = JSON.stringify(pkColumns.map((c) => row[c]))
      if (byKey.has(key)) byKey.delete(key)
      byKey.set(key, row)
    } else {
      byKey.set(Symbol(), row)
    }
  }
  return [...byKey.values()]
}

export function sqlValue(v) {
  if (v === null || v === undefined) return 'NULL'
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error('non-finite number in backup')
    return String(v)
  }
  if (typeof v === 'boolean') return v ? '1' : '0'
  if (typeof v === 'string') return `'${v.replaceAll("'", "''")}'`
  if (typeof v === 'object' && typeof v.$blob === 'string') {
    return `X'${Buffer.from(v.$blob, 'base64').toString('hex')}'`
  }
  throw new Error('unsupported value in backup')
}

export function insertStatement(table, row) {
  if (!IDENT.test(table)) throw new Error('invalid table name in backup')
  const cols = Object.keys(row)
  for (const c of cols) if (!IDENT.test(c)) throw new Error('invalid column name in backup')
  return `INSERT INTO "${table}" (${cols.map((c) => `"${c}"`).join(', ')}) VALUES (${cols.map((c) => sqlValue(row[c])).join(', ')});`
}

export function parseJsonlRows(jsonl) {
  return jsonl
    .split('\n')
    .filter((l) => l.trim() !== '')
    .map((l) => JSON.parse(l))
}

export function tableStatements(table, jsonl) {
  return parseJsonlRows(jsonl).map((row) => insertStatement(table, row))
}

/** Read and verify a backup directory; returns an ordered list of SQL statements. */
export function buildStatements(dir, options = {}) {
  const manifest = JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8'))
  if (manifest.version !== 2) throw new Error(`unsupported manifest version ${manifest.version}`)
  const migrationsDir = options.migrationsDir ?? DEFAULT_MIGRATIONS_DIR
  const fkDeps = options.fkDeps ?? parseForeignKeys(migrationsDir)
  const primaryKeys = options.primaryKeys ?? parsePrimaryKeys(migrationsDir)
  const orderedTables = orderTablesByFk(manifest.tables, fkDeps)
  const statements = [DEFER_FK_PRAGMA]
  for (const t of orderedTables) {
    if (!IDENT.test(t.name)) throw new Error('invalid table name in manifest')
    const tableRows = []
    for (const part of t.parts) {
      // Parts are looked up by file name, so a directory of downloaded objects works as is.
      const data = readFileSync(join(dir, basename(part.key)))
      const digest = createHash('sha256').update(data).digest('hex')
      if (digest !== part.sha256) throw new Error(`checksum mismatch for ${basename(part.key)}`)
      const parsed = parseJsonlRows(data.toString('utf8'))
      if (parsed.length !== part.rows)
        throw new Error(`row count mismatch for ${basename(part.key)}`)
      tableRows.push(...parsed)
    }
    if (tableRows.length !== t.rows) throw new Error(`row count mismatch for ${t.name}`)
    const deduped = deduplicateRows(tableRows, primaryKeys.get(t.name))
    for (const row of deduped) {
      statements.push(insertStatement(t.name, row))
    }
  }
  // Pending and approved login-with-device requests must not survive a restore (older backups held them).
  statements.push('DELETE FROM "auth_requests";')
  // Reset integration delivery cursors to the restored event rowids so new events are not skipped.
  statements.push(RESET_INTEGRATION_CURSORS_SQL)
  return statements
}

export function chunk(statements, maxBytes) {
  const hasDeferPragma = statements[0] === DEFER_FK_PRAGMA
  const body = hasDeferPragma ? statements.slice(1) : statements
  const prefixSize = hasDeferPragma ? DEFER_FK_PRAGMA.length + 1 : 0
  const parts = []
  let cur = hasDeferPragma ? [DEFER_FK_PRAGMA] : []
  let size = prefixSize
  for (const s of body) {
    const hasBody = cur.length > (hasDeferPragma ? 1 : 0)
    if (hasBody && size + s.length > maxBytes) {
      parts.push(cur)
      cur = hasDeferPragma ? [DEFER_FK_PRAGMA] : []
      size = prefixSize
    }
    cur.push(s)
    size += s.length + 1
  }
  if (cur.length > (hasDeferPragma ? 1 : 0) || (hasDeferPragma && parts.length === 0)) {
    parts.push(cur)
  }
  return parts
}

function main(argv) {
  const args = argv.slice(2)
  const dir = args.find(
    (a, i) =>
      !a.startsWith('--') &&
      args[i - 1] !== '--out-dir' &&
      args[i - 1] !== '--chunk-bytes' &&
      args[i - 1] !== '--migrations-dir',
  )
  const opt = (name) => {
    const i = args.indexOf(name)
    return i >= 0 ? args[i + 1] : undefined
  }
  if (!dir) {
    console.error(
      'usage: restore-backup.mjs <backup-dir> [--out-dir <dir>] [--chunk-bytes <n>] [--migrations-dir <dir>]',
    )
    process.exit(2)
  }
  const migrationsDir = opt('--migrations-dir')
  const statements = buildStatements(
    resolve(dir),
    migrationsDir ? { migrationsDir: resolve(migrationsDir) } : undefined,
  )
  const outDir = opt('--out-dir')
  if (!outDir) {
    process.stdout.write(`${statements.join('\n')}\n`)
    return
  }
  const maxBytes = Number(opt('--chunk-bytes') ?? 500_000)
  mkdirSync(outDir, { recursive: true })
  chunk(statements, maxBytes).forEach((part, i) => {
    writeFileSync(
      join(outDir, `part-${String(i + 1).padStart(3, '0')}.sql`),
      `${part.join('\n')}\n`,
    )
  })
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) main(process.argv)
