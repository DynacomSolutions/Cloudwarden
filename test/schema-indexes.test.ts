import { env } from 'cloudflare:workers'
import { expect, it } from 'vitest'

it('covers every foreign key and key expiry/event/trash queries with indexes', async () => {
  const { results: tableRows } = await env.DB.prepare(
    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' ORDER BY name",
  ).all<{ name: string }>()

  const missingFks: string[] = []
  for (const { name: table } of tableRows) {
    const { results: fkRows } = await env.DB.prepare(`PRAGMA foreign_key_list("${table}")`).all<{
      id: number
      seq: number
      table: string
      from: string
    }>()
    if (fkRows.length === 0) continue

    const fks = new Map<number, { seq: number; col: string; ref: string }[]>()
    for (const row of fkRows) {
      const list = fks.get(row.id) ?? []
      list.push({ seq: row.seq, col: row.from, ref: row.table })
      fks.set(row.id, list)
    }

    const prefixes: string[][] = []
    const { results: indexes } = await env.DB.prepare(`PRAGMA index_list("${table}")`).all<{
      name: string
      partial: number
    }>()
    for (const idx of indexes) {
      if (idx.partial) continue
      const { results: cols } = await env.DB.prepare(`PRAGMA index_info("${idx.name}")`).all<{
        seqno: number
        name: string
      }>()
      prefixes.push(cols.sort((a, b) => a.seqno - b.seqno).map((c) => c.name))
    }
    const { results: tableCols } = await env.DB.prepare(`PRAGMA table_info("${table}")`).all<{
      name: string
      pk: number
    }>()
    const pkCols = tableCols
      .filter((c) => c.pk > 0)
      .sort((a, b) => a.pk - b.pk)
      .map((c) => c.name)
    if (pkCols.length > 0) prefixes.push(pkCols)

    for (const items of fks.values()) {
      items.sort((a, b) => a.seq - b.seq)
      const fkCols = items.map((i) => i.col)
      const covered = prefixes.some(
        (p) => p.length >= fkCols.length && fkCols.every((c, i) => p[i] === c),
      )
      if (!covered) {
        missingFks.push(`${table}(${fkCols.join(', ')}) -> ${items[0]?.ref}`)
      }
    }
  }
  expect(missingFks).toEqual([])

  const explain = async (query: string) =>
    (await env.DB.prepare(`EXPLAIN QUERY PLAN ${query}`).all<{ detail: string }>()).results
      .map((r) => r.detail)
      .join(' | ')

  expect(
    await explain(
      'SELECT uuid FROM ciphers WHERE deleted_at IS NOT NULL AND deleted_at <= 1000 LIMIT 200',
    ),
  ).toContain('USING INDEX ciphers_deleted_idx')

  const eventsPlan = await explain(
    "SELECT * FROM events WHERE organization_uuid = '00000000-0000-0000-0000-000000000000' ORDER BY event_date DESC LIMIT 100",
  )
  expect(eventsPlan).toContain('USING INDEX events_org_date_idx')
  expect(eventsPlan).not.toContain('USE TEMP B-TREE')

  expect(
    await explain('SELECT * FROM pam_leases WHERE status = 0 AND not_after <= 1000 LIMIT 200'),
  ).toContain('USING INDEX pam_leases_status_not_after_idx')

  expect(
    await explain(
      'SELECT * FROM pam_access_requests WHERE status IN (0, 1) AND expires_at <= 1000',
    ),
  ).toContain('USING INDEX pam_access_requests_status_expires_idx')

  expect(
    await explain(
      'DELETE FROM auth_requests WHERE (type != 2 AND created_at < 1000) OR created_at < 500',
    ),
  ).toContain('USING INDEX auth_requests_created_idx')
})
