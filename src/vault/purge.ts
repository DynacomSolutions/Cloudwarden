import { and, eq, inArray, isNotNull, isNull, lt, lte, or, sql } from 'drizzle-orm'
import { createDb, runBatch, schema } from '../db'
import type { Bindings } from '../env'
import { errorKind, log } from '../log'
import { Status } from '../orgs/constants'
import { deleteBlobsNow, UPLOAD_CLAIM_TTL_MS } from './blobs'
import { chunk } from './ciphers'

/** Uploads not completed within this window are abandoned. */
const PENDING_GRACE_MS = 24 * 60 * 60 * 1000
/** Trashed items older than 30 days are permanently deleted, matching Bitwarden client wording. */
export const TRASH_RETENTION_MS = 30 * 24 * 60 * 60 * 1000
/** Objects younger than this are never treated as orphans (an upload may be in flight). */
const ORPHAN_GRACE_MS = 60 * 60 * 1000
const BATCH = 200
const ORPHAN_PAGE = 500
const CURSOR_KEY = 'meta/orphan-cursor'

export interface PurgeResult {
  sends: number
  attachments: number
  reports: number
  ciphers: number
  orphans: number
}

/** Deletes Sends past their deletion date or with an abandoned file upload, with their blobs. */
async function purgeSends(env: Bindings, now: number): Promise<number> {
  const db = createDb(env.DB)
  let total = 0
  for (let round = 0; round < 5; round++) {
    const rows = await db
      .select({ uuid: schema.sends.uuid, key: schema.sends.r2Key })
      .from(schema.sends)
      .where(lte(schema.sends.deletionDate, now))
      .limit(BATCH)
    const stale = await db
      .select({ uuid: schema.sends.uuid, key: schema.sends.r2Key })
      .from(schema.sends)
      .where(
        and(
          isNotNull(schema.sends.r2Key),
          isNull(schema.sends.uploadedAt),
          lt(schema.sends.createdAt, now - PENDING_GRACE_MS),
        ),
      )
      .limit(BATCH)
    const all = [...new Map([...rows, ...stale].map((r) => [r.uuid, r])).values()]
    if (all.length === 0) break
    await deleteBlobsNow(
      env,
      all.flatMap((r) => (r.key ? [r.key] : [])),
    )
    await runBatch(
      db,
      chunk(all.map((r) => r.uuid)).map((part) =>
        db.delete(schema.sends).where(inArray(schema.sends.uuid, part)),
      ),
    )
    total += all.length
    if (all.length < BATCH) break
  }
  // Mailed codes outlive their ten minutes only as rows nobody can use.
  await db.delete(schema.sendEmailCodes).where(lt(schema.sendEmailCodes.expiresAt, now))
  return total
}

/** Deletes attachment slots whose upload never finished, with any partial blob. */
async function purgePendingAttachments(env: Bindings, now: number): Promise<number> {
  const db = createDb(env.DB)
  let total = 0
  for (let round = 0; round < 5; round++) {
    const rows = await db
      .select({ id: schema.attachments.id, key: schema.attachments.r2Key })
      .from(schema.attachments)
      .where(
        and(
          isNull(schema.attachments.uploadedAt),
          lt(schema.attachments.createdAt, now - PENDING_GRACE_MS),
        ),
      )
      .limit(BATCH)
    if (rows.length === 0) break
    await deleteBlobsNow(
      env,
      rows.map((r) => r.key),
    )
    await runBatch(
      db,
      chunk(rows.map((r) => r.id)).map((part) =>
        db.delete(schema.attachments).where(inArray(schema.attachments.id, part)),
      ),
    )
    total += rows.length
    if (rows.length < BATCH) break
  }
  return total
}

/** Deletes file reports whose upload never finished, with any partial blob. */
async function purgePendingReports(env: Bindings, now: number): Promise<number> {
  const db = createDb(env.DB)
  const rows = await db
    .select({ id: schema.organizationReports.uuid, key: schema.organizationReports.blobKey })
    .from(schema.organizationReports)
    .where(
      and(
        isNotNull(schema.organizationReports.fileId),
        eq(schema.organizationReports.fileValidated, false),
        lt(schema.organizationReports.createdAt, now - PENDING_GRACE_MS),
        // An upload that holds a live claim is still running: leave it to finish.
        or(
          isNull(schema.organizationReports.uploadStartedAt),
          lt(schema.organizationReports.uploadStartedAt, now - UPLOAD_CLAIM_TTL_MS),
        ),
      ),
    )
    .limit(BATCH)
  if (rows.length === 0) return 0
  await deleteBlobsNow(
    env,
    rows.flatMap((r) => (r.key ? [r.key] : [])),
  )
  await runBatch(
    db,
    chunk(rows.map((r) => r.id)).map((part) =>
      db.delete(schema.organizationReports).where(inArray(schema.organizationReports.uuid, part)),
    ),
  )
  return rows.length
}

/** Permanently deletes trashed ciphers older than 30 days, with their attachments and R2 objects. */
async function purgeTrashedCiphers(env: Bindings, now: number): Promise<number> {
  const db = createDb(env.DB)
  const cutoff = now - TRASH_RETENTION_MS
  let total = 0
  for (let round = 0; round < 5; round++) {
    const rows = await db
      .select({
        uuid: schema.ciphers.uuid,
        userUuid: schema.ciphers.userUuid,
        organizationUuid: schema.ciphers.organizationUuid,
      })
      .from(schema.ciphers)
      .where(and(isNotNull(schema.ciphers.deletedAt), lte(schema.ciphers.deletedAt, cutoff)))
      .limit(BATCH)
    if (rows.length === 0) break

    const ids = rows.map((r) => r.uuid)
    const attRows: { id: string; cipherUuid: string; key: string }[] = []
    for (const part of chunk(ids)) {
      const att = await db
        .select({
          id: schema.attachments.id,
          cipherUuid: schema.attachments.cipherUuid,
          key: schema.attachments.r2Key,
        })
        .from(schema.attachments)
        .where(inArray(schema.attachments.cipherUuid, part))
      attRows.push(...att)
    }

    const userUuids = [...new Set(rows.flatMap((r) => (r.userUuid ? [r.userUuid] : [])))]
    const orgUuids = [
      ...new Set(rows.flatMap((r) => (r.organizationUuid ? [r.organizationUuid] : []))),
    ]
    const deleteParts = chunk(ids)
    const deleteStmts = deleteParts.map((part) =>
      db
        .delete(schema.ciphers)
        .where(
          and(
            inArray(schema.ciphers.uuid, part),
            isNotNull(schema.ciphers.deletedAt),
            lte(schema.ciphers.deletedAt, cutoff),
          ),
        )
        .returning({ uuid: schema.ciphers.uuid }),
    )
    const userBumpStmts = chunk(userUuids).map((part) =>
      db
        .update(schema.users)
        .set({ updatedAt: sql`max(${schema.users.updatedAt} + 1, ${now})` })
        .where(inArray(schema.users.uuid, part)),
    )
    const orgBumpStmts = chunk(orgUuids).map((part) =>
      db
        .update(schema.users)
        .set({ updatedAt: sql`max(${schema.users.updatedAt} + 1, ${now})` })
        .where(
          sql`${schema.users.uuid} in (select ${schema.usersOrganizations.userUuid} from ${schema.usersOrganizations} where ${schema.usersOrganizations.organizationUuid} in (${sql.join(
            part.map((o) => sql`${o}`),
            sql`, `,
          )}) and ${schema.usersOrganizations.status} >= ${Status.Accepted})`,
        ),
    )

    const results = (await runBatch(db, [
      ...deleteStmts,
      ...userBumpStmts,
      ...orgBumpStmts,
    ])) as unknown[]
    const deletedIds = new Set<string>()
    for (const partResult of results.slice(0, deleteStmts.length)) {
      if (Array.isArray(partResult)) {
        for (const row of partResult as { uuid?: string }[]) {
          if (row?.uuid) deletedIds.add(row.uuid)
        }
      }
    }
    const deleted = deletedIds.size

    if (attRows.length > 0 && deleted > 0) {
      // Always verify which attachment rows still exist in D1 before deleting R2 blobs.
      // D1 meta.changes uses total_changes() which counts FK-cascaded rows, so never rely on it.
      const surviving = new Set<string>()
      for (const part of chunk(attRows.map((a) => a.id))) {
        const left = await db
          .select({ id: schema.attachments.id })
          .from(schema.attachments)
          .where(inArray(schema.attachments.id, part))
        for (const row of left) surviving.add(row.id)
      }
      const keysToDelete = attRows
        .filter((a) => deletedIds.has(a.cipherUuid) && !surviving.has(a.id))
        .map((a) => a.key)
      await deleteBlobsNow(env, keysToDelete)
    }

    total += deleted
    if (rows.length < BATCH || deleted === 0) break
  }
  return total
}

/** Only these prefixes are ever listed or deleted by the sweep; other keys (backups) are not ours. */
const BLOB_PREFIXES = ['attachments/', 'sends/', 'org-reports/']

/**
 * Sweeps one page of one prefix per run, resuming from a cursor kept in the bucket itself,
 * and deletes objects no attachment, Send or report row refers to.
 */
async function purgeOrphans(env: Bindings, now: number): Promise<number> {
  const db = createDb(env.DB)
  const saved = await env.ATTACHMENTS.get(CURSOR_KEY)
  let state: { i: number; cursor?: string } = { i: 0 }
  try {
    const parsed = saved ? JSON.parse(await saved.text()) : null
    if (parsed && Number.isInteger(parsed.i) && parsed.i >= 0 && parsed.i < BLOB_PREFIXES.length) {
      state = { i: parsed.i, cursor: typeof parsed.cursor === 'string' ? parsed.cursor : undefined }
    }
  } catch {
    // A damaged cursor restarts the sweep.
  }
  const prefix = BLOB_PREFIXES[state.i] as string
  const page = await env.ATTACHMENTS.list({ prefix, limit: ORPHAN_PAGE, cursor: state.cursor })
  const objects = page.objects.filter(
    (o) => o.key.startsWith(prefix) && o.uploaded.getTime() < now - ORPHAN_GRACE_MS,
  )
  const known = new Set<string>()
  for (const part of chunk(objects.map((o) => o.key))) {
    const [a, s, o] = await Promise.all([
      db
        .select({ key: schema.attachments.r2Key })
        .from(schema.attachments)
        .where(inArray(schema.attachments.r2Key, part)),
      db
        .select({ key: schema.sends.r2Key })
        .from(schema.sends)
        .where(inArray(schema.sends.r2Key, part)),
      db
        .select({ key: schema.organizationReports.blobKey })
        .from(schema.organizationReports)
        .where(inArray(schema.organizationReports.blobKey, part)),
    ])
    for (const r of [...a, ...s, ...o]) if (r.key) known.add(r.key)
  }
  const orphans = objects.filter((o) => !known.has(o.key)).map((o) => o.key)
  await deleteBlobsNow(env, orphans)
  if (page.truncated) {
    await env.ATTACHMENTS.put(CURSOR_KEY, JSON.stringify({ i: state.i, cursor: page.cursor }))
  } else if (state.i + 1 < BLOB_PREFIXES.length) {
    await env.ATTACHMENTS.put(CURSOR_KEY, JSON.stringify({ i: state.i + 1 }))
  } else {
    await env.ATTACHMENTS.delete(CURSOR_KEY)
  }
  return orphans.length
}

/** Runs one purge step; a failure is logged (never request data) and does not stop the others. */
async function step(name: string, run: () => Promise<number>): Promise<number> {
  try {
    return await run()
  } catch (err) {
    log('error', 'purge.step_failed', { step: name, errorKind: errorKind(err) })
    return 0
  }
}

/** Cron entry point (TASKS #84). Safe to run repeatedly. */
export async function purgeExpired(env: Bindings, now = Date.now()): Promise<PurgeResult> {
  return {
    sends: await step('sends', () => purgeSends(env, now)),
    attachments: await step('attachments', () => purgePendingAttachments(env, now)),
    reports: await step('reports', () => purgePendingReports(env, now)),
    ciphers: await step('ciphers', () => purgeTrashedCiphers(env, now)),
    orphans: await step('orphans', () => purgeOrphans(env, now)),
  }
}
