import { and, count, eq, gt, isNull, lt, or, type SQL, sql } from 'drizzle-orm'
import type { Context, Hono } from 'hono'
import { z } from 'zod'
import { changes, createDb, runBatch, schema } from '../db'
import type { Env } from '../env'
import { ApiError } from '../errors'
import { MAX_ENC_NAME } from '../limits'
import { PushType } from '../notifications/publish'
import { notifyCipher } from '../notifications/vault-events'
import { bumpOrgRevision, manageAll, requireMember } from '../orgs/access'
import {
  accessToCipher,
  adminItemAccessFor,
  folderLinks,
  type ItemAccess,
  loadCipherById,
  orgCipherJson,
  userCipherState,
} from '../orgs/ciphers'
import { EventType } from '../orgs/constants'
import { eventStatement } from '../orgs/events'
import { cipherRecipients, notifyOrgCipher } from '../orgs/notify'
import { parseBody } from '../validation'
import {
  ATTACHMENT_AUD,
  attachmentJson,
  attachmentsByCipher,
  cipherResponses,
  requireAttachment,
} from '../vault/attachments'
import {
  attachmentKey,
  attachmentVersionKey,
  baseUrl,
  deleteBlobs,
  MAX_PENDING_PER_CIPHER,
  MAX_UPLOAD_BYTES,
  readBlobToken,
  storeMultipartFormUpload,
  storeMultipartUpload,
  UPLOAD_CLAIM_TTL_MS,
  verifyBlobToken,
} from '../vault/blobs'
import { bumpRevision } from '../vault/ciphers'

type Ctx = Context<Env>

const requestSchema = z.object({
  fileName: z.string().min(1).max(MAX_ENC_NAME),
  key: z.string().min(1).max(MAX_ENC_NAME),
  fileSize: z.number().int().min(1),
  adminRequest: z.boolean().nullish(),
  lastKnownRevisionDate: z.string().nullish(),
})

const tooLarge = () => new ApiError(413, 'The file is too large.')

type CipherRecord = typeof schema.ciphers.$inferSelect

/** A cipher the caller may reach: `access` is null for the caller's own personal items. */
interface Loaded {
  cipher: CipherRecord
  access: ItemAccess | null
}

/** Attachments are secrets: an item restricted by an access rule shows none without a lease. */
function restrict(loaded: Loaded): Loaded {
  if (loaded.access?.restricted) {
    throw new ApiError(403, 'A lease is required to use the attachments of this item.')
  }
  return loaded
}

/**
 * Resolves the cipher for an attachment route. Personal items belong to their owner. For
 * organisation items, reading needs access through a collection, writing needs edit access, and
 * the admin routes need the right to manage every item of the organisation.
 */
async function authorise(c: Ctx, cipherId: string, write: boolean, admin = false): Promise<Loaded> {
  const db = createDb(c.env.DB)
  const cipher = await loadCipherById(db, cipherId)
  if (!cipher) throw new ApiError(404, 'Cipher not found.')
  if (!cipher.organizationUuid) {
    if (cipher.userUuid !== c.var.user.uuid) throw new ApiError(404, 'Cipher not found.')
    return { cipher, access: null }
  }
  if (admin) {
    const member = await requireMember(db, c.var.user.uuid, cipher.organizationUuid)
    if (!(await manageAll(db, member))) {
      throw new ApiError(403, 'You do not have permission to do this.')
    }
    return restrict({
      cipher,
      access: await adminItemAccessFor(db, c.var.user.uuid, member, cipher),
    })
  }
  let access = await accessToCipher(db, c.var.user.uuid, cipher)
  if (!access) {
    // Owners and admins reach every item of their organisation (the admin upload's second step
    // posts to the plain URL) when admin access to all collection items is enabled.
    const member = await requireMember(db, c.var.user.uuid, cipher.organizationUuid).catch(
      () => null,
    )
    if (!member || !(await manageAll(db, member))) throw new ApiError(404, 'Cipher not found.')
    access = await adminItemAccessFor(db, c.var.user.uuid, member, cipher)
  }
  if (access.restricted) return restrict({ cipher, access })
  if (write && !access.edit) {
    throw new ApiError(403, 'You do not have permission to edit this item.')
  }
  return { cipher, access }
}

const cipherJsonFor = async (c: Ctx, loaded: Loaded) => {
  const db = createDb(c.env.DB)
  const cipher = (await loadCipherById(db, loaded.cipher.uuid)) ?? loaded.cipher
  const folders = await folderLinks(db, c.var.user.uuid)
  const folderId = folders.get(cipher.uuid) ?? null
  if (!loaded.access) {
    const [json] = await cipherResponses(c.env, db, [{ cipher, folderId }])
    return json
  }
  const files = (await attachmentsByCipher(c.env, db, [cipher.uuid])).get(cipher.uuid) ?? null
  const state = await userCipherState(db, c.var.user.uuid, cipher.uuid)
  return orgCipherJson({ cipher, folderId, access: loaded.access, state }, files)
}

async function uploadData(c: Ctx, loaded: Loaded, attachmentId: string) {
  const cipherId = loaded.cipher.uuid
  // The cipher in this response lists the attachment being reserved even though its blob is not
  // stored yet: the CLI keeps this copy as its local state once the upload finishes, so leaving the
  // attachment out made `bw create attachment` print an item without it. Sync and the other
  // routes still list completed uploads only.
  const cipher = (await cipherJsonFor(c, loaded)) as {
    attachments: { id: string }[] | null
  }
  const row = await requireAttachment(createDb(c.env.DB), cipherId, attachmentId)
  const listed = (cipher.attachments ?? []).filter((a) => a.id !== attachmentId)
  const withPending = { ...cipher, attachments: [...listed, await attachmentJson(c.env, row)] }
  return {
    attachmentId,
    url: `${baseUrl(c.env)}/api/ciphers/${cipherId}/attachment/${attachmentId}`,
    fileUploadType: 0,
    cipherResponse: withPending,
    cipherMiniResponse: null,
    object: 'attachment-fileUpload',
  }
}

/** Moves the cipher and revision dates forward; organisation items also move every member's. */
function touchStatements(c: Ctx, loaded: Loaded, now: number, guard?: SQL) {
  const db = createDb(c.env.DB)
  const orgUuid = loaded.cipher.organizationUuid
  const cipherWhere = eq(schema.ciphers.uuid, loaded.cipher.uuid)
  return [
    db
      .update(schema.ciphers)
      .set({ updatedAt: now })
      .where(guard ? and(cipherWhere, guard) : cipherWhere),
    bumpRevision(db, c.var.user.uuid, now, guard),
    ...(orgUuid ? [bumpOrgRevision(db, orgUuid, now, guard)] : []),
  ]
}

/** The event for an attachment change; only items of an organisation record one. */
function attachmentEvent(c: Ctx, loaded: Loaded, type: number) {
  const orgUuid = loaded.cipher.organizationUuid
  if (!orgUuid) return []
  return [
    eventStatement(createDb(c.env.DB), c, {
      type,
      organizationUuid: orgUuid,
      cipherUuid: loaded.cipher.uuid,
    }),
  ]
}

/** Marks the blob stored and moves the revision dates forward. */
function completeStatements(c: Ctx, loaded: Loaded, attachmentId: string, now = Date.now()) {
  const db = createDb(c.env.DB)
  return [
    db
      .update(schema.attachments)
      .set({ uploadedAt: now })
      .where(eq(schema.attachments.id, attachmentId)),
    ...attachmentEvent(c, loaded, EventType.CipherAttachmentCreated),
    ...touchStatements(c, loaded, now),
  ]
}

/** Tells the devices that can see the item that its attachments changed. */
async function announce(c: Ctx, loaded: Loaded, now: number) {
  if (!loaded.cipher.organizationUuid) {
    notifyCipher(c, PushType.SyncCipherUpdate, loaded.cipher.uuid, now)
    return
  }
  const db = createDb(c.env.DB)
  notifyOrgCipher(
    c,
    PushType.SyncCipherUpdate,
    loaded.cipher,
    await cipherRecipients(db, loaded.cipher),
    now,
  )
}

const isAdmin = (c: Ctx) => c.req.path.endsWith('/admin')

export function registerAttachmentRoutes(r: Hono<Env>) {
  // Step 1 of the v2 flow: reserve an attachment id and tell the client where to POST the file.
  r.post('/api/ciphers/:id/attachment/v2', async (c) => {
    const cipherId = c.req.param('id') ?? ''
    const body = await parseBody(c, requestSchema)
    if (body.fileSize > MAX_UPLOAD_BYTES) throw tooLarge()
    const db = createDb(c.env.DB)
    const loaded = await authorise(c, cipherId, true, body.adminRequest === true)
    const [pending] = await db
      .select({ n: count() })
      .from(schema.attachments)
      .where(
        and(
          eq(schema.attachments.cipherUuid, cipherId),
          isNull(schema.attachments.uploadedAt),
          gt(schema.attachments.createdAt, Date.now() - 24 * 60 * 60 * 1000),
        ),
      )
    if ((pending?.n ?? 0) >= MAX_PENDING_PER_CIPHER) {
      throw new ApiError(400, 'Too many unfinished attachment uploads for this cipher.')
    }
    const attachmentId = crypto.randomUUID().replaceAll('-', '')
    await runBatch(db, [
      db.insert(schema.attachments).values({
        id: attachmentId,
        cipherUuid: cipherId,
        fileName: body.fileName,
        fileSize: body.fileSize,
        key: body.key,
        r2Key: attachmentKey(cipherId, attachmentId),
        createdAt: Date.now(),
      }),
    ])
    return c.json(await uploadData(c, loaded, attachmentId))
  })

  // Legacy single step upload: multipart with a `key` field and the file, streamed directly to R2.
  // `attachment-admin` is the same upload for members who manage every item of the organisation.
  const legacyUpload = (admin: boolean) => async (c: Ctx) => {
    const cipherId = c.req.param('id') ?? ''
    const db = createDb(c.env.DB)
    const loaded = await authorise(c, cipherId, true, admin)
    const attachmentId = crypto.randomUUID().replaceAll('-', '')
    const r2Key = attachmentKey(cipherId, attachmentId)
    const uploaded = await storeMultipartFormUpload(c, r2Key)
    if (
      !uploaded.key ||
      uploaded.key.length > MAX_ENC_NAME ||
      uploaded.fileName.length > MAX_ENC_NAME
    ) {
      await c.env.ATTACHMENTS.delete(r2Key).catch(() => {})
      throw new ApiError(400, 'The request is invalid.')
    }
    const now = Date.now()
    try {
      await runBatch(db, [
        db.insert(schema.attachments).values({
          id: attachmentId,
          cipherUuid: cipherId,
          fileName: uploaded.fileName,
          fileSize: uploaded.size,
          key: uploaded.key,
          r2Key,
          uploadedAt: now,
          createdAt: now,
        }),
        ...attachmentEvent(c, loaded, EventType.CipherAttachmentCreated),
        ...touchStatements(c, loaded, now),
      ])
    } catch (e) {
      // Re-read the row from primary before deleting: on an ambiguous D1 error the batch may have committed.
      const primaryDb = createDb(c.env.DB_PRIMARY ?? c.env.DB)
      const row = await primaryDb
        .select({ id: schema.attachments.id })
        .from(schema.attachments)
        .where(eq(schema.attachments.id, attachmentId))
        .limit(1)
        .catch(() => null)
      if (row !== null && row.length === 0) {
        await c.env.ATTACHMENTS.delete(r2Key).catch(() => {})
      }
      throw e
    }
    await announce(c, loaded, now)
    return c.json(await cipherJsonFor(c, loaded))
  }
  r.post('/api/ciphers/:id/attachment', legacyUpload(false))
  r.post('/api/ciphers/:id/attachment-admin', legacyUpload(true))

  // Step 2: the file, streamed into R2 and checked against the declared size.
  r.post('/api/ciphers/:id/attachment/:attachmentId', async (c) => {
    const cipherId = c.req.param('id') ?? ''
    const attachmentId = c.req.param('attachmentId') ?? ''
    const db = createDb(c.env.DB)
    const loaded = await authorise(c, cipherId, true)
    const att = await requireAttachment(db, cipherId, attachmentId)
    if (att.uploadedAt != null) throw new ApiError(400, 'The attachment is already uploaded.')
    const started = Date.now()
    const claim = await db
      .update(schema.attachments)
      .set({ uploadStartedAt: started })
      .where(
        and(
          eq(schema.attachments.id, attachmentId),
          isNull(schema.attachments.uploadedAt),
          or(
            isNull(schema.attachments.uploadStartedAt),
            lt(schema.attachments.uploadStartedAt, started - UPLOAD_CLAIM_TTL_MS),
          ),
        ),
      )
    if (changes(claim) === 0)
      throw new ApiError(409, 'An upload for this attachment is in progress.')
    try {
      await storeMultipartUpload(c, att.r2Key, att.fileSize)
    } catch (e) {
      await db
        .update(schema.attachments)
        .set({ uploadStartedAt: null })
        .where(eq(schema.attachments.id, attachmentId))
      throw e
    }
    const now = Date.now()
    await runBatch(db, completeStatements(c, loaded, attachmentId, now))
    await announce(c, loaded, now)
    return c.body(null, 200)
  })

  // Replaces a stored attachment with the copy re-encrypted for the organisation when a cipher
  // is shared. The file name rides on the part's filename; a new wrapped key may come with it.
  r.post('/api/ciphers/:id/attachment/:attachmentId/share', async (c) => {
    const cipherId = c.req.param('id') ?? ''
    const attachmentId = c.req.param('attachmentId') ?? ''
    const db = createDb(c.env.DB)
    const loaded = await authorise(c, cipherId, true)
    // Re-uploading on an item that already belongs to an organisation needs manage permission.
    if (loaded.cipher.organizationUuid && !loaded.access?.manage) {
      throw new ApiError(403, 'You do not have permission to do this.')
    }
    const orgId = c.req.query('organizationId')
    if (!orgId) throw new ApiError(400, 'An organization is required.')
    if (loaded.cipher.organizationUuid ? loaded.cipher.organizationUuid !== orgId : false) {
      throw new ApiError(400, 'The item belongs to a different organization.')
    }
    if (!loaded.cipher.organizationUuid) {
      await requireMember(db, c.var.user.uuid, orgId)
    }
    const att = await requireAttachment(db, cipherId, attachmentId)
    if (att.uploadedAt == null) throw new ApiError(404, 'Attachment not found.')
    // Write to a fresh R2 key so a failed DB batch never corrupts the existing blob.
    const newR2Key = attachmentVersionKey(cipherId, attachmentId)
    const uploaded = await storeMultipartFormUpload(c, newR2Key)
    if (
      (uploaded.key && uploaded.key.length > MAX_ENC_NAME) ||
      uploaded.fileName.length > MAX_ENC_NAME
    ) {
      await c.env.ATTACHMENTS.delete(newR2Key).catch(() => {})
      throw new ApiError(400, 'The request is invalid.')
    }
    const now = Date.now()
    const swapped = sql`exists (select 1 from ${schema.attachments} where ${schema.attachments.id} = ${att.id} and ${schema.attachments.r2Key} = ${newR2Key})`
    let committed = false
    try {
      const results = await runBatch(db, [
        db
          .update(schema.attachments)
          .set({
            r2Key: newR2Key,
            fileSize: uploaded.size,
            fileName: uploaded.fileName || att.fileName,
            ...(uploaded.key ? { key: uploaded.key } : {}),
          })
          .where(and(eq(schema.attachments.id, att.id), eq(schema.attachments.r2Key, att.r2Key))),
        ...touchStatements(c, loaded, now, swapped),
      ])
      if (changes(results[0]) === 0) {
        await c.env.ATTACHMENTS.delete(newR2Key).catch(() => {})
        throw new ApiError(409, 'The attachment was modified concurrently.')
      }
      committed = true
    } catch (e) {
      if (!committed && !(e instanceof ApiError && e.status === 409)) {
        // Re-read the row from primary before deleting: on an ambiguous D1 error the batch may have committed.
        const primaryDb = createDb(c.env.DB_PRIMARY ?? c.env.DB)
        const row = await primaryDb
          .select({ r2Key: schema.attachments.r2Key })
          .from(schema.attachments)
          .where(eq(schema.attachments.id, att.id))
          .limit(1)
          .catch(() => null)
        if (row !== null && row[0]?.r2Key !== newR2Key) {
          await c.env.ATTACHMENTS.delete(newR2Key).catch(() => {})
        }
      }
      throw e
    }
    deleteBlobs(c, [att.r2Key])
    await announce(c, loaded, now)
    return c.body(null, 200)
  })

  r.get('/api/ciphers/:id/attachment/:attachmentId/renew', async (c) => {
    const cipherId = c.req.param('id') ?? ''
    const attachmentId = c.req.param('attachmentId') ?? ''
    const db = createDb(c.env.DB)
    const loaded = await authorise(c, cipherId, true)
    await requireAttachment(db, cipherId, attachmentId)
    return c.json(await uploadData(c, loaded, attachmentId))
  })

  const get = async (c: Ctx) => {
    const db = createDb(c.env.DB)
    const cipherId = c.req.param('id') ?? ''
    await authorise(c, cipherId, false, isAdmin(c))
    const att = await requireAttachment(db, cipherId, c.req.param('attachmentId') ?? '')
    if (att.uploadedAt == null) throw new ApiError(404, 'Attachment not found.')
    return c.json(await attachmentJson(c.env, att))
  }
  r.get('/api/ciphers/:id/attachment/:attachmentId', get)
  r.get('/api/ciphers/:id/attachment/:attachmentId/admin', get)

  const remove = async (c: Ctx) => {
    const cipherId = c.req.param('id') ?? ''
    const db = createDb(c.env.DB)
    // Deleting follows the item's delete permission (edit or manage), not edit alone.
    const loaded = await authorise(c, cipherId, false, isAdmin(c))
    if (loaded.access && !(loaded.access.edit || loaded.access.manage)) {
      throw new ApiError(403, 'You do not have permission to edit this item.')
    }
    const att = await requireAttachment(db, cipherId, c.req.param('attachmentId') ?? '')
    const now = Date.now()
    await runBatch(db, [
      db.delete(schema.attachments).where(eq(schema.attachments.id, att.id)),
      ...attachmentEvent(c, loaded, EventType.CipherAttachmentDeleted),
      ...touchStatements(c, loaded, now),
    ])
    deleteBlobs(c, [att.r2Key])
    await announce(c, loaded, now)
    return c.json({ cipher: await cipherJsonFor(c, loaded) })
  }
  r.delete('/api/ciphers/:id/attachment/:attachmentId', remove)
  r.delete('/api/ciphers/:id/attachment/:attachmentId/admin', remove)
  r.post('/api/ciphers/:id/attachment/:attachmentId/delete', remove)
  // Obsolete spelling of the `DELETE .../admin` route, still routed by the official server.
  r.post('/api/ciphers/:id/attachment/:attachmentId/delete-admin', remove)
}

/** Signed download: `GET /attachments/:cipherId/:attachmentId?token=`. */
export async function downloadAttachment(c: Ctx) {
  const cipherId = c.req.param('cipherId') ?? ''
  const attachmentId = c.req.param('attachmentId') ?? ''
  const ok = await verifyBlobToken(
    c.env,
    ATTACHMENT_AUD,
    `${cipherId}/${attachmentId}`,
    c.req.query('token'),
  )
  if (!ok) throw new ApiError(401, 'Invalid or expired download link.')
  return serveAttachment(c, cipherId, attachmentId)
}

/**
 * `GET /api/ciphers/attachment/download?token=`: the local storage download of the official
 * server. The signed token names the attachment, so no sign-in is needed. Same tokens as the
 * path form above.
 */
export async function downloadAttachmentByToken(c: Ctx) {
  const subject = await readBlobToken(c.env, ATTACHMENT_AUD, c.req.query('token'))
  const [cipherId, attachmentId, ...rest] = (subject ?? '').split('/')
  if (!cipherId || !attachmentId || rest.length > 0) {
    throw new ApiError(401, 'Invalid or expired download link.')
  }
  return serveAttachment(c, cipherId, attachmentId)
}

const MAX_AZURE_EVENTS_BYTES = 64 * 1024

/**
 * `POST /api/ciphers/attachment/validate/azure`: the Azure Event Grid hook. Attachments live in
 * R2, so no storage event ever arrives. Subscription handshakes get the usual answer and every
 * other event is accepted and ignored, as a server that stores files locally does.
 */
export async function validateAzureEvents(c: Ctx) {
  // An anonymous endpoint: refuse a large body before it is read.
  const declared = Number(c.req.header('Content-Length') ?? 0)
  if (declared > MAX_AZURE_EVENTS_BYTES) throw new ApiError(413, 'The request is too large.')
  const text = await c.req.text().catch(() => '')
  if (text.length > MAX_AZURE_EVENTS_BYTES) throw new ApiError(413, 'The request is too large.')
  const events: unknown = (() => {
    try {
      return JSON.parse(text)
    } catch {
      return null
    }
  })()
  if (!Array.isArray(events)) throw new ApiError(400, 'The request is invalid.')
  for (const event of events) {
    const e = event as { eventType?: unknown; data?: { validationCode?: unknown } }
    if (
      e?.eventType === 'Microsoft.EventGrid.SubscriptionValidationEvent' &&
      typeof e.data?.validationCode === 'string'
    ) {
      return c.json({ validationResponse: e.data.validationCode })
    }
  }
  return c.body(null, 200)
}

async function serveAttachment(c: Ctx, cipherId: string, attachmentId: string) {
  const att = await requireAttachment(createDb(c.env.DB), cipherId, attachmentId)
  const object = await c.env.ATTACHMENTS.get(att.r2Key)
  if (!object) throw new ApiError(404, 'Attachment not found.')
  return new Response(object.body, {
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(object.size),
      'Content-Disposition': 'attachment',
      'Cache-Control': 'private, no-store',
    },
  })
}
