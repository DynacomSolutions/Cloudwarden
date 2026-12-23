import { and, eq, inArray, isNull, sql } from 'drizzle-orm'
import type { Context, Next } from 'hono'
import { Hono } from 'hono'
import { z } from 'zod'
import { verifyMasterPassword } from '../auth/passwords'
import { changes, createDb, type Db, schema } from '../db'
import { later } from '../email/send'
import type { Env } from '../env'
import { ApiError } from '../errors'
import { MAX_ENC_NAME, MAX_IMPORT_BODY } from '../limits'
import { PushType } from '../notifications/publish'
import { notifyCiphers } from '../notifications/vault-events'
import {
  bumpOrgRevision,
  canManageAllCiphers,
  isAdminRole,
  leaseRestricted,
  limitsItemDeletion,
  loadUserAccess,
  type Member,
  manageAll,
  requireMember,
  requireOwner,
  requirePermission,
} from '../orgs/access'
import {
  accessToCipher,
  adminItemAccessFor,
  assertWritableCollections,
  folderLinks,
  type ItemAccess,
  itemAccess,
  linkedCollections,
  linkedCollectionsByCipher,
  listOrgCipherRows,
  loadCipherById,
  orgCipherJson,
  setUserStateStatement,
  setUserStateStatementsIfAt,
  userCipherState,
  userCipherStates,
  userFolderStatements,
  userFolderStatementsIfAt,
} from '../orgs/ciphers'
import { EventType, Status } from '../orgs/constants'
import { eventStatement, eventStatementIfCipher } from '../orgs/events'
import {
  activeMemberIds,
  cipherRecipients,
  notifyCiphersChanged,
  notifyOrgCipher,
} from '../orgs/notify'
import { assertPersonalOwnershipAllowed } from '../orgs/policies'
import { authOnce, batch } from '../orgs/util'
import { parseBody } from '../validation'
import {
  attachmentsByCipher,
  orgAttachmentsByCipher,
  userAttachmentsByCipher,
} from '../vault/attachments'
import {
  bumpRevision,
  type CipherBody,
  checkRevision,
  chunk,
  cipherJson,
  cipherSchema,
  cipherValues,
  requireFolder,
  STALE_MESSAGE,
  setFolderStatements,
  stillAt,
} from '../vault/ciphers'

/**
 * Organisation-aware cipher routes. Mounted before the personal vault router: each handler
 * deals with organisation items and calls `next()` for everything else, so personal behaviour
 * stays in `routes/ciphers.ts`.
 */
export const orgCiphers = new Hono<Env>()
orgCiphers.use('/api/ciphers', authOnce)
orgCiphers.use('/api/ciphers/*', authOnce)

type Ctx = Context<Env>
type CipherRecord = typeof schema.ciphers.$inferSelect

const MAX_BULK = 500
const list = (data: unknown[]) => ({ object: 'list', data, continuationToken: null })
const idParam = (c: Ctx) => c.req.param('id') ?? ''
const NOT_FOUND = () => new ApiError(404, 'Cipher not found.')

interface Resolved {
  cipher: CipherRecord
  access: ItemAccess
  member?: Member
}

/** Resolves an organisation item for the caller; null when the id is not an organisation item. */
async function resolve(c: Ctx, id: string, admin: boolean): Promise<Resolved | null> {
  const db = createDb(c.env.DB)
  const cipher = await loadCipherById(db, id)
  if (!cipher?.organizationUuid) return null
  if (admin) {
    const member = await requireMember(db, c.var.user.uuid, cipher.organizationUuid)
    if (!(await manageAll(db, member)))
      throw new ApiError(403, 'You do not have permission to do this.')
    return { cipher, access: await adminItemAccessFor(db, c.var.user.uuid, member, cipher), member }
  }
  const access = await accessToCipher(db, c.var.user.uuid, cipher)
  if (!access) throw NOT_FOUND()
  return { cipher, access }
}

async function userFolderOf(db: Db, userUuid: string, cipherUuid: string) {
  return (await folderLinks(db, userUuid)).get(cipherUuid) ?? null
}

/** The item as the caller sees it, read fresh from the database. */
async function respond(c: Ctx, id: string, admin: boolean) {
  const db = createDb(c.env.DB)
  const r = await resolve(c, id, admin)
  if (!r) throw NOT_FOUND()
  const [folderId, state, atts] = await Promise.all([
    userFolderOf(db, c.var.user.uuid, id),
    userCipherState(db, c.var.user.uuid, id),
    r.access.restricted ? Promise.resolve(null) : attachmentsByCipher(c.env, db, [id]),
  ])
  return c.json(
    orgCipherJson({ cipher: r.cipher, folderId, access: r.access, state }, atts?.get(id) ?? null),
  )
}

/** With "limit item deletion" on, only Manage access deletes or restores items (TASKS #231). */
const canDelete = (a: ItemAccess, limited: boolean) => (limited ? a.manage : a.edit || a.manage)

// ----- create -----

async function createOrgCipher(c: Ctx, body: CipherBody, collectionIds: string[], admin: boolean) {
  const db = createDb(c.env.DB)
  const user = c.var.user
  const orgUuid = body.organizationId as string
  const member = await requireMember(db, user.uuid, orgUuid)
  const manager = await manageAll(db, member)
  if (admin && !manager) throw new ApiError(403, 'You do not have permission to do this.')
  if (!admin && collectionIds.length === 0 && !manager && !member.accessAll) {
    throw new ApiError(400, 'You must select at least one collection.')
  }
  await assertWritableCollections(db, user.uuid, member, orgUuid, collectionIds)
  if (body.folderId) await requireFolder(db, user.uuid, body.folderId)
  const id = crypto.randomUUID()
  const now = Date.now()
  const unique = [...new Set(collectionIds)]
  await batch(db, [
    db.insert(schema.ciphers).values({
      uuid: id,
      userUuid: null,
      organizationUuid: orgUuid,
      ...cipherValues(body),
      favorite: false,
      createdAt: now,
      updatedAt: now,
    }),
    ...unique.map((collectionUuid) =>
      db.insert(schema.ciphersCollections).values({ cipherUuid: id, collectionUuid }),
    ),
    ...(body.folderId && !admin
      ? [db.insert(schema.foldersCiphers).values({ cipherUuid: id, folderUuid: body.folderId })]
      : []),
    ...(body.favorite ? [setUserStateStatement(db, user.uuid, id, { favorite: true })] : []),
    eventStatement(db, c, {
      type: EventType.CipherCreated,
      organizationUuid: orgUuid,
      cipherUuid: id,
    }),
    bumpOrgRevision(db, orgUuid, now),
  ])
  const ref = { uuid: id, organizationUuid: orgUuid }
  notifyOrgCipher(c, PushType.SyncCipherCreate, ref, await cipherRecipients(db, ref), now)
  return respond(c, id, admin)
}

const createSchema = z.object({
  cipher: cipherSchema,
  collectionIds: z.array(z.string()).nullish(),
})

orgCiphers.post('/api/ciphers', async (c, next) => {
  const body = await parseBody(c, cipherSchema)
  if (body.organizationId) return createOrgCipher(c, body, [], false)
  await assertPersonalOwnershipAllowed(createDb(c.env.DB), c.var.user.uuid)
  return next()
})

orgCiphers.post('/api/ciphers/create', async (c, next) => {
  const body = await parseBody(c, createSchema)
  if (body.cipher.organizationId) {
    return createOrgCipher(c, body.cipher, body.collectionIds ?? [], false)
  }
  if (body.collectionIds?.length) {
    throw new ApiError(400, 'Collections can only be set on organization items.')
  }
  await assertPersonalOwnershipAllowed(createDb(c.env.DB), c.var.user.uuid)
  return next()
})

orgCiphers.post('/api/ciphers/admin', async (c) => {
  const body = await parseBody(c, createSchema)
  if (!body.cipher.organizationId) throw new ApiError(400, 'An organization is required.')
  return createOrgCipher(c, body.cipher, body.collectionIds ?? [], true)
})

orgCiphers.post('/api/ciphers/import', async (c, next) => {
  const body = await parseBody(
    c,
    z.object({ ciphers: z.array(z.unknown()).default([]) }),
    MAX_IMPORT_BODY,
  )
  if (body.ciphers.length > 0) {
    await assertPersonalOwnershipAllowed(createDb(c.env.DB), c.var.user.uuid)
  }
  return next()
})

const importOrgSchema = z.object({
  ciphers: z.array(cipherSchema).default([]),
  collections: z
    .array(
      z.object({ name: z.string().min(1).max(MAX_ENC_NAME), externalId: z.string().nullish() }),
    )
    .default([]),
  collectionRelationships: z
    .array(z.object({ key: z.number().int(), value: z.number().int() }))
    .default([]),
})
orgCiphers.post('/api/ciphers/import-organization', async (c) => {
  const orgUuid = c.req.query('organizationId') ?? ''
  const db = createDb(c.env.DB)
  await requirePermission(db, c.var.user.uuid, orgUuid, 'accessImportExport')
  const body = await parseBody(c, importOrgSchema, MAX_IMPORT_BODY)
  if (body.ciphers.length > 7000)
    throw new ApiError(400, 'You cannot import this much data at once.')
  for (const r of body.collectionRelationships) {
    if (
      r.key < 0 ||
      r.key >= body.ciphers.length ||
      r.value < 0 ||
      r.value >= body.collections.length
    ) {
      throw new ApiError(400, 'Invalid collection relationship.')
    }
  }
  const now = Date.now()
  const collectionIds = body.collections.map(() => crypto.randomUUID())
  const cipherIds = body.ciphers.map(() => crypto.randomUUID())
  await batch(db, [
    ...body.collections.map((col, i) =>
      db.insert(schema.collections).values({
        uuid: collectionIds[i] as string,
        organizationUuid: orgUuid,
        name: col.name,
        externalId: col.externalId ?? null,
        createdAt: now,
        updatedAt: now,
      }),
    ),
    ...body.ciphers.map((ci, i) =>
      db.insert(schema.ciphers).values({
        uuid: cipherIds[i] as string,
        userUuid: null,
        organizationUuid: orgUuid,
        ...cipherValues(ci),
        favorite: false,
        createdAt: now,
        updatedAt: now,
      }),
    ),
    ...body.collectionRelationships.map((r) =>
      db.insert(schema.ciphersCollections).values({
        cipherUuid: cipherIds[r.key] as string,
        collectionUuid: collectionIds[r.value] as string,
      }),
    ),
    bumpOrgRevision(db, orgUuid, now),
  ])
  notifyCiphersChanged(c, await activeMemberIds(db, orgUuid), now)
  return c.body(null, 200)
})

// ----- organisation listings -----

// True when an organisation the caller can manage fully holds a live item in no collection.
orgCiphers.get('/api/ciphers/has-unassigned-ciphers', async (c) => {
  const db = createDb(c.env.DB)
  const memberships = await db
    .select()
    .from(schema.usersOrganizations)
    .where(
      and(
        eq(schema.usersOrganizations.userUuid, c.var.user.uuid),
        eq(schema.usersOrganizations.status, Status.Confirmed),
      ),
    )
  const orgs: string[] = []
  const adminOrgs: string[] = []
  for (const m of memberships) {
    if (!canManageAllCiphers(m)) continue
    if (isAdminRole(m)) adminOrgs.push(m.organizationUuid)
    else orgs.push(m.organizationUuid)
  }
  for (const part of chunk(adminOrgs)) {
    const allowed = await db
      .select({ uuid: schema.organizations.uuid })
      .from(schema.organizations)
      .where(
        and(
          inArray(schema.organizations.uuid, part),
          eq(schema.organizations.allowAdminAccessToAllCollectionItems, true),
        ),
      )
    for (const o of allowed) orgs.push(o.uuid)
  }
  if (orgs.length === 0) return c.json(false)
  for (const part of chunk(orgs)) {
    const [row] = await db
      .select({ uuid: schema.ciphers.uuid })
      .from(schema.ciphers)
      .where(
        and(
          inArray(schema.ciphers.organizationUuid, part),
          isNull(schema.ciphers.deletedAt),
          sql`not exists (select 1 from ciphers_collections cc where cc.cipher_uuid = ${schema.ciphers.uuid})`,
        ),
      )
      .limit(1)
    if (row !== undefined) return c.json(true)
  }
  return c.json(false)
})

/** Every item of an organisation for members who manage all items; `loginsOnly` keeps logins. */
async function organizationDetails(c: Ctx, loginsOnly: boolean) {
  const db = createDb(c.env.DB)
  const orgUuid = c.req.query('organizationId') ?? ''
  const member = await requireMember(db, c.var.user.uuid, orgUuid)
  if (!(await manageAll(db, member)))
    throw new ApiError(403, 'You do not have permission to do this.')
  const ua = isAdminRole(member) ? null : await loadUserAccess(db, c.var.user.uuid)
  const [rows, links, folders, states, atts] = await Promise.all([
    db
      .select()
      .from(schema.ciphers)
      .where(
        loginsOnly
          ? and(eq(schema.ciphers.organizationUuid, orgUuid), eq(schema.ciphers.atype, 1))
          : eq(schema.ciphers.organizationUuid, orgUuid),
      ),
    db
      .select({
        cipher: schema.ciphersCollections.cipherUuid,
        id: schema.ciphersCollections.collectionUuid,
      })
      .from(schema.ciphersCollections)
      .innerJoin(
        schema.collections,
        eq(schema.collections.uuid, schema.ciphersCollections.collectionUuid),
      )
      .where(eq(schema.collections.organizationUuid, orgUuid)),
    folderLinks(db, c.var.user.uuid),
    userCipherStates(db, c.var.user.uuid),
    orgAttachmentsByCipher(c.env, db, [orgUuid]),
  ])
  // An administrator opening the whole organisation vault is itself audited.
  later(
    c,
    batch(db, [
      eventStatement(db, c, {
        type: EventType.OrganizationVaultAccessed,
        organizationUuid: orgUuid,
      }),
    ]).catch(() => undefined),
  )
  const byCipher = new Map<string, string[]>()
  for (const l of links) byCipher.set(l.cipher, [...(byCipher.get(l.cipher) ?? []), l.id])
  return c.json(
    list(
      rows.map((cipher) => {
        const collectionIds = byCipher.get(cipher.uuid) ?? []
        // A custom member who manages every item is restricted like any member (owners and admins are not).
        const restricted = ua ? leaseRestricted(ua, orgUuid, cipher.uuid, collectionIds) : false
        return orgCipherJson(
          {
            cipher,
            folderId: folders.get(cipher.uuid) ?? null,
            state: states.get(cipher.uuid),
            access: {
              edit: !restricted,
              viewPassword: !restricted,
              manage: !restricted,
              collectionIds,
              restricted,
            },
          },
          restricted ? null : (atts.get(cipher.uuid) ?? null),
        )
      }),
    ),
  )
}

orgCiphers.get('/api/ciphers/organization-details', (c) => organizationDetails(c, false))
orgCiphers.get('/api/ciphers/organization-details/logins', (c) => organizationDetails(c, true))

orgCiphers.get('/api/ciphers/organization-details/assigned', async (c) => {
  const db = createDb(c.env.DB)
  const orgUuid = c.req.query('organizationId') ?? ''
  await requireMember(db, c.var.user.uuid, orgUuid)
  const rows = (await listOrgCipherRows(db, c.var.user.uuid)).filter(
    (r) => r.cipher.organizationUuid === orgUuid,
  )
  const visible = new Set(rows.filter((r) => !r.access.restricted).map((r) => r.cipher.uuid))
  const atts =
    visible.size > 0 ? await orgAttachmentsByCipher(c.env, db, [orgUuid], visible) : new Map()
  return c.json(
    list(
      rows.map((r) =>
        orgCipherJson(r, r.access.restricted ? null : (atts.get(r.cipher.uuid) ?? null)),
      ),
    ),
  )
})

// ----- sharing -----

const shareSchema = z.object({
  cipher: cipherSchema,
  collectionIds: z.array(z.string()).default([]),
})

/** Validates one personal item moving into an organisation and returns its statements. */
async function shareStatements(
  c: Ctx,
  db: Db,
  member: Member,
  id: string,
  body: CipherBody,
  collectionIds: string[],
  now: number,
  preloaded?: CipherRecord,
  collectionsChecked = false,
) {
  const user = c.var.user
  const orgUuid = body.organizationId as string
  const cipher = preloaded ?? (await loadCipherById(db, id))
  if (!cipher || cipher.userUuid !== user.uuid) throw NOT_FOUND()
  if (cipher.organizationUuid)
    throw new ApiError(400, 'This item already belongs to an organization.')
  checkRevision(cipher, body.lastKnownRevisionDate)
  if (!collectionsChecked) {
    await assertWritableCollections(db, user.uuid, member, orgUuid, collectionIds)
  }
  return [
    db
      .update(schema.ciphers)
      .set({
        ...cipherValues(body),
        // Favourite and archive were the owner's; from now on they are per member.
        favorite: false,
        archivedAt: null,
        userUuid: null,
        organizationUuid: orgUuid,
        updatedAt: now,
      })
      .where(and(eq(schema.ciphers.uuid, id), eq(schema.ciphers.userUuid, user.uuid))),
    ...(body.favorite || cipher.archivedAt != null
      ? [
          setUserStateStatement(db, user.uuid, id, {
            favorite: body.favorite ?? false,
            archivedAt: cipher.archivedAt,
          }),
        ]
      : []),
    ...[...new Set(collectionIds)].map((collectionUuid) =>
      db.insert(schema.ciphersCollections).values({ cipherUuid: id, collectionUuid }),
    ),
    eventStatement(db, c, {
      type: EventType.CipherShared,
      organizationUuid: orgUuid,
      cipherUuid: id,
    }),
  ]
}

async function shareTarget(c: Ctx, db: Db, body: CipherBody, collectionIds: string[]) {
  if (!body.organizationId) throw new ApiError(400, 'An organization is required.')
  if (collectionIds.length === 0)
    throw new ApiError(400, 'You must select at least one collection.')
  return requireMember(db, c.var.user.uuid, body.organizationId)
}

// The `POST` spellings of the bulk routes are obsolete but still routed by the official server.
// They must be registered before `:id`, which would read `share`, `move` or `delete-admin` as an id.
orgCiphers.on(['PUT', 'POST'], '/api/ciphers/share', async (c) => {
  const body = await parseBody(
    c,
    z.object({
      ciphers: z.array(cipherSchema.extend({ id: z.string().min(1) })).max(MAX_BULK),
      collectionIds: z.array(z.string()).default([]),
    }),
    MAX_IMPORT_BODY,
  )
  const db = createDb(c.env.DB)
  const first = body.ciphers[0]
  if (!first) return c.json(list([]))
  const orgs = new Set(body.ciphers.map((x) => x.organizationId))
  if (orgs.size !== 1)
    throw new ApiError(400, 'All items must be shared with the same organization.')
  const member = await shareTarget(c, db, first, body.collectionIds)
  await assertWritableCollections(
    db,
    c.var.user.uuid,
    member,
    member.organizationUuid,
    body.collectionIds,
  )
  const ids = body.ciphers.map((x) => x.id)
  const preloaded = new Map((await loadMany(db, ids)).map((r) => [r.uuid, r]))
  const now = Date.now()
  const statements: unknown[] = []
  for (const ci of body.ciphers) {
    statements.push(
      ...(await shareStatements(
        c,
        db,
        member,
        ci.id,
        ci,
        body.collectionIds,
        now,
        preloaded.get(ci.id),
        true,
      )),
    )
  }
  await batch(db, [
    ...statements,
    bumpRevision(db, c.var.user.uuid, now),
    bumpOrgRevision(db, member.organizationUuid, now),
  ])
  notifyCiphersChanged(c, await activeMemberIds(db, member.organizationUuid), now)
  const [fresh, links, folders, states, ua, atts] = await Promise.all([
    loadMany(db, ids),
    linkedCollectionsByCipher(db, ids),
    folderLinks(db, c.var.user.uuid),
    userCipherStates(db, c.var.user.uuid),
    loadUserAccess(db, c.var.user.uuid),
    orgAttachmentsByCipher(c.env, db, [member.organizationUuid], new Set(ids)),
  ])
  const byId = new Map(fresh.map((r) => [r.uuid, r]))
  const out = []
  for (const ci of body.ciphers) {
    const cipher = byId.get(ci.id)
    const access = cipher && itemAccess(ua, member.organizationUuid, links.get(ci.id) ?? [], ci.id)
    if (cipher && access) {
      out.push(
        orgCipherJson(
          {
            cipher,
            folderId: folders.get(ci.id) ?? null,
            access,
            state: states.get(ci.id),
          },
          access.restricted ? null : (atts.get(ci.id) ?? null),
        ),
      )
    }
  }
  return c.json(list(out))
})

const shareOne = async (c: Ctx) => {
  const id = idParam(c)
  const body = await parseBody(c, shareSchema)
  const db = createDb(c.env.DB)
  const member = await shareTarget(c, db, body.cipher, body.collectionIds)
  const now = Date.now()
  await batch(db, [
    ...(await shareStatements(c, db, member, id, body.cipher, body.collectionIds, now)),
    bumpRevision(db, c.var.user.uuid, now),
    bumpOrgRevision(db, member.organizationUuid, now),
  ])
  const ref = { uuid: id, organizationUuid: member.organizationUuid }
  notifyOrgCipher(c, PushType.SyncCipherUpdate, ref, await cipherRecipients(db, ref), now)
  return respond(c, id, false)
}

// ----- bulk delete, restore and move (static paths before `/:id`) -----

const bulkSchema = z.object({
  ids: z.array(z.string()).max(MAX_BULK).default([]),
  organizationId: z.string().nullish(),
})
type BulkOp = 'soft' | 'restore' | 'hard'
const OP_EVENT = {
  soft: EventType.CipherSoftDeleted,
  restore: EventType.CipherRestored,
  hard: EventType.CipherDeleted,
}

async function loadMany(db: Db, ids: string[]): Promise<CipherRecord[]> {
  const found: CipherRecord[] = []
  for (const part of chunk([...new Set(ids)])) {
    found.push(
      ...(await db.select().from(schema.ciphers).where(inArray(schema.ciphers.uuid, part))),
    )
  }
  if (found.length !== new Set(ids).size) throw NOT_FOUND()
  return found
}

function bulk(op: BulkOp, admin: boolean, respondList: boolean) {
  return async (c: Ctx, next: Next) => {
    const body = await parseBody(c, bulkSchema)
    const db = createDb(c.env.DB)
    const user = c.var.user
    if (!admin && body.ids.length === 0) return next()
    const rows = body.ids.length ? await loadMany(db, body.ids) : []
    if (!admin && !rows.some((r) => r.organizationUuid)) return next()

    let adminMember: Member | undefined
    if (admin) {
      if (!body.organizationId) throw new ApiError(400, 'An organization is required.')
      adminMember = await requireMember(db, user.uuid, body.organizationId)
      if (!(await manageAll(db, adminMember)))
        throw new ApiError(403, 'You do not have permission to do this.')
    }
    const ua =
      admin && adminMember && isAdminRole(adminMember) ? null : await loadUserAccess(db, user.uuid)
    const orgCipherIds = rows.filter((r) => r.organizationUuid).map((r) => r.uuid)
    const links =
      orgCipherIds.length > 0 && (ua !== null || respondList)
        ? await linkedCollectionsByCipher(db, orgCipherIds)
        : new Map<string, string[]>()
    const orgs = new Set<string>()
    for (const row of rows) {
      if (admin) {
        if (row.organizationUuid !== body.organizationId) throw NOT_FOUND()
        // A custom manager cannot delete or restore an item that an access rule restricts for them.
        if (
          ua &&
          leaseRestricted(ua, body.organizationId as string, row.uuid, links.get(row.uuid) ?? [])
        ) {
          throw new ApiError(403, 'A lease is required to change this item.')
        }
      } else if (!row.organizationUuid) {
        if (row.userUuid !== user.uuid) throw NOT_FOUND()
        continue
      } else {
        const a = ua && itemAccess(ua, row.organizationUuid, links.get(row.uuid) ?? [], row.uuid)
        if (!a) throw NOT_FOUND()
        if (!canDelete(a, ua.limitDeletionOrgs.has(row.organizationUuid)))
          throw new ApiError(403, 'You do not have permission to do this.')
      }
      orgs.add(row.organizationUuid as string)
    }
    const now = Date.now()
    const ids = rows.map((r) => r.uuid)
    await batch(db, [
      ...chunk(ids).map((part) =>
        op === 'hard'
          ? db.delete(schema.ciphers).where(inArray(schema.ciphers.uuid, part))
          : db
              .update(schema.ciphers)
              .set({ deletedAt: op === 'soft' ? now : null, updatedAt: now })
              .where(inArray(schema.ciphers.uuid, part)),
      ),
      ...rows
        .filter((r) => r.organizationUuid)
        .map((r) =>
          eventStatement(db, c, {
            type: OP_EVENT[op],
            organizationUuid: r.organizationUuid,
            cipherUuid: r.uuid,
          }),
        ),
      bumpRevision(db, user.uuid, now),
      ...[...orgs].map((o) => bumpOrgRevision(db, o, now)),
    ])
    const people = [user.uuid]
    for (const o of orgs) people.push(...(await activeMemberIds(db, o)))
    notifyCiphersChanged(c, people, now)
    if (!respondList) return c.body(null, 200)
    const idSet = new Set(ids)
    const hasPersonal = rows.some((r) => !r.organizationUuid)
    const [fresh, folders, states, accessUa, personalAtts, orgAtts] = await Promise.all([
      loadMany(db, ids),
      folderLinks(db, user.uuid),
      userCipherStates(db, user.uuid),
      ua ? Promise.resolve(ua) : loadUserAccess(db, user.uuid),
      hasPersonal ? userAttachmentsByCipher(c.env, db, user.uuid) : Promise.resolve(new Map()),
      orgs.size > 0
        ? orgAttachmentsByCipher(c.env, db, [...orgs], idSet)
        : Promise.resolve(new Map()),
    ])
    const out = []
    for (const cipher of fresh) {
      const folderId = folders.get(cipher.uuid) ?? null
      if (!cipher.organizationUuid) {
        out.push(cipherJson({ cipher, folderId }, personalAtts.get(cipher.uuid) ?? null))
        continue
      }
      const linked = links.get(cipher.uuid) ?? []
      const access = admin
        ? await adminItemAccessFor(db, user.uuid, adminMember as Member, cipher, accessUa, linked)
        : itemAccess(accessUa, cipher.organizationUuid, linked, cipher.uuid)
      if (access) {
        out.push(
          orgCipherJson(
            { cipher, folderId, access, state: states.get(cipher.uuid) },
            access.restricted ? null : (orgAtts.get(cipher.uuid) ?? null),
          ),
        )
      }
    }
    return c.json(list(out))
  }
}

orgCiphers.put('/api/ciphers/delete', bulk('soft', false, false))
orgCiphers.post('/api/ciphers/delete', bulk('hard', false, false))
orgCiphers.delete('/api/ciphers', bulk('hard', false, false))
orgCiphers.put('/api/ciphers/restore', bulk('restore', false, true))
orgCiphers.on(['PUT', 'POST'], '/api/ciphers/delete-admin', bulk('soft', true, false))
orgCiphers.delete('/api/ciphers/admin', bulk('hard', true, false))
orgCiphers.put('/api/ciphers/restore-admin', bulk('restore', true, true))

orgCiphers.on(['PUT', 'POST'], '/api/ciphers/move', async (c, next) => {
  const body = await parseBody(
    c,
    z.object({
      ids: z.array(z.string()).max(MAX_BULK).default([]),
      folderId: z.string().nullish(),
    }),
  )
  const db = createDb(c.env.DB)
  const user = c.var.user
  if (body.ids.length === 0) return next()
  const rows = await loadMany(db, body.ids)
  if (!rows.some((r) => r.organizationUuid)) return next()
  if (body.folderId) await requireFolder(db, user.uuid, body.folderId)
  const [ua, links] = await Promise.all([
    loadUserAccess(db, user.uuid),
    linkedCollectionsByCipher(
      db,
      rows.filter((r) => r.organizationUuid).map((r) => r.uuid),
    ),
  ])
  const now = Date.now()
  const statements: unknown[] = []
  for (const row of rows) {
    if (!row.organizationUuid) {
      if (row.userUuid !== user.uuid) throw NOT_FOUND()
      statements.push(
        ...setFolderStatements(db, row.uuid, body.folderId ?? null),
        db.update(schema.ciphers).set({ updatedAt: now }).where(eq(schema.ciphers.uuid, row.uuid)),
      )
    } else {
      if (!itemAccess(ua, row.organizationUuid, links.get(row.uuid) ?? [], row.uuid))
        throw NOT_FOUND()
      // A folder is private to its owner, so moving an organisation item changes nothing for others.
      statements.push(...userFolderStatements(db, user.uuid, row.uuid, body.folderId ?? null))
    }
  }
  await batch(db, [...statements, bumpRevision(db, user.uuid, now)])
  return c.body(null, 204)
})

orgCiphers.post('/api/ciphers/purge', async (c, next) => {
  const orgUuid = c.req.query('organizationId')
  if (!orgUuid) return next()
  const { masterPasswordHash } = await parseBody(
    c,
    z.object({ masterPasswordHash: z.string().min(1) }),
  )
  const db = createDb(c.env.DB)
  await requireOwner(db, c.var.user.uuid, orgUuid)
  if (!(await verifyMasterPassword(c.var.user, masterPasswordHash))) {
    throw new ApiError(400, 'Invalid password.', { masterPasswordHash: ['Invalid password.'] })
  }
  await batch(db, [
    bumpOrgRevision(db, orgUuid, Date.now()),
    db.delete(schema.ciphers).where(eq(schema.ciphers.organizationUuid, orgUuid)),
    eventStatement(db, c, { type: EventType.OrganizationPurgedVault, organizationUuid: orgUuid }),
  ])
  notifyCiphersChanged(c, await activeMemberIds(db, orgUuid))
  return c.body(null, 200)
})

orgCiphers.post('/api/ciphers/bulk-collections', async (c) => {
  const body = await parseBody(
    c,
    z.object({
      organizationId: z.string().min(1),
      cipherIds: z.array(z.string()).min(1).max(MAX_BULK),
      collectionIds: z.array(z.string()).min(1),
      removeCollections: z.boolean().nullish(),
    }),
  )
  const db = createDb(c.env.DB)
  const user = c.var.user
  const member = await requireMember(db, user.uuid, body.organizationId)
  await assertWritableCollections(db, user.uuid, member, body.organizationId, body.collectionIds)
  const [rows, ua, manager] = await Promise.all([
    loadMany(db, body.cipherIds),
    loadUserAccess(db, user.uuid),
    manageAll(db, member),
  ])
  const links = await linkedCollectionsByCipher(
    db,
    rows.map((r) => r.uuid),
  )
  for (const row of rows) {
    if (row.organizationUuid !== body.organizationId) throw NOT_FOUND()
    const linked = links.get(row.uuid) ?? []
    const a = itemAccess(ua, body.organizationId, linked, row.uuid)
    // An item the caller cannot reach does not exist for them: answer before any restriction.
    if (!a && !manager) throw NOT_FOUND()
    // A custom manager reaches every item, but not past an access rule that restricts them.
    if (!isAdminRole(member) && leaseRestricted(ua, body.organizationId, row.uuid, linked)) {
      throw new ApiError(403, 'A lease is required to change the collections of this item.')
    }
    if (a && !a.manage && !manager)
      throw new ApiError(403, 'You do not have permission to do this.')
  }
  const now = Date.now()
  const collections = [...new Set(body.collectionIds)]
  await batch(db, [
    ...rows.flatMap((row): unknown[] =>
      body.removeCollections
        ? chunk(collections).map((part) =>
            db
              .delete(schema.ciphersCollections)
              .where(
                and(
                  eq(schema.ciphersCollections.cipherUuid, row.uuid),
                  inArray(schema.ciphersCollections.collectionUuid, part),
                ),
              ),
          )
        : collections.map((collectionUuid) =>
            db
              .insert(schema.ciphersCollections)
              .values({ cipherUuid: row.uuid, collectionUuid })
              .onConflictDoNothing(),
          ),
    ),
    ...rows.map((row) =>
      eventStatement(db, c, {
        type: EventType.CipherUpdatedCollections,
        organizationUuid: body.organizationId,
        cipherUuid: row.uuid,
      }),
    ),
    ...chunk(rows.map((r) => r.uuid)).map((part) =>
      db.update(schema.ciphers).set({ updatedAt: now }).where(inArray(schema.ciphers.uuid, part)),
    ),
    bumpOrgRevision(db, body.organizationId, now),
  ])
  notifyCiphersChanged(c, await activeMemberIds(db, body.organizationId), now)
  return c.body(null, 200)
})

// ----- single items -----

orgCiphers.put('/api/ciphers/:id/share', shareOne)
orgCiphers.post('/api/ciphers/:id/share', shareOne)

const getOne = (admin: boolean) => async (c: Ctx, next: Next) =>
  (await resolve(c, idParam(c), admin)) ? respond(c, idParam(c), admin) : next()
orgCiphers.get('/api/ciphers/:id', getOne(false))
orgCiphers.get('/api/ciphers/:id/details', getOne(false))
orgCiphers.get('/api/ciphers/:id/full-details', getOne(false))
orgCiphers.get('/api/ciphers/:id/admin', getOne(true))

const update = (admin: boolean) => async (c: Ctx, next: Next) => {
  const id = idParam(c)
  const r = await resolve(c, id, admin)
  if (!r) return next()
  if (!r.access.edit) throw new ApiError(403, 'You do not have permission to edit this item.')
  const body = await parseBody(c, cipherSchema)
  const db = createDb(c.env.DB)
  const user = c.var.user
  checkRevision(r.cipher, body.lastKnownRevisionDate)
  if (body.folderId) await requireFolder(db, user.uuid, body.folderId)
  const orgUuid = r.cipher.organizationUuid as string
  // The write only applies if nobody changed the cipher since it was read; otherwise the
  // client copy is stale. A client that omits lastKnownRevisionDate skips the check above
  // but still cannot overwrite a concurrent write.
  const ts = Math.max(Date.now(), r.cipher.updatedAt + 1)
  const results = await batch(db, [
    db
      .update(schema.ciphers)
      // Favourites are per member (below), so the shared row never carries one.
      .set({ ...cipherValues(body), favorite: false, updatedAt: ts })
      .where(and(eq(schema.ciphers.uuid, id), eq(schema.ciphers.updatedAt, r.cipher.updatedAt))),
    ...(admin ? [] : userFolderStatementsIfAt(db, user.uuid, id, body.folderId ?? null, ts)),
    ...(admin || body.favorite == null
      ? []
      : setUserStateStatementsIfAt(db, user.uuid, id, { favorite: body.favorite }, ts)),
    eventStatementIfCipher(
      db,
      c,
      {
        type: EventType.CipherUpdated,
        organizationUuid: orgUuid,
        cipherUuid: id,
      },
      id,
      ts,
    ),
    bumpOrgRevision(db, orgUuid, ts, stillAt(id, ts)),
  ])
  if (changes(results[0]) === 0) throw new ApiError(400, STALE_MESSAGE)
  notifyOrgCipher(c, PushType.SyncCipherUpdate, r.cipher, await cipherRecipients(db, r.cipher), ts)
  return respond(c, id, admin)
}
orgCiphers.put('/api/ciphers/:id', update(false))
orgCiphers.post('/api/ciphers/:id', update(false))
orgCiphers.put('/api/ciphers/:id/admin', update(true))
orgCiphers.post('/api/ciphers/:id/admin', update(true))

const partial = async (c: Ctx, next: Next) => {
  const id = idParam(c)
  const r = await resolve(c, id, false)
  if (!r) return next()
  const body = await parseBody(
    c,
    z.object({ folderId: z.string().nullish(), favorite: z.boolean() }),
  )
  const db = createDb(c.env.DB)
  if (body.folderId) await requireFolder(db, c.var.user.uuid, body.folderId)
  const now = Date.now()
  await batch(db, [
    ...userFolderStatements(db, c.var.user.uuid, id, body.folderId ?? null),
    setUserStateStatement(db, c.var.user.uuid, id, { favorite: body.favorite }),
    bumpRevision(db, c.var.user.uuid, now),
  ])
  notifyCiphers(c, PushType.SyncCipherUpdate, [id], now)
  return respond(c, id, false)
}
orgCiphers.put('/api/ciphers/:id/partial', partial)
orgCiphers.post('/api/ciphers/:id/partial', partial)

/** Single-item delete, soft delete and restore, in personal-path and admin forms. */
function single(op: BulkOp, admin: boolean, respondItem: boolean) {
  return async (c: Ctx, next: Next) => {
    const id = idParam(c)
    const r = await resolve(c, id, admin)
    if (!r) return next()
    const db = createDb(c.env.DB)
    const orgUuid = r.cipher.organizationUuid as string
    if (!canDelete(r.access, await limitsItemDeletion(db, orgUuid)))
      throw new ApiError(403, 'You do not have permission to do this.')
    const now = Date.now()
    // Recipients are read first: a hard delete removes the links that decide who can see the item.
    const before = op === 'restore' ? [] : await cipherRecipients(db, r.cipher)
    await batch(db, [
      op === 'hard'
        ? db.delete(schema.ciphers).where(eq(schema.ciphers.uuid, id))
        : db
            .update(schema.ciphers)
            .set({ deletedAt: op === 'soft' ? now : null, updatedAt: now })
            .where(eq(schema.ciphers.uuid, id)),
      eventStatement(db, c, { type: OP_EVENT[op], organizationUuid: orgUuid, cipherUuid: id }),
      bumpOrgRevision(db, orgUuid, now),
    ])
    const type =
      op === 'hard'
        ? PushType.SyncLoginDelete
        : op === 'soft'
          ? PushType.SyncCipherDelete
          : PushType.SyncCipherUpdate
    notifyOrgCipher(
      c,
      type,
      r.cipher,
      op === 'restore' ? await cipherRecipients(db, r.cipher) : before,
      now,
    )
    return respondItem ? respond(c, id, admin) : c.body(null, 200)
  }
}
orgCiphers.delete('/api/ciphers/:id', single('hard', false, false))
orgCiphers.post('/api/ciphers/:id/delete', single('hard', false, false))
orgCiphers.delete('/api/ciphers/:id/admin', single('hard', true, false))
orgCiphers.put('/api/ciphers/:id/delete', single('soft', false, false))
orgCiphers.on(['PUT', 'POST'], '/api/ciphers/:id/delete-admin', single('soft', true, false))
orgCiphers.put('/api/ciphers/:id/restore', single('restore', false, true))
orgCiphers.put('/api/ciphers/:id/restore-admin', single('restore', true, true))

// ----- collections of an item -----

const collectionsSchema = z.object({ collectionIds: z.array(z.string()) })

/** Replaces the collections of an item that the caller is allowed to change; others are kept. */
const setCollections = (admin: boolean, v2: boolean) => async (c: Ctx, next: Next) => {
  const id = idParam(c)
  const r = await resolve(c, id, admin)
  if (!r) return next()
  const body = await parseBody(c, collectionsSchema)
  const db = createDb(c.env.DB)
  const user = c.var.user
  const orgUuid = r.cipher.organizationUuid as string
  const member = r.member ?? (await requireMember(db, user.uuid, orgUuid))
  const manager = await manageAll(db, member)
  // A member whom an access rule restricts cannot move the item out of its covered collections.
  if (r.access.restricted) {
    throw new ApiError(403, 'A lease is required to change the collections of this item.')
  }
  if (!r.access.manage && !manager) {
    throw new ApiError(403, 'You need manage access to change the collections of an item.')
  }
  if (body.collectionIds.length === 0 && !manager) {
    throw new ApiError(400, 'You must select at least one collection.')
  }
  const wanted = [...new Set(body.collectionIds)]
  await assertWritableCollections(db, user.uuid, member, orgUuid, wanted)

  // Collections the caller cannot write to stay linked; the rest follow the request.
  const current = await linkedCollections(db, id)
  const ua = manager ? null : await loadUserAccess(db, user.uuid)
  const writable = (col: string) => manager || (ua !== null && !isReadOnly(ua, orgUuid, col))
  const kept = current.filter((col) => !writable(col))
  const now = Date.now()
  const before = await cipherRecipients(db, r.cipher)
  await batch(db, [
    db.delete(schema.ciphersCollections).where(eq(schema.ciphersCollections.cipherUuid, id)),
    ...[...new Set([...kept, ...wanted])].map((collectionUuid) =>
      db.insert(schema.ciphersCollections).values({ cipherUuid: id, collectionUuid }),
    ),
    db.update(schema.ciphers).set({ updatedAt: now }).where(eq(schema.ciphers.uuid, id)),
    eventStatement(db, c, {
      type: EventType.CipherUpdatedCollections,
      organizationUuid: orgUuid,
      cipherUuid: id,
    }),
    bumpOrgRevision(db, orgUuid, now),
  ])
  // Members who gained or lost access both need to hear about it.
  const after = await cipherRecipients(db, r.cipher)
  notifyOrgCipher(c, PushType.SyncCipherUpdate, r.cipher, [...new Set([...before, ...after])], now)
  if (admin) return c.body(null, 200)
  if (!v2) return respond(c, id, admin)
  // The caller may have just removed their own access to the item.
  const still = await accessToCipher(db, user.uuid, r.cipher)
  if (!still) return c.json({ unavailable: true, cipher: null })
  return c.json({ unavailable: false, cipher: await (await respond(c, id, admin)).json() })
}

function isReadOnly(ua: Awaited<ReturnType<typeof loadUserAccess>>, orgUuid: string, col: string) {
  if (ua.accessAllOrgs.has(orgUuid)) return false
  return ua.grants.get(col)?.readOnly ?? true
}

orgCiphers.put('/api/ciphers/:id/collections', setCollections(false, false))
orgCiphers.post('/api/ciphers/:id/collections', setCollections(false, false))
orgCiphers.put('/api/ciphers/:id/collections_v2', setCollections(false, true))
orgCiphers.post('/api/ciphers/:id/collections_v2', setCollections(false, true))
orgCiphers.put('/api/ciphers/:id/collections-admin', setCollections(true, false))
orgCiphers.post('/api/ciphers/:id/collections-admin', setCollections(true, false))
