import { and, eq, inArray, sql } from 'drizzle-orm'
import type { Db } from '../db'
import { schema } from '../db'
import { ApiError } from '../errors'
import { chunk, cipherJson, stillAt } from '../vault/ciphers'
import {
  collectionAccess,
  isAdminRole,
  leaseRestricted,
  loadUserAccess,
  type Member,
  manageAll,
  mergeAccess,
  type UserAccess,
} from './access'

type CipherRecord = typeof schema.ciphers.$inferSelect

/** What a user may do with one organisation item, and the collections that grant it. */
export interface ItemAccess {
  edit: boolean
  viewPassword: boolean
  manage: boolean
  collectionIds: string[]
  /** The organisation limits deleting and restoring to members with Manage access. */
  limitDeletion?: boolean
  /** An access rule covers the item and the member holds no live lease on it (PAM). */
  restricted?: boolean
}

/** A member's own favourite flag and archive date for an organisation item. */
export interface UserCipherState {
  favorite: boolean
  archivedAt: number | null
}

export interface OrgCipherRow {
  cipher: CipherRecord
  folderId: string | null
  access: ItemAccess
  /** The viewing member's state; absent means not a favourite and not archived. */
  state?: UserCipherState
}

/**
 * The reduced row of a restricted (PAM-gated) item, as the official clients expect it: `partialData`
 * holds the encrypted name and, for logins, the encrypted URIs, and every secret field is null.
 * The cipher key stays, so the client can decrypt the name. The item is read-only.
 */
function restrictedCipherJson({ cipher, folderId, access, state }: OrgCipherRow) {
  const login = ((): { uris?: unknown } | null => {
    try {
      return (JSON.parse(cipher.data) as { login?: { uris?: unknown } }).login ?? null
    } catch {
      return null
    }
  })()
  const partial: { name: string; uris?: unknown } = { name: cipher.name }
  if (cipher.atype === 1 && Array.isArray(login?.uris)) partial.uris = login.uris
  return {
    object: 'cipherDetails',
    id: cipher.uuid,
    organizationId: cipher.organizationUuid,
    folderId,
    type: cipher.atype,
    name: cipher.name,
    notes: null,
    login: null,
    card: null,
    identity: null,
    secureNote: null,
    sshKey: null,
    fields: null,
    passwordHistory: null,
    attachments: null,
    data: null,
    partialData: JSON.stringify(partial),
    organizationUseTotp: true,
    favorite: state?.favorite ?? false,
    revisionDate: new Date(cipher.updatedAt).toISOString(),
    creationDate: new Date(cipher.createdAt).toISOString(),
    deletedDate: cipher.deletedAt == null ? null : new Date(cipher.deletedAt).toISOString(),
    archivedDate: state?.archivedAt == null ? null : new Date(state.archivedAt).toISOString(),
    reprompt: cipher.reprompt ?? 0,
    key: cipher.key,
    edit: false,
    viewPassword: false,
    permissions: { delete: false, restore: false },
    collectionIds: access.collectionIds,
  }
}

export function orgCipherJson(
  { cipher, folderId, access, state }: OrgCipherRow,
  attachments: Parameters<typeof cipherJson>[1] = null,
) {
  if (access.restricted) return restrictedCipherJson({ cipher, folderId, access, state })
  const canDelete = access.limitDeletion ? access.manage : access.edit || access.manage
  return {
    ...cipherJson({ cipher, folderId }, attachments),
    organizationId: cipher.organizationUuid,
    organizationUseTotp: true,
    edit: access.edit,
    viewPassword: access.viewPassword,
    permissions: { delete: canDelete, restore: canDelete },
    collectionIds: access.collectionIds,
    // Favourite and archive belong to the member, never to the shared item.
    favorite: state?.favorite ?? false,
    archivedDate: state?.archivedAt == null ? null : new Date(state.archivedAt).toISOString(),
  }
}

/** The member's favourite and archive state of every organisation item they have marked. */
export async function userCipherStates(
  db: Db,
  userUuid: string,
): Promise<Map<string, UserCipherState>> {
  const rows = await db
    .select()
    .from(schema.cipherUserState)
    .where(eq(schema.cipherUserState.userUuid, userUuid))
  return new Map(
    rows.map((r) => [r.cipherUuid, { favorite: r.favorite, archivedAt: r.archivedAt }]),
  )
}

export async function userCipherState(
  db: Db,
  userUuid: string,
  cipherUuid: string,
): Promise<UserCipherState | undefined> {
  const [row] = await db
    .select()
    .from(schema.cipherUserState)
    .where(
      and(
        eq(schema.cipherUserState.userUuid, userUuid),
        eq(schema.cipherUserState.cipherUuid, cipherUuid),
      ),
    )
    .limit(1)
  return row && { favorite: row.favorite, archivedAt: row.archivedAt }
}

/** Upserts part of a member's state for an item; fields left out keep their value. */
export function setUserStateStatement(
  db: Db,
  userUuid: string,
  cipherUuid: string,
  patch: { favorite?: boolean; archivedAt?: number | null },
) {
  return db
    .insert(schema.cipherUserState)
    .values({
      userUuid,
      cipherUuid,
      favorite: patch.favorite ?? false,
      archivedAt: patch.archivedAt ?? null,
    })
    .onConflictDoUpdate({
      target: [schema.cipherUserState.userUuid, schema.cipherUserState.cipherUuid],
      set: patch,
    })
}

/** Like `setUserStateStatement`, guarded by the cipher carrying revision `ts`. */
export function setUserStateStatementsIfAt(
  db: Db,
  userUuid: string,
  cipherUuid: string,
  patch: { favorite?: boolean; archivedAt?: number | null },
  ts: number,
) {
  const favorite = patch.favorite ?? false
  const archivedAt = patch.archivedAt ?? null
  return [
    db
      .update(schema.cipherUserState)
      .set(patch)
      .where(
        and(
          eq(schema.cipherUserState.userUuid, userUuid),
          eq(schema.cipherUserState.cipherUuid, cipherUuid),
          stillAt(cipherUuid, ts),
        ),
      ),
    db.insert(schema.cipherUserState).select(
      db
        .select({
          userUuid: sql<string>`${userUuid}`.as('user_uuid'),
          cipherUuid: sql<string>`${cipherUuid}`.as('cipher_uuid'),
          favorite: sql<boolean>`${favorite ? 1 : 0}`.as('favorite'),
          archivedAt: sql<number | null>`${archivedAt}`.as('archived_at'),
        })
        .from(schema.ciphers)
        .where(
          and(
            eq(schema.ciphers.uuid, cipherUuid),
            eq(schema.ciphers.updatedAt, ts),
            sql`not exists (select 1 from cipher_user_state where user_uuid = ${userUuid} and cipher_uuid = ${cipherUuid})`,
          ),
        ),
    ),
  ]
}

/** The user's own folder for each cipher; folders are private even when ciphers are shared. */
export async function folderLinks(db: Db, userUuid: string): Promise<Map<string, string>> {
  const rows = await db
    .select({ cipher: schema.foldersCiphers.cipherUuid, folder: schema.foldersCiphers.folderUuid })
    .from(schema.foldersCiphers)
    .innerJoin(schema.folders, eq(schema.folders.uuid, schema.foldersCiphers.folderUuid))
    .where(eq(schema.folders.userUuid, userUuid))
  return new Map(rows.map((r) => [r.cipher, r.folder]))
}

/** Collection ids of each cipher, for the given organisations. */
async function collectionLinks(db: Db, orgUuids: string[]): Promise<Map<string, string[]>> {
  const out = new Map<string, string[]>()
  for (const part of chunk(orgUuids)) {
    const rows = await db
      .select({
        cipher: schema.ciphersCollections.cipherUuid,
        collection: schema.ciphersCollections.collectionUuid,
      })
      .from(schema.ciphersCollections)
      .innerJoin(
        schema.collections,
        eq(schema.collections.uuid, schema.ciphersCollections.collectionUuid),
      )
      .where(inArray(schema.collections.organizationUuid, part))
    for (const r of rows) out.set(r.cipher, [...(out.get(r.cipher) ?? []), r.collection])
  }
  return out
}

/**
 * Effective access to an item through the user's own, group and blanket grants.
 *
 * `hidePasswords` is a display restriction, not a write block: a grant that is writable and hides
 * passwords still has `edit: true`, and only `viewPassword` is false. The official clients refuse
 * to edit the hidden fields themselves, and the server does not second-guess that, because it
 * cannot see encrypted content. Use `readOnly` to forbid changes.
 */
export function itemAccess(
  ua: UserAccess,
  orgUuid: string,
  linked: string[],
  cipherUuid: string,
): ItemAccess | null {
  const full = reach(ua, orgUuid, linked)
  if (!full || !leaseRestricted(ua, orgUuid, cipherUuid, linked)) return full
  // Restricted: the member sees the reduced row and cannot change the item without a lease.
  return {
    edit: false,
    viewPassword: false,
    manage: false,
    collectionIds: full.collectionIds,
    limitDeletion: full.limitDeletion,
    restricted: true,
  }
}

function reach(ua: UserAccess, orgUuid: string, linked: string[]): ItemAccess | null {
  if (ua.accessAllOrgs.has(orgUuid)) {
    return { edit: true, viewPassword: true, manage: true, collectionIds: linked }
  }
  let merged: ReturnType<typeof mergeAccess> | undefined
  const ids: string[] = []
  for (const id of linked) {
    const a = collectionAccess(ua, orgUuid, id)
    if (!a) continue
    ids.push(id)
    merged = mergeAccess(merged, a)
  }
  if (!merged) return null
  return {
    edit: !merged.readOnly,
    viewPassword: !merged.hidePasswords,
    manage: merged.manage,
    collectionIds: ids,
    limitDeletion: ua.limitDeletionOrgs.has(orgUuid),
  }
}

/** Every organisation item the user can reach, for sync. */
export async function listOrgCipherRows(
  db: Db,
  userUuid: string,
  ua?: UserAccess,
): Promise<OrgCipherRow[]> {
  const access = ua ?? (await loadUserAccess(db, userUuid))
  if (access.members.length === 0) return []
  const found = new Map<string, CipherRecord>()
  for (const part of chunk([...access.accessAllOrgs])) {
    const rows = await db
      .select()
      .from(schema.ciphers)
      .where(inArray(schema.ciphers.organizationUuid, part))
    for (const r of rows) found.set(r.uuid, r)
  }
  for (const part of chunk([...access.grants.keys()])) {
    const rows = await db
      .select({ c: schema.ciphers })
      .from(schema.ciphers)
      .innerJoin(
        schema.ciphersCollections,
        eq(schema.ciphersCollections.cipherUuid, schema.ciphers.uuid),
      )
      .where(inArray(schema.ciphersCollections.collectionUuid, part))
    for (const r of rows) found.set(r.c.uuid, r.c)
  }
  if (found.size === 0) return []
  const [links, folders, states] = await Promise.all([
    collectionLinks(
      db,
      access.members.map((m) => m.organizationUuid),
    ),
    folderLinks(db, userUuid),
    userCipherStates(db, userUuid),
  ])
  const out: OrgCipherRow[] = []
  for (const cipher of found.values()) {
    const a = itemAccess(
      access,
      cipher.organizationUuid as string,
      links.get(cipher.uuid) ?? [],
      cipher.uuid,
    )
    if (a) {
      out.push({
        cipher,
        folderId: folders.get(cipher.uuid) ?? null,
        access: a,
        state: states.get(cipher.uuid),
      })
    }
  }
  return out.sort((a, b) => b.cipher.createdAt - a.cipher.createdAt)
}

export async function loadCipherById(db: Db, id: string): Promise<CipherRecord | undefined> {
  const [row] = await db.select().from(schema.ciphers).where(eq(schema.ciphers.uuid, id)).limit(1)
  return row
}

export async function linkedCollections(db: Db, cipherUuid: string): Promise<string[]> {
  const rows = await db
    .select({ id: schema.ciphersCollections.collectionUuid })
    .from(schema.ciphersCollections)
    .where(eq(schema.ciphersCollections.cipherUuid, cipherUuid))
  return rows.map((r) => r.id)
}

/** Collection ids for many ciphers, loaded in chunks. */
export async function linkedCollectionsByCipher(
  db: Db,
  cipherIds: string[],
): Promise<Map<string, string[]>> {
  const out = new Map<string, string[]>()
  for (const part of chunk([...new Set(cipherIds)])) {
    const rows = await db
      .select({
        cipher: schema.ciphersCollections.cipherUuid,
        id: schema.ciphersCollections.collectionUuid,
      })
      .from(schema.ciphersCollections)
      .where(inArray(schema.ciphersCollections.cipherUuid, part))
    for (const r of rows) out.set(r.cipher, [...(out.get(r.cipher) ?? []), r.id])
  }
  return out
}

/** The user's access to an organisation item, or null when they cannot see it. */
export async function accessToCipher(
  db: Db,
  userUuid: string,
  cipher: CipherRecord,
  ua?: UserAccess,
): Promise<ItemAccess | null> {
  const access = ua ?? (await loadUserAccess(db, userUuid))
  return itemAccess(
    access,
    cipher.organizationUuid as string,
    await linkedCollections(db, cipher.uuid),
    cipher.uuid,
  )
}

/** Full access, as held by members who may manage every item (admin endpoints). */
export async function adminItemAccess(
  db: Db,
  cipher: CipherRecord,
  linked?: string[],
): Promise<ItemAccess> {
  return {
    edit: true,
    viewPassword: true,
    manage: true,
    collectionIds: linked ?? (await linkedCollections(db, cipher.uuid)),
  }
}

/**
 * Access of a member who may manage every item. Owners and admins keep full access to restricted
 * items. A custom member with that permission is restricted like any other member (PAM).
 */
export async function adminItemAccessFor(
  db: Db,
  userUuid: string,
  member: Member,
  cipher: CipherRecord,
  loaded?: UserAccess,
  linked?: string[],
): Promise<ItemAccess> {
  const full = await adminItemAccess(db, cipher, linked)
  if (isAdminRole(member)) return full
  // Callers that handle many items load the member's access once and pass it in.
  const ua = loaded ?? (await loadUserAccess(db, userUuid))
  if (!leaseRestricted(ua, cipher.organizationUuid as string, cipher.uuid, full.collectionIds)) {
    return full
  }
  return { ...full, edit: false, viewPassword: false, manage: false, restricted: true }
}

/** Throws unless every collection exists in the organisation and the member may add items to it. */
export async function assertWritableCollections(
  db: Db,
  userUuid: string,
  member: Member,
  orgUuid: string,
  collectionIds: string[],
) {
  const ids = [...new Set(collectionIds)]
  if (ids.length === 0) return
  let found = 0
  for (const part of chunk(ids)) {
    const rows = await db
      .select({ id: schema.collections.uuid })
      .from(schema.collections)
      .where(
        and(
          eq(schema.collections.organizationUuid, orgUuid),
          inArray(schema.collections.uuid, part),
        ),
      )
    found += rows.length
  }
  if (found !== ids.length) throw new ApiError(404, 'Collection not found.')
  if (await manageAll(db, member)) return
  const ua = await loadUserAccess(db, userUuid)
  for (const id of ids) {
    const a = collectionAccess(ua, orgUuid, id)
    if (!a) throw new ApiError(404, 'Collection not found.')
    if (a.readOnly)
      throw new ApiError(403, 'You do not have permission to add items to this collection.')
  }
}

/** Replaces the link between a cipher and the caller's folders (other members' folders are untouched). */
export function userFolderStatements(
  db: Db,
  userUuid: string,
  cipherUuid: string,
  folderId: string | null,
) {
  const unlink = db
    .delete(schema.foldersCiphers)
    .where(
      and(
        eq(schema.foldersCiphers.cipherUuid, cipherUuid),
        inArray(
          schema.foldersCiphers.folderUuid,
          db
            .select({ id: schema.folders.uuid })
            .from(schema.folders)
            .where(eq(schema.folders.userUuid, userUuid)),
        ),
      ),
    )
  return folderId
    ? [unlink, db.insert(schema.foldersCiphers).values({ cipherUuid, folderUuid: folderId })]
    : [unlink]
}

/** Like `userFolderStatements`, guarded by the cipher carrying revision `ts`. */
export function userFolderStatementsIfAt(
  db: Db,
  userUuid: string,
  cipherUuid: string,
  folderId: string | null,
  ts: number,
) {
  const unlink = db
    .delete(schema.foldersCiphers)
    .where(
      and(
        eq(schema.foldersCiphers.cipherUuid, cipherUuid),
        inArray(
          schema.foldersCiphers.folderUuid,
          db
            .select({ id: schema.folders.uuid })
            .from(schema.folders)
            .where(eq(schema.folders.userUuid, userUuid)),
        ),
        stillAt(cipherUuid, ts),
      ),
    )
  return folderId
    ? [
        unlink,
        db.insert(schema.foldersCiphers).select(
          db
            .select({
              cipherUuid: sql<string>`${cipherUuid}`.as('cipher_uuid'),
              folderUuid: sql<string>`${folderId}`.as('folder_uuid'),
            })
            .from(schema.ciphers)
            .where(and(eq(schema.ciphers.uuid, cipherUuid), eq(schema.ciphers.updatedAt, ts))),
        ),
      ]
    : [unlink]
}

/**
 * Drops a member's favourites, archive dates and folder links for the items of the organisations
 * they leave. `orgs` is a subquery of organisation ids, evaluated when the statement runs, so
 * put it before the statement that removes the membership.
 */
export function dropMemberStateStatements(db: Db, userUuid: string, orgs: ReturnType<typeof sql>) {
  const items = sql`(select uuid from ciphers where organization_uuid in ${orgs})`
  return [
    db
      .delete(schema.cipherUserState)
      .where(
        and(
          eq(schema.cipherUserState.userUuid, userUuid),
          sql`${schema.cipherUserState.cipherUuid} in ${items}`,
        ),
      ),
    db
      .delete(schema.foldersCiphers)
      .where(
        and(
          sql`${schema.foldersCiphers.cipherUuid} in ${items}`,
          sql`${schema.foldersCiphers.folderUuid} in (select uuid from folders where user_uuid = ${userUuid})`,
        ),
      ),
  ]
}

/** The statements for leaving one organisation. */
export const dropMemberStateFor = (db: Db, userUuid: string, orgUuid: string) =>
  dropMemberStateStatements(db, userUuid, sql`(select ${orgUuid})`)
