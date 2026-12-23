// One guard for every write that can give a member Manage access to a collection that an access
// rule covers (PAM). Manage access lifts the lease restriction (`leaseRestricted`), so anyone who
// can hand it out can undo a rule: for themselves, for a second account of theirs, or for a group.
//
// Rule: unless the grantor is an owner or admin of the organisation, a write may not
//   1. give a member (or a group) Manage access on a covered collection, or
//   2. add a member to a group that holds Manage access on a covered collection (or that is an
//      access-all group, which holds Manage access on every collection),
// unless the grantor holds Manage access to that collection themselves. Already held grants stay
// allowed (`kept`, `alreadyIn`): a rename or an unchanged re-save is not a new grant. The rule
// holds for every target, the grantor's own member row included.
//
// Audit of every writer of `users_collections`, `collections_groups` and `groups_users`:
//   routes/org-users.ts    invite (collections, groups)        guarded here
//                          update (collections, groups)        guarded here
//                          PUT users/:id/groups                guarded here
//                          restore (single, bulk, vnext)      guarded here: a revoke keeps the grants,
//                                                              so a restore turns them on again
//                          bulk routes (reinvite, confirm,     write no grants
//                          revoke, remove)
//   routes/groups.ts       create, update, PUT groups/:id/users guarded here (round 3 checks moved)
//   routes/collections.ts  PUT users, PUT/POST update, bulk-access: guarded here; they also need
//                          own Manage on the collection already (`requireManage`)
//                          create: the collection is new, so no rule covers it
//   scim/routes.ts        Groups POST, PUT, PATCH (`saveGroup`) guarded here, as `SCIM_GRANTOR`
//                          Users `active: true` (restore) guarded here, as `SCIM_GRANTOR`
//                          Users routes write no group rows
//   orgs/directory-import.ts (client import route)           guarded here, as the acting member
//                          (Public API and Directory Connector: owner authority, skipped)
//   federation/hosting.ts  inviteFederated                    guarded here
//                          createFederatedInvite from the share flow: grants only the shared
//                          collection, and the sharer needs Manage on it (`requireManage`)
//   federation/sharing.ts  upsertGrant: same collection manager check as above
//   routes/public-api.ts   organisation API key = owner authority: skipped
//   routes/organizations.ts, routes/org-settings.ts  first-collection and invite-link default
//                          collection: a new collection that no rule covers
import { and, eq, inArray } from 'drizzle-orm'
import { type Db, schema } from '../db'
import { ApiError } from '../errors'
import {
  type Access,
  collectionAccess,
  isAdminRole,
  loadUserAccess,
  type Member,
  storedPermissions,
} from '../orgs/access'
import { Role } from '../orgs/constants'

/** Who writes the grant. `userUuid` is null when no account holds the authority (a SCIM key). */
export interface Grantor {
  admin: boolean
  owner?: boolean
  userUuid: string | null
}

export interface GrantSelection {
  id: string
  readOnly?: boolean
  hidePasswords?: boolean
  manage: boolean
}

export const grantorOf = (m: Member): Grantor => ({
  admin: isAdminRole(m),
  owner: m.atype === Role.Owner,
  userUuid: m.userUuid,
})

/**
 * A SCIM key: its holder can be an owner, or a custom member with `manageScim`
 * (`org-api-keys.ts`). The request does not tell which, so SCIM writes count as non-admin writes
 * by an account without Manage access. The identity provider cannot add members to a group that
 * holds Manage access on a covered collection: the call answers 403 in the SCIM error format.
 * When `allowAdminAccessToAllCollectionItems` is off, SCIM also cannot add members to groups that
 * hold any collection grant or `accessAll`, or restore members with such grants.
 * Owners and admins change such groups in the web vault or with the Public API.
 */
export const SCIM_GRANTOR: Grantor = { admin: false, owner: false, userUuid: null }

export const COVERED_MANAGE_DENIED =
  'An access rule covers this collection. You need Manage access to it.'

export const COLLECTION_MANAGE_DENIED =
  'You need Manage access to every collection you grant access to.'

const BATCH = 80

/** Whether the organisation restricts owners and admins to collections they are assigned to. */
async function adminAccessRestricted(db: Db, orgUuid: string): Promise<boolean> {
  const [org] = await db
    .select({ allow: schema.organizations.allowAdminAccessToAllCollectionItems })
    .from(schema.organizations)
    .where(eq(schema.organizations.uuid, orgUuid))
    .limit(1)
  return org?.allow === false
}

/** Collections of the organisation that an enabled access rule covers. */
export async function coveredCollections(db: Db, orgUuid: string): Promise<Set<string>> {
  const rows = await db
    .select({ id: schema.pamRuleCollections.collectionUuid })
    .from(schema.pamRuleCollections)
    .innerJoin(
      schema.pamAccessRules,
      eq(schema.pamAccessRules.uuid, schema.pamRuleCollections.ruleUuid),
    )
    .where(
      and(
        eq(schema.pamAccessRules.organizationUuid, orgUuid),
        eq(schema.pamAccessRules.enabled, true),
      ),
    )
  return new Set(rows.map((r) => r.id))
}

/** Refuses when `ids` holds a covered collection that the grantor lacks Manage access to. */
async function assertOwnManage(db: Db, grantor: Grantor, orgUuid: string, ids: string[]) {
  if (ids.length === 0) return
  const covered = await coveredCollections(db, orgUuid)
  const hit = [...new Set(ids)].filter((id) => covered.has(id))
  if (hit.length === 0) return
  if (!grantor.userUuid) throw new ApiError(403, COVERED_MANAGE_DENIED)
  const ua = await loadUserAccess(db, grantor.userUuid)
  for (const id of hit) {
    if (collectionAccess(ua, orgUuid, id)?.manage !== true) {
      throw new ApiError(403, COVERED_MANAGE_DENIED)
    }
  }
}

/** Refuses when `ids` holds any collection that the grantor lacks Manage access to. */
async function assertOwnManageAll(db: Db, grantor: Grantor, orgUuid: string, ids: string[]) {
  const unique = [...new Set(ids)]
  if (unique.length === 0) return
  if (!grantor.userUuid) throw new ApiError(403, COLLECTION_MANAGE_DENIED)
  const ua = await loadUserAccess(db, grantor.userUuid)
  for (const id of unique) {
    if (collectionAccess(ua, orgUuid, id)?.manage !== true) {
      throw new ApiError(403, COLLECTION_MANAGE_DENIED)
    }
  }
}

function isEscalatedGrant(prev: Access | undefined, next: GrantSelection): boolean {
  if (!prev) return true
  if (next.manage && !prev.manage) return true
  if (next.readOnly === false && prev.readOnly) return true
  if (next.hidePasswords === false && prev.hidePasswords) return true
  return false
}

/**
 * Granting `accessAll` (to a member or a group) when `allowAdminAccessToAllCollectionItems` is
 * off requires the actor to hold `accessAll` themselves.
 */
export async function assertAccessAllGrantAllowed(db: Db, grantor: Grantor, orgUuid: string) {
  if (!(await adminAccessRestricted(db, orgUuid))) return
  if (!grantor.userUuid) throw new ApiError(403, COLLECTION_MANAGE_DENIED)
  const ua = await loadUserAccess(db, grantor.userUuid)
  if (!ua.accessAllOrgs.has(orgUuid)) {
    throw new ApiError(403, COLLECTION_MANAGE_DENIED)
  }
}

const BLANKET_COLLECTION_PERMS = [
  'editAnyCollection',
  'manageCiphers',
  'deleteAnyCollection',
] as const

/**
 * Granting Custom-role blanket collection permissions (`editAnyCollection`, `manageCiphers`,
 * `deleteAnyCollection`) when `allowAdminAccessToAllCollectionItems` is off requires the actor
 * to be an Owner or hold `accessAll` themselves. Already-held permissions on `target` stay
 * allowed on member updates.
 */
export async function assertBlanketPermissionsAllowed(
  db: Db,
  grantor: Grantor,
  orgUuid: string,
  targetType: number,
  permissions: Record<string, boolean | null> | null | undefined,
  target?: Member,
) {
  if (targetType !== Role.Custom || !permissions) return
  const kept = target && target.atype === Role.Custom ? storedPermissions(target) : null
  const granted = BLANKET_COLLECTION_PERMS.some(
    (k) => permissions[k] === true && kept?.[k] !== true,
  )
  if (!granted) return
  if (grantor.owner) return
  if (!(await adminAccessRestricted(db, orgUuid))) return
  if (!grantor.userUuid) throw new ApiError(403, COLLECTION_MANAGE_DENIED)
  const ua = await loadUserAccess(db, grantor.userUuid)
  if (!ua.accessAllOrgs.has(orgUuid)) {
    throw new ApiError(403, COLLECTION_MANAGE_DENIED)
  }
}

/**
 * Collection grants (to a member or a group).
 * - For non-admins, checks PAM covered collections for new Manage grants.
 * - When `allowAdminAccessToAllCollectionItems` is off, requires the actor to hold Manage access
 *   for every new or escalated collection grant (not only Manage ones).
 */
export async function assertManageGrantsAllowed(
  db: Db,
  grantor: Grantor,
  orgUuid: string,
  grants: GrantSelection[],
  kept: Set<string> | Map<string, Access> = new Set(),
) {
  if (!grantor.admin) {
    const keptManage = (id: string) =>
      kept instanceof Map ? kept.get(id)?.manage === true : kept.has(id)
    await assertOwnManage(
      db,
      grantor,
      orgUuid,
      grants.filter((s) => s.manage && !keptManage(s.id)).map((s) => s.id),
    )
  }
  if (await adminAccessRestricted(db, orgUuid)) {
    const escalated = grants
      .filter((s) => (kept instanceof Map ? isEscalatedGrant(kept.get(s.id), s) : !kept.has(s.id)))
      .map((s) => s.id)
    await assertOwnManageAll(db, grantor, orgUuid, escalated)
  }
}

/**
 * Members that join groups, or groups that gain members: the group's grants reach the new member.
 * `alreadyIn` lists groups the member is in now, which stay allowed.
 */
export async function assertGroupJoinAllowed(
  db: Db,
  grantor: Grantor,
  orgUuid: string,
  groupIds: string[],
  alreadyIn: Set<string> = new Set(),
) {
  const restricted = await adminAccessRestricted(db, orgUuid)
  if (grantor.admin && !restricted) return
  const fresh = [...new Set(groupIds)].filter((g) => !alreadyIn.has(g))
  if (fresh.length === 0) return
  const manage: string[] = []
  const allCols: string[] = []
  let accessAll = false
  for (let i = 0; i < fresh.length; i += BATCH) {
    const part = fresh.slice(i, i + BATCH)
    const rows = await db
      .select({
        id: schema.collectionsGroups.collectionUuid,
        manage: schema.collectionsGroups.manage,
      })
      .from(schema.collectionsGroups)
      .where(inArray(schema.collectionsGroups.groupUuid, part))
    for (const r of rows) {
      allCols.push(r.id)
      if (r.manage) manage.push(r.id)
    }
    const all = await db
      .select({ id: schema.groups.uuid })
      .from(schema.groups)
      .where(and(inArray(schema.groups.uuid, part), eq(schema.groups.accessAll, true)))
    if (all.length) accessAll = true
  }
  if (!grantor.admin) {
    // An access-all group holds Manage access on every collection of the organisation.
    const ids = accessAll ? [...(await coveredCollections(db, orgUuid))] : manage
    await assertOwnManage(db, grantor, orgUuid, ids)
  }
  if (restricted) {
    if (!grantor.userUuid) {
      if (accessAll || allCols.length > 0) {
        throw new ApiError(403, COLLECTION_MANAGE_DENIED)
      }
      return
    }
    const ua = await loadUserAccess(db, grantor.userUuid)
    if (accessAll && !ua.accessAllOrgs.has(orgUuid)) {
      throw new ApiError(403, COLLECTION_MANAGE_DENIED)
    }
    for (const id of new Set(allCols)) {
      if (collectionAccess(ua, orgUuid, id)?.manage !== true) {
        throw new ApiError(403, COLLECTION_MANAGE_DENIED)
      }
    }
  }
}

/**
 * A restore turns the stored grants of a revoked member on again: their direct grants, the groups
 * they belong to, blanket custom permissions, and access to every collection (`accessAll`). The
 * grantor needs the same authority as for a new grant.
 */
export async function assertRestoreAllowed(db: Db, grantor: Grantor, member: Member) {
  const orgUuid = member.organizationUuid
  const restricted = await adminAccessRestricted(db, orgUuid)
  if (grantor.admin && !restricted) return
  if (member.accessAll) {
    if (!grantor.admin) {
      await assertOwnManage(db, grantor, orgUuid, [...(await coveredCollections(db, orgUuid))])
    }
    if (restricted) {
      await assertAccessAllGrantAllowed(db, grantor, orgUuid)
    }
  }
  if (restricted) {
    await assertBlanketPermissionsAllowed(
      db,
      grantor,
      orgUuid,
      member.atype,
      storedPermissions(member),
    )
  }
  const direct = await memberGrants(db, member.uuid)
  await assertManageGrantsAllowed(
    db,
    grantor,
    orgUuid,
    [...direct.entries()].map(([id, a]) => ({ id, ...a })),
  )
  await assertGroupJoinAllowed(db, grantor, orgUuid, [...(await memberGroups(db, member.uuid))])
}

/** All direct collection grants a member holds now (the `kept` map of an update). */
export async function memberGrants(db: Db, memberUuid: string): Promise<Map<string, Access>> {
  const rows = await db
    .select({
      id: schema.usersCollections.collectionUuid,
      readOnly: schema.usersCollections.readOnly,
      hidePasswords: schema.usersCollections.hidePasswords,
      manage: schema.usersCollections.manage,
    })
    .from(schema.usersCollections)
    .where(eq(schema.usersCollections.organizationUserUuid, memberUuid))
  return new Map(
    rows.map((r) => [
      r.id,
      { readOnly: r.readOnly, hidePasswords: r.hidePasswords, manage: r.manage },
    ]),
  )
}

/** All collection grants a group holds now (the `kept` map of an update). */
export async function groupGrants(db: Db, groupUuid: string): Promise<Map<string, Access>> {
  const rows = await db
    .select({
      id: schema.collectionsGroups.collectionUuid,
      readOnly: schema.collectionsGroups.readOnly,
      hidePasswords: schema.collectionsGroups.hidePasswords,
      manage: schema.collectionsGroups.manage,
    })
    .from(schema.collectionsGroups)
    .where(eq(schema.collectionsGroups.groupUuid, groupUuid))
  return new Map(
    rows.map((r) => [
      r.id,
      { readOnly: r.readOnly, hidePasswords: r.hidePasswords, manage: r.manage },
    ]),
  )
}

/** Collections where a member holds a direct Manage grant now. */
export async function memberManageGrants(db: Db, memberUuid: string): Promise<Set<string>> {
  const rows = await db
    .select({ id: schema.usersCollections.collectionUuid })
    .from(schema.usersCollections)
    .where(
      and(
        eq(schema.usersCollections.organizationUserUuid, memberUuid),
        eq(schema.usersCollections.manage, true),
      ),
    )
  return new Set(rows.map((r) => r.id))
}

/** Groups a member belongs to now (the `alreadyIn` set of an update). */
export async function memberGroups(db: Db, memberUuid: string): Promise<Set<string>> {
  const rows = await db
    .select({ id: schema.groupsUsers.groupUuid })
    .from(schema.groupsUsers)
    .where(eq(schema.groupsUsers.organizationUserUuid, memberUuid))
  return new Set(rows.map((r) => r.id))
}

/** Members of a group now. */
export async function groupMemberSet(db: Db, groupUuid: string): Promise<Set<string>> {
  const rows = await db
    .select({ id: schema.groupsUsers.organizationUserUuid })
    .from(schema.groupsUsers)
    .where(eq(schema.groupsUsers.groupUuid, groupUuid))
  return new Set(rows.map((r) => r.id))
}
