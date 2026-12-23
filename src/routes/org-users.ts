import { and, eq, inArray, type SQL, sql } from 'drizzle-orm'
import type { Context } from 'hono'
import { Hono } from 'hono'
import { z } from 'zod'
import { signPurposeToken, verifyPurposeToken } from '../auth/purpose-token'
import { findUserByEmail, normalizeEmail } from '../auth/users'
import { changes, createDb, type Db, runBatch, schema } from '../db'
import { createEmailTransport, orgAcceptedEmail, orgConfirmedEmail, orgInviteEmail } from '../email'
import { later, sendNotice } from '../email/send'
import { mailConfigured } from '../emailless'
import type { Env } from '../env'
import { ApiError } from '../errors'
import {
  bumpOrgRevision,
  getMember,
  isAdminRole,
  type Member,
  requireMember,
  requireOrg,
  requirePermission,
} from '../orgs/access'
import { dropMemberStateStatements } from '../orgs/ciphers'
import { EventType, PolicyType, Role, Status } from '../orgs/constants'
import { eventStatement, eventStatementIf } from '../orgs/events'
import {
  accessOf,
  assertCanAssign,
  assertCanGrant,
  assertIdsInOrg,
  assertNotFederatedOwner,
  assertNotLastOwner,
  canListMembers,
  dedupeSelections,
  deleteMemberGuard,
  getTarget,
  loadMemberLists,
  memberJson,
  notLastOwnerGuard,
  permissionsColumn,
  prepareRestoreMember,
  VALID_ROLES,
} from '../orgs/members'
import { notifyOrgKeys } from '../orgs/notify'
import {
  assertAutoConfirmEligible,
  assertSingleOrgCompliant,
  assertTwoFactorCompliant,
  enabledPolicy,
} from '../orgs/policies'
import { assertOrgKeys, resetPasswordPolicy } from '../orgs/recovery'
import { assertSeatsAvailable } from '../orgs/subscription'
import { authOnce, batch } from '../orgs/util'
import {
  assertAccessAllGrantAllowed,
  assertBlanketPermissionsAllowed,
  assertGroupJoinAllowed,
  assertManageGrantsAllowed,
  COLLECTION_MANAGE_DENIED,
  COVERED_MANAGE_DENIED,
  grantorOf,
  memberGrants,
  memberGroups,
} from '../pam/manage-guard'
import { activeSso } from '../sso/config'
import { parseBody } from '../validation'
import { bumpRevision, chunk } from '../vault/ciphers'

export const orgUsers = new Hono<Env>()
orgUsers.use('/api/organizations/*', authOnce)

type Ctx = Context<Env>

const INVITE_TTL_SECONDS = 5 * 24 * 3600
const MAX_BULK = 500
export const INVITE_PURPOSE = 'orginvite'

const selectionSchema = z.object({
  id: z.string().min(1),
  readOnly: z
    .boolean()
    .nullish()
    .transform((v) => v ?? false),
  hidePasswords: z
    .boolean()
    .nullish()
    .transform((v) => v ?? false),
  manage: z
    .boolean()
    .nullish()
    .transform((v) => v ?? false),
})
const permissionsSchema = z.record(z.string(), z.boolean().nullable()).nullish()
const idsSchema = z.object({ ids: z.array(z.string()).max(MAX_BULK).default([]) })

const org = (c: Ctx) => c.req.param('orgId') ?? ''
const bulkOk = (rows: { id: string; error: string | null }[], c: Ctx) =>
  c.json({
    object: 'list',
    data: rows.map((r) => ({ object: 'organizationUserBulkResponse', ...r })),
    continuationToken: null,
  })

// ----- listing -----

async function isCollectionOnlyFederated(db: Db, m: Member): Promise<boolean> {
  if (m.atype !== Role.User || m.accessAll) return false
  const [fed] = await db
    .select({ id: schema.federationMembers.organizationUserUuid })
    .from(schema.federationMembers)
    .where(eq(schema.federationMembers.organizationUserUuid, m.uuid))
    .limit(1)
  if (!fed) return false
  const [group] = await db
    .select({ id: schema.groupsUsers.groupUuid })
    .from(schema.groupsUsers)
    .where(eq(schema.groupsUsers.organizationUserUuid, m.uuid))
    .limit(1)
  return !group
}

const listMembers = async (c: Ctx, mini: boolean) => {
  const orgUuid = org(c)
  const db = createDb(c.env.DB)
  const actor = await requireMember(db, c.var.user.uuid, orgUuid)
  if (!mini && !canListMembers(actor))
    throw new ApiError(403, 'You do not have permission to do this.')
  const includeCollections = c.req.query('includeCollections') === 'true'
  const includeGroups = c.req.query('includeGroups') === 'true'
  let rows = await db
    .select({ m: schema.usersOrganizations, u: schema.users })
    .from(schema.usersOrganizations)
    .leftJoin(schema.users, eq(schema.users.uuid, schema.usersOrganizations.userUuid))
    .where(eq(schema.usersOrganizations.organizationUuid, orgUuid))
  // A person of another workspace who holds only collection grants does not get the member
  // directory: they see themselves only (TASKS #377).
  if (await isCollectionOnlyFederated(db, actor)) {
    rows = rows.filter((r) => r.m.uuid === actor.uuid)
  }
  const lists = await loadMemberLists(db, orgUuid, {
    collections: includeCollections,
    groups: includeGroups,
  })
  return c.json({
    object: 'list',
    data: rows.map((r) => memberJson(r.m, r.u, lists)),
    continuationToken: null,
  })
}
orgUsers.get('/api/organizations/:orgId/users', (c) => listMembers(c, false))
orgUsers.get('/api/organizations/:orgId/users/mini-details', (c) => listMembers(c, true))

// Billing metadata the Admin Console awaits before opening the member dialogs (TASKS #229). There
// is no billing on this server: never Secrets Manager standalone; occupied seats are the members
// who are not revoked. Self-hosted clients read the `self-host` path, cloud-mode ones the other
// (TASKS #231); both get the same answer.
const billingMetadata = async (c: Ctx) => {
  const orgUuid = org(c)
  const db = createDb(c.env.DB)
  const actor = await requireMember(db, c.var.user.uuid, orgUuid)
  if (!canListMembers(actor)) throw new ApiError(403, 'You do not have permission to do this.')
  const members = await db
    .select({ status: schema.usersOrganizations.status })
    .from(schema.usersOrganizations)
    .where(eq(schema.usersOrganizations.organizationUuid, orgUuid))
  return c.json({
    object: 'organizationBillingMetadata',
    isOnSecretsManagerStandalone: false,
    organizationOccupiedSeats: members.filter((m) => m.status !== Status.Revoked).length,
  })
}
orgUsers.get('/api/organizations/:orgId/billing/vnext/self-host/metadata', billingMetadata)
orgUsers.get('/api/organizations/:orgId/billing/vnext/metadata', billingMetadata)

// ----- invitation -----

const inviteSchema = z.object({
  emails: z.array(z.string().min(3).max(256)).min(1).max(MAX_BULK),
  type: z
    .number()
    .int()
    .refine((t) => VALID_ROLES.includes(t), 'Invalid role.'),
  accessAll: z.boolean().nullish(),
  collections: z.array(selectionSchema).nullish(),
  groups: z.array(z.string()).nullish(),
  permissions: permissionsSchema,
  accessSecretsManager: z.boolean().nullish(),
})

/**
 * What the web client's invite parsing needs besides the identity: whether the organisation still
 * has to be initialised (an invited owner of an organisation without keys, the case `accept-init`
 * serves), whether the address already has an account on this instance, and the SSO identifier
 * when the organisation requires single sign-on.
 */
async function inviteFlags(db: Db, orgUuid: string, m: Member) {
  const orgRow = await requireOrg(db, orgUuid)
  const existing = m.email ? await findUserByEmail(db, normalizeEmail(m.email)) : null
  let ssoIdentifier: string | null = null
  if (orgRow.identifier && (await enabledPolicy(db, orgUuid, PolicyType.RequireSso))) {
    if (await activeSso(db, orgUuid)) ssoIdentifier = orgRow.identifier
  }
  return {
    initOrganization: !orgRow.publicKey && m.atype === Role.Owner,
    orgUserHasExistingUser: existing !== null,
    ssoIdentifier,
  }
}

function inviteLink(
  c: Ctx,
  orgRow: { uuid: string; name: string },
  m: Member,
  token: string,
  flags: {
    initOrganization: boolean
    orgUserHasExistingUser: boolean
    ssoIdentifier: string | null
  },
) {
  const q = new URLSearchParams({
    organizationId: orgRow.uuid,
    organizationUserId: m.uuid,
    email: m.email ?? '',
    organizationName: orgRow.name,
    token,
    initOrganization: String(flags.initOrganization),
    orgUserHasExistingUser: String(flags.orgUserHasExistingUser),
  })
  if (flags.ssoIdentifier) q.set('orgSsoIdentifier', flags.ssoIdentifier)
  return `${c.env.DOMAIN.replace(/\/+$/, '')}/#/accept-organization?${q.toString()}`
}

export async function sendInvite(c: Ctx, orgRow: { uuid: string; name: string }, m: Member) {
  const transport = createEmailTransport(c.env)
  if (!transport.configured || !m.email) return
  const token = await signPurposeToken(
    c.env,
    INVITE_PURPOSE,
    { sub: m.uuid, email: m.email, ref: orgRow.uuid },
    INVITE_TTL_SECONDS,
  )
  try {
    const flags = await inviteFlags(createDb(c.env.DB), orgRow.uuid, m)
    await transport.send({
      to: m.email,
      ...orgInviteEmail(orgRow.name, inviteLink(c, orgRow, m, token, flags)),
    })
  } catch {
    // The invitation is stored; an administrator can resend it. Message content is never logged.
  }
}

/** Interactive invitations are mailed; without mail the admin shares the organisation invite link. */
export function requireMailForInvite(c: Ctx) {
  if (!mailConfigured(c.env)) {
    throw new ApiError(
      400,
      'This server cannot send email, so members cannot be invited by email. Share the organization invite link instead (Members, Invite link).',
    )
  }
}

orgUsers.post('/api/organizations/:orgId/users/invite', async (c) => {
  const orgUuid = org(c)
  const body = await parseBody(c, inviteSchema)
  const db = createDb(c.env.DB)
  const actor = await requirePermission(db, c.var.user.uuid, orgUuid, 'manageUsers')
  requireMailForInvite(c)
  assertCanAssign(actor, body.type)
  assertCanGrant(actor, body)
  if (body.accessSecretsManager === true) assertCanGrantSecretsManager(actor, null)
  const orgRow = await requireOrg(db, orgUuid)
  const collections = dedupeSelections(body.collections ?? [])
  const groupIds = [...new Set(body.groups ?? [])]
  if (collections.length)
    await assertIdsInOrg(
      db,
      'collection',
      orgUuid,
      collections.map((s) => s.id),
    )
  if (groupIds.length) await assertIdsInOrg(db, 'group', orgUuid, groupIds)
  // A new member never receives Manage access on a covered collection from a non-admin (PAM).
  const grantor = grantorOf(actor)
  await assertBlanketPermissionsAllowed(db, grantor, orgUuid, body.type, body.permissions)
  if (body.accessAll) await assertAccessAllGrantAllowed(db, grantor, orgUuid)
  else await assertManageGrantsAllowed(db, grantor, orgUuid, collections)
  await assertGroupJoinAllowed(db, grantor, orgUuid, groupIds)

  const emails = [...new Set(body.emails.map(normalizeEmail))]
  if (emails.some((e) => !e.includes('@'))) {
    throw new ApiError(400, 'The request is invalid.', { emails: ['Invalid email address.'] })
  }
  await assertSeatsAvailable(db, orgUuid, emails.length)
  const now = Date.now()
  const members: { member: Member; hasAccount: boolean }[] = []
  for (const email of emails) {
    const [account] = await db
      .select({ uuid: schema.users.uuid })
      .from(schema.users)
      .where(eq(schema.users.email, email))
      .limit(1)
    const [existing] = await db
      .select({ uuid: schema.usersOrganizations.uuid })
      .from(schema.usersOrganizations)
      .where(
        and(
          eq(schema.usersOrganizations.organizationUuid, orgUuid),
          eq(schema.usersOrganizations.email, email),
        ),
      )
      .limit(1)
    if (existing)
      throw new ApiError(400, 'User already invited.', {
        emails: [`${email} is already a member.`],
      })
    const member: Member = {
      uuid: crypto.randomUUID(),
      userUuid: null,
      organizationUuid: orgUuid,
      email,
      permissions: permissionsColumn(body.type, body.permissions),
      accessAll: body.accessAll === true,
      akey: '',
      status: Status.Invited,
      atype: body.type,
      resetPasswordKey: null,
      v2UpgradeToken: null,
      externalId: null,
      accessSecretsManager: body.accessSecretsManager === true,
      accessPam: false,
      createdAt: now,
      updatedAt: now,
    }
    if (account) {
      await assertNotFederatedOwner(db, { uuid: member.uuid, userUuid: account.uuid }, body.type)
    }
    members.push({ member, hasAccount: account !== undefined })
  }
  await runBatch(db, [
    ...members.flatMap(({ member: m, hasAccount }) => [
      db.insert(schema.usersOrganizations).values(m),
      ...(hasAccount
        ? []
        : [
            // Lets an address without an account register while signups are closed.
            db
              .insert(schema.invitations)
              .values({
                uuid: crypto.randomUUID(),
                email: m.email as string,
                invitedBy: actor.userUuid as string,
                createdAt: now,
              })
              .onConflictDoNothing(),
          ]),
      ...(body.accessAll
        ? []
        : collections.map((s) =>
            db.insert(schema.usersCollections).values({
              organizationUserUuid: m.uuid,
              collectionUuid: s.id,
              ...accessOf(s),
            }),
          )),
      ...groupIds.map((g) =>
        db.insert(schema.groupsUsers).values({ groupUuid: g, organizationUserUuid: m.uuid }),
      ),
      eventStatement(db, c, {
        type: EventType.OrganizationUserInvited,
        organizationUuid: orgUuid,
        organizationUserUuid: m.uuid,
        userUuid: m.userUuid,
      }),
    ]),
  ])
  for (const { member } of members) await sendInvite(c, orgRow, member)
  return c.body(null, 200)
})

async function reinvite(c: Ctx, id: string, actor: Member): Promise<string | null> {
  requireMailForInvite(c)
  const db = createDb(c.env.DB)
  const target = await getTarget(db, org(c), id)
  assertCanAssign(actor, target.atype)
  if (target.status !== Status.Invited) return 'User has already accepted the invitation.'
  await sendInvite(c, await requireOrg(db, org(c)), target)
  return null
}

const bulkReinvite = async (c: Ctx) => {
  const { ids } = await parseBody(c, idsSchema)
  const actor = await requirePermission(createDb(c.env.DB), c.var.user.uuid, org(c), 'manageUsers')
  const out = []
  for (const id of ids) {
    out.push({ id, error: await reinvite(c, id, actor).catch((e: ApiError) => e.message) })
  }
  return bulkOk(out, c)
}
orgUsers.post('/api/organizations/:orgId/users/reinvite', bulkReinvite)

// The members grid "Send invite" action. Members here are invited when they are added, so this
// sends the invitation again to every listed member who is still invited.
orgUsers.post('/api/organizations/:orgId/users/send-invite', bulkReinvite)

orgUsers.post('/api/organizations/:orgId/users/:id/reinvite', async (c) => {
  const actor = await requirePermission(createDb(c.env.DB), c.var.user.uuid, org(c), 'manageUsers')
  const error = await reinvite(c, c.req.param('id'), actor)
  if (error) throw new ApiError(400, error)
  return c.body(null, 200)
})

// ----- accept and confirm -----

orgUsers.post('/api/organizations/:orgId/users/:id/accept', async (c) => {
  const orgUuid = org(c)
  const id = c.req.param('id')
  const body = await parseBody(
    c,
    z.object({ token: z.string().min(1), resetPasswordKey: z.string().max(10_000).nullish() }),
  )
  const db = createDb(c.env.DB)
  const user = c.var.user
  const claims = await verifyPurposeToken(c.env, INVITE_PURPOSE, body.token)
  const target = await getTarget(db, orgUuid, id).catch(() => null)
  if (
    !claims ||
    !target ||
    claims.sub !== id ||
    claims.ref !== orgUuid ||
    claims.email !== user.email
  ) {
    throw new ApiError(400, 'Invalid token.')
  }
  if (target.status !== Status.Invited) throw new ApiError(400, 'Invitation already accepted.')
  if (target.userUuid && target.userUuid !== user.uuid) throw new ApiError(400, 'Invalid token.')
  await assertTwoFactorCompliant(db, user.uuid, orgUuid)
  await assertSingleOrgCompliant(db, user.uuid, orgUuid, target.atype)
  await assertNotFederatedOwner(db, { uuid: target.uuid, userUuid: user.uuid }, target.atype)
  // Account recovery auto-enrolment: the client wraps the user key with the organisation
  // public key while accepting (TASKS #240).
  const recovery = await resetPasswordPolicy(db, orgUuid)
  const resetPasswordKey = recovery.enabled ? body.resetPasswordKey || null : null
  if (recovery.autoEnrollEnabled && !resetPasswordKey) {
    throw new ApiError(400, 'Master password reset enrolment is required, but was not provided.')
  }
  if (resetPasswordKey) assertOrgKeys(await requireOrg(db, orgUuid))
  const now = Date.now()
  try {
    await batch(db, [
      db
        .update(schema.usersOrganizations)
        .set({
          userUuid: user.uuid,
          status: Status.Accepted,
          ...(resetPasswordKey ? { resetPasswordKey, v2UpgradeToken: null } : {}),
          updatedAt: now,
        })
        .where(eq(schema.usersOrganizations.uuid, id)),
      ...(resetPasswordKey
        ? [
            eventStatement(db, c, {
              type: EventType.OrganizationUserResetPasswordEnroll,
              organizationUuid: orgUuid,
              organizationUserUuid: id,
              userUuid: user.uuid,
            }),
          ]
        : []),
    ])
  } catch {
    throw new ApiError(400, 'You are already a member of this organization.')
  }
  later(c, announceAccepted(c, orgUuid, user.email))
  return c.body(null, 200)
})

/** Tells the organisation's owners and admins that an invitation was accepted. */
async function announceAccepted(c: Ctx, orgUuid: string, memberEmail: string) {
  const db = createDb(c.env.DB)
  const [org] = await db
    .select({ name: schema.organizations.name })
    .from(schema.organizations)
    .where(eq(schema.organizations.uuid, orgUuid))
    .limit(1)
  if (!org) return
  const admins = await db
    .select({ email: schema.users.email })
    .from(schema.usersOrganizations)
    .innerJoin(schema.users, eq(schema.users.uuid, schema.usersOrganizations.userUuid))
    .where(
      and(
        eq(schema.usersOrganizations.organizationUuid, orgUuid),
        eq(schema.usersOrganizations.status, Status.Confirmed),
        inArray(schema.usersOrganizations.atype, [Role.Owner, Role.Admin]),
      ),
    )
  await Promise.all(
    admins.map((a) => sendNotice(c.env, a.email, orgAcceptedEmail(org.name, memberEmail))),
  )
}

/** Tells a member that they were confirmed. */
async function announceConfirmed(c: Ctx, orgUuid: string, userUuid: string) {
  const db = createDb(c.env.DB)
  const [row] = await db
    .select({ name: schema.organizations.name, email: schema.users.email })
    .from(schema.organizations)
    .innerJoin(schema.users, eq(schema.users.uuid, userUuid))
    .where(eq(schema.organizations.uuid, orgUuid))
    .limit(1)
  if (row) await sendNotice(c.env, row.email, orgConfirmedEmail(row.name))
}

/** Statements that confirm one accepted member, or an error message. */
async function confirmStatements(
  c: Ctx,
  db: Db,
  actor: Member,
  id: string,
  key: string,
  auto = false,
): Promise<{ error: string } | { statements: unknown[]; updateOffset: number; userUuid: string }> {
  const target = await getTarget(db, actor.organizationUuid, id).catch(() => null)
  if (!target) return { error: 'User not found.' }
  if (target.status !== Status.Accepted || !target.userUuid)
    return { error: 'User is not ready to be confirmed.' }
  try {
    assertCanAssign(actor, target.atype)
    await assertNotFederatedOwner(db, target, target.atype)
    await assertTwoFactorCompliant(db, target.userUuid, actor.organizationUuid)
    await assertSingleOrgCompliant(db, target.userUuid, actor.organizationUuid, target.atype)
    if (auto) {
      // Stand-in accounts of other instances are confirmed by hand, with the fingerprint phrase.
      const [fed] = await db
        .select({ id: schema.federationMembers.organizationUserUuid })
        .from(schema.federationMembers)
        .where(eq(schema.federationMembers.organizationUserUuid, id))
        .limit(1)
      if (fed) throw new ApiError(400, 'Federated members must be confirmed manually.')
      await assertAutoConfirmEligible(
        db,
        actor.organizationUuid,
        target.userUuid,
        target.email ?? '',
      )
    }
  } catch (e) {
    return { error: (e as ApiError).message }
  }
  const now = Date.now()
  const guard = and(
    eq(schema.usersOrganizations.uuid, id),
    eq(schema.usersOrganizations.organizationUuid, actor.organizationUuid),
    eq(schema.usersOrganizations.status, Status.Accepted),
  ) as SQL
  return {
    userUuid: target.userUuid,
    updateOffset: 1,
    statements: [
      eventStatementIf(
        db,
        c,
        {
          type: auto
            ? EventType.OrganizationUserAutomaticallyConfirmed
            : EventType.OrganizationUserConfirmed,
          organizationUuid: actor.organizationUuid,
          organizationUserUuid: id,
          userUuid: target.userUuid,
        },
        guard,
      ),
      db
        .update(schema.usersOrganizations)
        .set({ status: Status.Confirmed, akey: key, updatedAt: now })
        .where(guard),
      db
        .update(schema.users)
        .set({ updatedAt: now })
        .where(
          and(
            eq(schema.users.uuid, target.userUuid),
            sql`exists (select 1 from users_organizations where uuid = ${id} and status = ${Status.Confirmed} and updated_at = ${now})`,
          ),
        ),
    ],
  }
}

orgUsers.post('/api/organizations/:orgId/users/confirm', async (c) => {
  const body = await parseBody(
    c,
    z.object({ keys: z.array(z.object({ id: z.string(), key: z.string().min(1) })).max(MAX_BULK) }),
  )
  const db = createDb(c.env.DB)
  const actor = await requirePermission(db, c.var.user.uuid, org(c), 'manageUsers')
  const out: { id: string; error: string | null }[] = []
  const statements: unknown[] = []
  const pending: { outIdx: number; updateIdx: number; userUuid: string }[] = []
  for (const k of body.keys) {
    const r = await confirmStatements(c, db, actor, k.id, k.key)
    if ('error' in r) out.push({ id: k.id, error: r.error })
    else {
      const updateIdx = statements.length + r.updateOffset
      statements.push(...r.statements)
      pending.push({ outIdx: out.length, updateIdx, userUuid: r.userUuid })
      out.push({ id: k.id, error: null })
    }
  }
  const results = await batch(db, statements)
  for (const p of pending) {
    if (changes(results[p.updateIdx]) === 0) {
      const entry = out[p.outIdx]
      if (entry) entry.error = 'User is not ready to be confirmed.'
    } else {
      notifyOrgKeys(c, p.userUuid)
      later(c, announceConfirmed(c, org(c), p.userUuid))
    }
  }
  return bulkOk(out, c)
})

orgUsers.post('/api/organizations/:orgId/users/:id/confirm', async (c) => {
  const body = await parseBody(
    c,
    z.object({ key: z.string().min(1), defaultUserCollectionName: z.string().nullish() }),
  )
  const db = createDb(c.env.DB)
  const actor = await requirePermission(db, c.var.user.uuid, org(c), 'manageUsers')
  const r = await confirmStatements(c, db, actor, c.req.param('id'), body.key)
  if ('error' in r) throw new ApiError(r.error === 'User not found.' ? 404 : 400, r.error)
  const results = await batch(db, r.statements)
  if (changes(results[r.updateOffset]) === 0) {
    throw new ApiError(409, 'User is not ready to be confirmed.')
  }
  notifyOrgKeys(c, r.userUuid)
  later(c, announceConfirmed(c, org(c), r.userUuid))
  return c.body(null, 200)
})

orgUsers.post('/api/organizations/:orgId/users/public-keys', async (c) => {
  const { ids } = await parseBody(c, idsSchema)
  const db = createDb(c.env.DB)
  await requirePermission(db, c.var.user.uuid, org(c), 'manageUsers')
  const data = []
  for (const part of chunk(ids)) {
    const rows = await db
      .select({
        m: schema.usersOrganizations.uuid,
        u: schema.users.uuid,
        key: schema.users.publicKey,
      })
      .from(schema.usersOrganizations)
      .innerJoin(schema.users, eq(schema.users.uuid, schema.usersOrganizations.userUuid))
      .where(
        and(
          eq(schema.usersOrganizations.organizationUuid, org(c)),
          inArray(schema.usersOrganizations.uuid, part),
        ),
      )
    for (const r of rows) {
      data.push({
        object: 'organizationUserPublicKeyResponseModel',
        id: r.m,
        userId: r.u,
        key: r.key,
      })
    }
  }
  return c.json({ object: 'list', data, continuationToken: null })
})

// ----- accept while initialising the organisation, auto-confirm, PAM, self-revocation (TASKS #231) -----

/**
 * An invited owner of an organisation without keys accepts and, in one step, supplies the
 * organisation keys, their own organisation key and a first collection; they are confirmed.
 */
orgUsers.post('/api/organizations/:orgId/users/:id/accept-init', async (c) => {
  const orgUuid = org(c)
  const id = c.req.param('id')
  const body = await parseBody(
    c,
    z.object({
      token: z.string().min(1),
      key: z.string().min(1),
      keys: z.object({ publicKey: z.string().min(1), encryptedPrivateKey: z.string().min(1) }),
      collectionName: z.string().min(1),
    }),
  )
  const db = createDb(c.env.DB)
  const user = c.var.user
  const claims = await verifyPurposeToken(c.env, INVITE_PURPOSE, body.token)
  const target = await getTarget(db, orgUuid, id).catch(() => null)
  if (
    !claims ||
    !target ||
    claims.sub !== id ||
    claims.ref !== orgUuid ||
    claims.email !== user.email ||
    (target.userUuid && target.userUuid !== user.uuid)
  ) {
    throw new ApiError(400, 'Invalid token.')
  }
  if (target.status !== Status.Invited) throw new ApiError(400, 'Invitation already accepted.')
  if (target.atype !== Role.Owner)
    throw new ApiError(400, 'Only owners can initialize an organization.')
  const orgRow = await requireOrg(db, orgUuid)
  if (orgRow.publicKey) throw new ApiError(400, 'Organization already has keys.')
  await assertTwoFactorCompliant(db, user.uuid, orgUuid)
  await assertSingleOrgCompliant(db, user.uuid, orgUuid, target.atype)
  await assertNotFederatedOwner(db, { uuid: target.uuid, userUuid: user.uuid }, target.atype)
  const now = Date.now()
  const collectionUuid = crypto.randomUUID()
  try {
    await runBatch(db, [
      db
        .update(schema.organizations)
        .set({
          publicKey: body.keys.publicKey,
          privateKey: body.keys.encryptedPrivateKey,
          updatedAt: now,
        })
        .where(eq(schema.organizations.uuid, orgUuid)),
      db
        .update(schema.usersOrganizations)
        .set({ userUuid: user.uuid, status: Status.Confirmed, akey: body.key, updatedAt: now })
        .where(eq(schema.usersOrganizations.uuid, id)),
      db.insert(schema.collections).values({
        uuid: collectionUuid,
        organizationUuid: orgUuid,
        name: body.collectionName,
        createdAt: now,
        updatedAt: now,
      }),
      db.insert(schema.usersCollections).values({
        organizationUserUuid: id,
        collectionUuid,
        readOnly: false,
        hidePasswords: false,
        manage: true,
      }),
      eventStatement(db, c, {
        type: EventType.OrganizationUserConfirmed,
        organizationUuid: orgUuid,
        organizationUserUuid: id,
        userUuid: user.uuid,
      }),
      db.update(schema.users).set({ updatedAt: now }).where(eq(schema.users.uuid, user.uuid)),
    ])
  } catch {
    throw new ApiError(400, 'You are already a member of this organization.')
  }
  notifyOrgKeys(c, user.uuid)
  return c.body(null, 200)
})

/**
 * Automatic user confirmation: an administrator's client confirms accepted members without a
 * manual step. The server checks exactly what a manual confirmation checks (`manageUsers`, target
 * accepted, two-step login policy), so it grants nothing a manual confirmation would not.
 */
/** Automatic confirmation only runs while the organisation's policy for it is on. */
async function requireAutoConfirmPolicy(db: Db, orgUuid: string) {
  if (!(await enabledPolicy(db, orgUuid, PolicyType.AutomaticUserConfirmation))) {
    throw new ApiError(400, 'Automatic user confirmation is not enabled for this organization.')
  }
}

orgUsers.get('/api/organizations/:orgId/users/pending-auto-confirm', async (c) => {
  const db = createDb(c.env.DB)
  await requirePermission(db, c.var.user.uuid, org(c), 'manageUsers')
  await requireAutoConfirmPolicy(db, org(c))
  const rows = await db
    .select({ id: schema.usersOrganizations.uuid, userId: schema.usersOrganizations.userUuid })
    .from(schema.usersOrganizations)
    .where(
      and(
        eq(schema.usersOrganizations.organizationUuid, org(c)),
        eq(schema.usersOrganizations.status, Status.Accepted),
      ),
    )
  const federated = new Set(
    (
      await db
        .select({ id: schema.federationMembers.organizationUserUuid })
        .from(schema.federationMembers)
        .innerJoin(
          schema.usersOrganizations,
          eq(schema.usersOrganizations.uuid, schema.federationMembers.organizationUserUuid),
        )
        .where(eq(schema.usersOrganizations.organizationUuid, org(c)))
    ).map((r) => r.id),
  )
  return c.json({
    object: 'list',
    data: rows
      .filter((r) => r.userId && !federated.has(r.id))
      .map((r) => ({ object: 'organizationUserPendingAutoConfirm', ...r })),
    continuationToken: null,
  })
})

orgUsers.post('/api/organizations/:orgId/users/bulk-auto-confirm', async (c) => {
  const body = await parseBody(
    c,
    z.object({ keys: z.array(z.object({ id: z.string(), key: z.string().min(1) })).max(MAX_BULK) }),
  )
  const db = createDb(c.env.DB)
  const actor = await requirePermission(db, c.var.user.uuid, org(c), 'manageUsers')
  await requireAutoConfirmPolicy(db, org(c))
  const out: { id: string; error: string | null }[] = []
  const statements: unknown[] = []
  const pending: { outIdx: number; updateIdx: number; userUuid: string }[] = []
  for (const k of body.keys) {
    const r = await confirmStatements(c, db, actor, k.id, k.key, true)
    if ('error' in r) out.push({ id: k.id, error: r.error })
    else {
      const updateIdx = statements.length + r.updateOffset
      statements.push(...r.statements)
      pending.push({ outIdx: out.length, updateIdx, userUuid: r.userUuid })
      out.push({ id: k.id, error: null })
    }
  }
  const results = await batch(db, statements)
  for (const p of pending) {
    if (changes(results[p.updateIdx]) === 0) {
      const entry = out[p.outIdx]
      if (entry) entry.error = 'User is not ready to be confirmed.'
    } else {
      notifyOrgKeys(c, p.userUuid)
    }
  }
  return bulkOk(out, c)
})

orgUsers.post('/api/organizations/:orgId/users/:id/auto-confirm', async (c) => {
  const body = await parseBody(
    c,
    z.object({ key: z.string().min(1), defaultUserCollectionName: z.string().nullish() }),
  )
  const db = createDb(c.env.DB)
  const actor = await requirePermission(db, c.var.user.uuid, org(c), 'manageUsers')
  await requireAutoConfirmPolicy(db, org(c))
  const r = await confirmStatements(c, db, actor, c.req.param('id'), body.key, true)
  if ('error' in r) throw new ApiError(r.error === 'User not found.' ? 404 : 400, r.error)
  const results = await batch(db, r.statements)
  if (changes(results[r.updateOffset]) === 0) {
    throw new ApiError(409, 'User is not ready to be confirmed.')
  }
  notifyOrgKeys(c, r.userUuid)
  return c.body(null, 200)
})

// ----- revoke, restore, remove (bulk first: static paths before `/:id`) -----

interface OpState {
  removedOwners: Set<string>
  removedIds: Set<string>
  restoredIds: Set<string>
  restoredSeats: number
}

type OpResult = unknown[] | { statements: unknown[]; guard?: { offset: number; error: string } }
type Op = (c: Ctx, db: Db, actor: Member, target: Member, state: OpState) => Promise<OpResult>

const revokeOp: Op = async (c, db, actor, target, state) => {
  assertCanAssign(actor, target.atype)
  if (target.userUuid === actor.userUuid) throw new ApiError(400, 'You cannot revoke yourself.')
  if (target.status === Status.Revoked) throw new ApiError(400, 'User is already revoked.')
  if (target.status === Status.Invited) throw new ApiError(400, 'Invited users cannot be revoked.')
  await assertNotLastOwner(db, target.organizationUuid, target, state.removedOwners)
  const isConfirmedOwner = target.atype === Role.Owner && target.status === Status.Confirmed
  if (isConfirmedOwner) {
    state.removedOwners.add(target.uuid)
  }
  const guard = and(
    notLastOwnerGuard(target),
    inArray(schema.usersOrganizations.status, [Status.Accepted, Status.Confirmed]),
  ) as SQL
  return {
    guard: {
      offset: 1,
      error: isConfirmedOwner
        ? 'Organization must have at least one confirmed owner.'
        : 'User is already revoked.',
    },
    statements: [
      eventStatementIf(
        db,
        c,
        {
          type: EventType.OrganizationUserRevoked,
          organizationUuid: target.organizationUuid,
          organizationUserUuid: target.uuid,
          userUuid: target.userUuid,
        },
        guard,
      ),
      db
        .update(schema.usersOrganizations)
        .set({ status: Status.Revoked, updatedAt: Date.now() })
        .where(guard),
    ],
  }
}

const restoreOp: Op = async (c, db, actor, target, state) => {
  if (state.restoredIds.has(target.uuid)) throw new ApiError(400, 'User is not revoked.')
  const nextStatus = await prepareRestoreMember(
    db,
    actor,
    target,
    grantorOf(actor),
    state.restoredSeats,
  )
  state.restoredIds.add(target.uuid)
  state.restoredSeats++
  const guard = and(
    eq(schema.usersOrganizations.uuid, target.uuid),
    eq(schema.usersOrganizations.organizationUuid, target.organizationUuid),
    eq(schema.usersOrganizations.status, Status.Revoked),
  ) as SQL
  return {
    guard: { offset: 1, error: 'User is not revoked.' },
    statements: [
      eventStatementIf(
        db,
        c,
        {
          type: EventType.OrganizationUserRestored,
          organizationUuid: target.organizationUuid,
          organizationUserUuid: target.uuid,
          userUuid: target.userUuid,
        },
        guard,
      ),
      db
        .update(schema.usersOrganizations)
        .set({ status: nextStatus, updatedAt: Date.now() })
        .where(guard),
    ],
  }
}

const removeOp: Op = async (c, db, actor, target, state) => {
  assertCanAssign(actor, target.atype)
  if (state.removedIds.has(target.uuid)) throw new ApiError(404, 'User not found.')
  await assertNotLastOwner(db, target.organizationUuid, target, state.removedOwners)
  state.removedIds.add(target.uuid)
  const isConfirmedOwner = target.atype === Role.Owner && target.status === Status.Confirmed
  if (isConfirmedOwner) state.removedOwners.add(target.uuid)
  const now = Date.now()
  const guard = deleteMemberGuard(target)
  return {
    guard: {
      offset: 2,
      error: isConfirmedOwner
        ? 'Organization must have at least one confirmed owner.'
        : 'User not found.',
    },
    statements: [
      // Bumped before the delete: afterwards the member is no longer in the organisation.
      bumpOrgRevision(db, target.organizationUuid, now),
      eventStatementIf(
        db,
        c,
        {
          type: EventType.OrganizationUserRemoved,
          organizationUuid: target.organizationUuid,
          organizationUserUuid: target.uuid,
          userUuid: target.userUuid,
        },
        guard,
      ),
      db.delete(schema.usersOrganizations).where(guard),
      ...(target.userUuid
        ? dropMemberStateStatements(
            db,
            target.userUuid,
            sql`(select ${target.organizationUuid} where not exists (select 1 from users_organizations where uuid = ${target.uuid}))`,
          )
        : []),
    ],
  }
}

async function runOps(c: Ctx, ids: string[], op: Op, statuses?: Map<string, number>) {
  const db = createDb(c.env.DB)
  const orgUuid = org(c)
  const actor = await requirePermission(db, c.var.user.uuid, orgUuid, 'manageUsers')
  const targets = new Map<string, Member>()
  for (const part of chunk([...new Set(ids)])) {
    const rows = await db
      .select()
      .from(schema.usersOrganizations)
      .where(
        and(
          eq(schema.usersOrganizations.organizationUuid, orgUuid),
          inArray(schema.usersOrganizations.uuid, part),
        ),
      )
    for (const r of rows) targets.set(r.uuid, r)
  }
  const out: { id: string; error: string | null }[] = []
  const statements: unknown[] = []
  const guarded: { outIdx: number; stmtIdx: number; error: string }[] = []
  const state: OpState = {
    removedOwners: new Set(),
    removedIds: new Set(),
    restoredIds: new Set(),
    restoredSeats: 0,
  }
  for (const id of ids) {
    try {
      const target = targets.get(id)
      if (!target) throw new ApiError(404, 'User not found.')
      const res = await op(c, db, actor, target, state)
      const base = statements.length
      if (Array.isArray(res)) {
        statements.push(...res)
      } else {
        statements.push(...res.statements)
        if (res.guard) {
          guarded.push({
            outIdx: out.length,
            stmtIdx: base + res.guard.offset,
            error: res.guard.error,
          })
        }
      }
      out.push({ id, error: null })
    } catch (e) {
      if (!(e instanceof ApiError)) throw e
      if (e.message === COVERED_MANAGE_DENIED || e.message === COLLECTION_MANAGE_DENIED) {
        statuses?.set(id, e.status)
      }
      out.push({ id, error: e.message })
    }
  }
  statements.push(bumpOrgRevision(db, orgUuid, Date.now()))
  const results = await batch(db, statements)
  for (const g of guarded) {
    if (changes(results[g.stmtIdx]) === 0) {
      const entry = out[g.outIdx]
      if (entry) entry.error = g.error
    }
  }
  return out
}

const single = async (c: Ctx, op: Op) => {
  const statuses = new Map<string, number>()
  const [r] = await runOps(c, [c.req.param('id') ?? ''], op, statuses)
  // A grant that the PAM guard refuses keeps its 403; other failures answer 400, a missing member 404.
  if (r?.error) {
    const refused = statuses.get(r.id) === 403
    throw new ApiError(r.error === 'User not found.' ? 404 : refused ? 403 : 400, r.error)
  }
  return c.body(null, 200)
}

/**
 * Changing Secrets Manager access: owners and admins, or custom members who already have it.
 * Nobody changes their own (TASKS #220 review).
 */
function assertCanGrantSecretsManager(actor: Member, target: Member | null) {
  const ok =
    actor.atype === Role.Owner ||
    actor.atype === Role.Admin ||
    (actor.atype === Role.Custom && actor.accessSecretsManager)
  if (!ok) throw new ApiError(403, 'You cannot change Secrets Manager access.')
  if (target && target.uuid === actor.uuid) {
    throw new ApiError(403, 'You cannot change your own Secrets Manager access.')
  }
}

/** Grants Secrets Manager access (TASKS #220); the web client's bulk "activate Secrets Manager". */
const enableSecretsManagerOp: Op = async (c, db, actor, target) => {
  assertCanAssign(actor, target.atype)
  assertCanGrantSecretsManager(actor, target)
  return [
    db
      .update(schema.usersOrganizations)
      .set({ accessSecretsManager: true, updatedAt: Date.now() })
      .where(eq(schema.usersOrganizations.uuid, target.uuid)),
    eventStatement(db, c, {
      type: EventType.OrganizationUserUpdated,
      organizationUuid: target.organizationUuid,
      organizationUserUuid: target.uuid,
      userUuid: target.userUuid,
    }),
  ]
}

orgUsers.put('/api/organizations/:orgId/users/enable-secrets-manager', async (c) =>
  bulkOk(await runOps(c, (await parseBody(c, idsSchema)).ids, enableSecretsManagerOp), c),
)
/** Grants privileged access management (TASKS #231): owners and admins only, like the client. */
const enablePamOp: Op = async (c, db, actor, target) => {
  assertCanAssign(actor, target.atype)
  if (actor.atype !== Role.Owner && actor.atype !== Role.Admin) {
    throw new ApiError(403, 'You cannot change privileged access management access.')
  }
  return [
    db
      .update(schema.usersOrganizations)
      .set({ accessPam: true, updatedAt: Date.now() })
      .where(eq(schema.usersOrganizations.uuid, target.uuid)),
    eventStatement(db, c, {
      type: EventType.OrganizationUserUpdated,
      organizationUuid: target.organizationUuid,
      organizationUserUuid: target.uuid,
      userUuid: target.userUuid,
    }),
  ]
}

orgUsers.put('/api/organizations/:orgId/users/enable-pam', async (c) =>
  bulkOk(await runOps(c, (await parseBody(c, idsSchema)).ids, enablePamOp), c),
)

/**
 * A member revokes their own membership, as the clients do when the user declines a policy the
 * organisation requires (TASKS #231). An administrator can restore them later.
 */
orgUsers.put('/api/organizations/:orgId/users/revoke-self', async (c) => {
  const orgUuid = org(c)
  const db = createDb(c.env.DB)
  const m = await getMember(db, c.var.user.uuid, orgUuid)
  if (!m || (m.status !== Status.Accepted && m.status !== Status.Confirmed)) {
    throw new ApiError(404, 'Organization not found.')
  }
  await assertNotLastOwner(db, orgUuid, m)
  const now = Date.now()
  const isConfirmedOwner = m.atype === Role.Owner && m.status === Status.Confirmed
  const guard = and(
    notLastOwnerGuard(m),
    inArray(schema.usersOrganizations.status, [Status.Accepted, Status.Confirmed]),
  ) as SQL
  const results = await batch(db, [
    eventStatementIf(
      db,
      c,
      {
        type: EventType.OrganizationUserSelfRevoked,
        organizationUuid: orgUuid,
        organizationUserUuid: m.uuid,
        userUuid: m.userUuid,
      },
      guard,
    ),
    db
      .update(schema.usersOrganizations)
      .set({ status: Status.Revoked, updatedAt: now })
      .where(guard),
    bumpOrgRevision(db, orgUuid, now),
    bumpRevision(db, c.var.user.uuid, now),
  ])
  if (changes(results[1]) === 0) {
    throw new ApiError(
      isConfirmedOwner ? 400 : 404,
      isConfirmedOwner
        ? 'Organization must have at least one confirmed owner.'
        : 'Organization not found.',
    )
  }
  return c.body(null, 200)
})
orgUsers.put('/api/organizations/:orgId/users/revoke', async (c) =>
  bulkOk(await runOps(c, (await parseBody(c, idsSchema)).ids, revokeOp), c),
)
orgUsers.put('/api/organizations/:orgId/users/restore', async (c) =>
  bulkOk(await runOps(c, (await parseBody(c, idsSchema)).ids, restoreOp), c),
)
orgUsers.delete('/api/organizations/:orgId/users', async (c) =>
  bulkOk(await runOps(c, (await parseBody(c, idsSchema)).ids, removeOp), c),
)
orgUsers.put('/api/organizations/:orgId/users/:id/revoke', (c) => single(c, revokeOp))
orgUsers.put('/api/organizations/:orgId/users/:id/restore', (c) => single(c, restoreOp))
orgUsers.put('/api/organizations/:orgId/users/:id/restore/vnext', (c) => single(c, restoreOp))
orgUsers.delete('/api/organizations/:orgId/users/:id', (c) => single(c, removeOp))
orgUsers.post('/api/organizations/:orgId/users/:id/delete', (c) => single(c, removeOp))

// ----- single member -----

orgUsers.get('/api/organizations/:orgId/users/:id', async (c) => {
  const db = createDb(c.env.DB)
  const actor = await requireMember(db, c.var.user.uuid, org(c))
  if (!canListMembers(actor)) throw new ApiError(403, 'You do not have permission to do this.')
  const target = await getTarget(db, org(c), c.req.param('id'))
  const [u] = target.userUuid
    ? await db.select().from(schema.users).where(eq(schema.users.uuid, target.userUuid)).limit(1)
    : []
  const lists = await loadMemberLists(db, org(c), { collections: true, groups: true })
  return c.json(memberJson(target, u ?? null, lists, true))
})

const updateSchema = z.object({
  type: z
    .number()
    .int()
    .refine((t) => VALID_ROLES.includes(t), 'Invalid role.'),
  accessAll: z.boolean().nullish(),
  collections: z.array(selectionSchema).nullish(),
  groups: z.array(z.string()).nullish(),
  permissions: permissionsSchema,
  accessSecretsManager: z.boolean().nullish(),
  accessPam: z.boolean().nullish(),
})
const updateMember = async (c: Ctx) => {
  const body = await parseBody(c, updateSchema)
  const orgUuid = org(c)
  const db = createDb(c.env.DB)
  const actor = await requirePermission(db, c.var.user.uuid, orgUuid, 'manageUsers')
  const target = await getTarget(db, orgUuid, c.req.param('id') ?? '')
  assertCanAssign(actor, target.atype)
  assertCanAssign(actor, body.type)
  assertCanGrant(actor, body)
  await assertNotFederatedOwner(db, target, body.type)
  // Owners may edit themselves (guarded by the last-owner check); nobody else may.
  if (target.uuid === actor.uuid && actor.atype !== Role.Owner) {
    throw new ApiError(403, 'You cannot change your own access.')
  }
  if (body.type !== Role.Owner) await assertNotLastOwner(db, orgUuid, target)
  if (
    body.accessSecretsManager != null &&
    body.accessSecretsManager !== target.accessSecretsManager
  ) {
    assertCanGrantSecretsManager(actor, target)
  }
  if (body.accessPam != null && body.accessPam !== target.accessPam && !isAdminRole(actor)) {
    throw new ApiError(403, 'You cannot change privileged access management access.')
  }
  const collections = dedupeSelections(body.collections ?? [])
  const groupIds = [...new Set(body.groups ?? [])]
  if (collections.length)
    await assertIdsInOrg(
      db,
      'collection',
      orgUuid,
      collections.map((s) => s.id),
    )
  if (groupIds.length) await assertIdsInOrg(db, 'group', orgUuid, groupIds)
  // New or escalated collection grants, `accessAll`, and new groups need own Manage access
  // (PAM for non-admins, and all collections when `allowAdminAccessToAllCollectionItems` is off).
  const grantor = grantorOf(actor)
  await assertBlanketPermissionsAllowed(db, grantor, orgUuid, body.type, body.permissions, target)
  if (body.accessAll === true && !target.accessAll) {
    await assertAccessAllGrantAllowed(db, grantor, orgUuid)
  }
  if (body.collections !== undefined && body.accessAll !== true) {
    await assertManageGrantsAllowed(
      db,
      grantor,
      orgUuid,
      collections,
      await memberGrants(db, target.uuid),
    )
  }
  if (body.groups != null) {
    await assertGroupJoinAllowed(
      db,
      grantor,
      orgUuid,
      groupIds,
      await memberGroups(db, target.uuid),
    )
  }
  const now = Date.now()
  const accessAll = body.accessAll === true
  const memberSet = {
    atype: body.type,
    accessAll,
    permissions: permissionsColumn(body.type, body.permissions),
    ...(body.accessSecretsManager == null
      ? {}
      : { accessSecretsManager: body.accessSecretsManager }),
    ...(body.accessPam == null ? {} : { accessPam: body.accessPam }),
    updatedAt: now,
  }
  const extraStatements = [
    ...(body.collections !== undefined || accessAll
      ? [
          db
            .delete(schema.usersCollections)
            .where(eq(schema.usersCollections.organizationUserUuid, target.uuid)),
          ...(accessAll
            ? []
            : collections.map((s) =>
                db.insert(schema.usersCollections).values({
                  organizationUserUuid: target.uuid,
                  collectionUuid: s.id,
                  ...accessOf(s),
                }),
              )),
        ]
      : []),
    ...(body.groups != null
      ? [
          db
            .delete(schema.groupsUsers)
            .where(eq(schema.groupsUsers.organizationUserUuid, target.uuid)),
          ...groupIds.map((g) =>
            db
              .insert(schema.groupsUsers)
              .values({ groupUuid: g, organizationUserUuid: target.uuid }),
          ),
        ]
      : []),
  ]
  if (body.type !== Role.Owner) {
    const guard = notLastOwnerGuard(target)
    const guardExists = sql`exists (select 1 from ${schema.usersOrganizations} where ${guard})`
    const conditionalExtras = [
      ...(body.collections !== undefined || accessAll
        ? [
            db
              .delete(schema.usersCollections)
              .where(
                and(eq(schema.usersCollections.organizationUserUuid, target.uuid), guardExists),
              ),
            ...(accessAll
              ? []
              : collections.map((s) =>
                  db.insert(schema.usersCollections).select(
                    db
                      .select({
                        organizationUserUuid: sql<string>`${target.uuid}`.as(
                          'organization_user_uuid',
                        ),
                        collectionUuid: sql<string>`${s.id}`.as('collection_uuid'),
                        readOnly: sql<boolean>`${s.readOnly ? 1 : 0}`.as('read_only'),
                        hidePasswords: sql<boolean>`${s.hidePasswords ? 1 : 0}`.as(
                          'hide_passwords',
                        ),
                        manage: sql<boolean>`${s.manage ? 1 : 0}`.as('manage'),
                      })
                      .from(schema.usersOrganizations)
                      .where(guard),
                  ),
                )),
          ]
        : []),
      ...(body.groups != null
        ? [
            db
              .delete(schema.groupsUsers)
              .where(and(eq(schema.groupsUsers.organizationUserUuid, target.uuid), guardExists)),
            ...groupIds.map((g) =>
              db.insert(schema.groupsUsers).select(
                db
                  .select({
                    groupUuid: sql<string>`${g}`.as('group_uuid'),
                    organizationUserUuid: sql<string>`${target.uuid}`.as('organization_user_uuid'),
                  })
                  .from(schema.usersOrganizations)
                  .where(guard),
              ),
            ),
          ]
        : []),
    ]
    const eventStatements = [
      ...(body.groups != null
        ? [
            eventStatementIf(
              db,
              c,
              {
                type: EventType.OrganizationUserUpdatedGroups,
                organizationUuid: orgUuid,
                organizationUserUuid: target.uuid,
                userUuid: target.userUuid,
              },
              guard,
            ),
          ]
        : []),
      eventStatementIf(
        db,
        c,
        {
          type: EventType.OrganizationUserUpdated,
          organizationUuid: orgUuid,
          organizationUserUuid: target.uuid,
          userUuid: target.userUuid,
        },
        guard,
      ),
    ]
    const preStatements = [
      ...eventStatements,
      ...conditionalExtras,
      db
        .update(schema.users)
        .set({ updatedAt: now })
        .where(
          and(
            sql`${schema.users.uuid} in (select ${schema.usersOrganizations.userUuid} from ${schema.usersOrganizations} where ${schema.usersOrganizations.organizationUuid} = ${orgUuid} and ${schema.usersOrganizations.status} >= ${Status.Accepted})`,
            guardExists,
          ),
        ),
    ]
    const updateOffset = preStatements.length
    const results = await batch(db, [
      ...preStatements,
      db.update(schema.usersOrganizations).set(memberSet).where(guard),
    ])
    if (changes(results[updateOffset]) === 0) {
      throw new ApiError(400, 'Organization must have at least one confirmed owner.')
    }
    return c.body(null, 200)
  }
  await runBatch(db, [
    db
      .update(schema.usersOrganizations)
      .set(memberSet)
      .where(eq(schema.usersOrganizations.uuid, target.uuid)),
    ...extraStatements,
    ...(body.groups != null
      ? [
          eventStatement(db, c, {
            type: EventType.OrganizationUserUpdatedGroups,
            organizationUuid: orgUuid,
            organizationUserUuid: target.uuid,
            userUuid: target.userUuid,
          }),
        ]
      : []),
    eventStatement(db, c, {
      type: EventType.OrganizationUserUpdated,
      organizationUuid: orgUuid,
      organizationUserUuid: target.uuid,
      userUuid: target.userUuid,
    }),
    bumpOrgRevision(db, orgUuid, now),
  ])
  return c.body(null, 200)
}
orgUsers.put('/api/organizations/:orgId/users/:id', updateMember)
orgUsers.post('/api/organizations/:orgId/users/:id', updateMember)

orgUsers.get('/api/organizations/:orgId/users/:id/groups', async (c) => {
  const db = createDb(c.env.DB)
  const actor = await requireMember(db, c.var.user.uuid, org(c))
  if (!canListMembers(actor)) throw new ApiError(403, 'You do not have permission to do this.')
  const target = await getTarget(db, org(c), c.req.param('id'))
  const rows = await db
    .select({ g: schema.groupsUsers.groupUuid })
    .from(schema.groupsUsers)
    .where(eq(schema.groupsUsers.organizationUserUuid, target.uuid))
  return c.json(rows.map((r) => r.g))
})

orgUsers.put('/api/organizations/:orgId/users/:id/groups', async (c) => {
  const { groupIds } = await parseBody(c, z.object({ groupIds: z.array(z.string()).default([]) }))
  const db = createDb(c.env.DB)
  const actor = await requirePermission(db, c.var.user.uuid, org(c), 'manageUsers')
  const target = await getTarget(db, org(c), c.req.param('id'))
  assertCanAssign(actor, target.atype)
  if (target.uuid === actor.uuid) throw new ApiError(403, 'You cannot change your own groups.')
  const ids = [...new Set(groupIds)]
  if (ids.length) await assertIdsInOrg(db, 'group', org(c), ids)
  await assertGroupJoinAllowed(
    db,
    grantorOf(actor),
    org(c),
    ids,
    await memberGroups(db, target.uuid),
  )
  await runBatch(db, [
    db.delete(schema.groupsUsers).where(eq(schema.groupsUsers.organizationUserUuid, target.uuid)),
    ...ids.map((g) =>
      db.insert(schema.groupsUsers).values({ groupUuid: g, organizationUserUuid: target.uuid }),
    ),
    eventStatement(db, c, {
      type: EventType.OrganizationUserUpdatedGroups,
      organizationUuid: org(c),
      organizationUserUuid: target.uuid,
      userUuid: target.userUuid,
    }),
    bumpOrgRevision(db, org(c), Date.now()),
  ])
  return c.body(null, 200)
})
