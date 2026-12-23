import { and, eq, inArray, isNotNull, ne } from 'drizzle-orm'
import { holdsInstanceRole } from '../admin/security'
import type { Db } from '../db'
import { schema } from '../db'
import { ApiError } from '../errors'
import { isStandInUser } from '../federation/standin'
import { chunk } from '../vault/ciphers'
import { can, type Member, requireMember } from './access'
import { PolicyType, Role, Status } from './constants'
import { parseData } from './policies'

/**
 * Account recovery (admin password reset, TASKS #240). A member enrols by wrapping their user key
 * with the organisation public key (`resetPasswordKey`). An administrator holding
 * `manageResetPassword` unwraps it client side with the organisation private key, which the
 * server only ever stores encrypted with the organisation key. The server never sees a plain key.
 */

/** Only confirmed members can be recovered, as upstream: others hold no organisation-wrapped key. */
export const RECOVERABLE_STATUSES: number[] = [Status.Confirmed]

export interface ResetPasswordPolicy {
  enabled: boolean
  autoEnrollEnabled: boolean
}

export async function resetPasswordPolicy(db: Db, orgUuid: string): Promise<ResetPasswordPolicy> {
  const [p] = await db
    .select()
    .from(schema.policies)
    .where(
      and(
        eq(schema.policies.organizationUuid, orgUuid),
        eq(schema.policies.atype, PolicyType.ResetPassword),
      ),
    )
    .limit(1)
  const enabled = p?.enabled === true
  return { enabled, autoEnrollEnabled: enabled && parseData(p.data)?.autoEnrollEnabled === true }
}

export async function assertPolicyEnabled(db: Db, orgUuid: string) {
  if (!(await resetPasswordPolicy(db, orgUuid)).enabled) {
    throw new ApiError(400, 'Organization does not have the account recovery policy enabled.')
  }
}

/**
 * The calling administrator for a recovery action on `target`: a confirmed member with
 * `manageResetPassword` who outranks the target (owners recover anyone, admins anyone but owners,
 * custom members only users). Nobody recovers their own account here.
 */
export async function requireRecoveryAdmin(
  db: Db,
  userUuid: string,
  orgUuid: string,
): Promise<Member> {
  const actor = await requireMember(db, userUuid, orgUuid)
  if (!can(actor, 'manageResetPassword')) {
    throw new ApiError(403, 'You do not have permission to do this.')
  }
  return actor
}

export function assertCanRecover(actor: Member, target: Member) {
  const outranks =
    actor.atype === Role.Owner ||
    (actor.atype === Role.Admin && target.atype !== Role.Owner) ||
    (actor.atype === Role.Custom && target.atype !== Role.Owner && target.atype !== Role.Admin)
  if (!outranks) throw new ApiError(403, 'You do not have permission to manage this member.')
  if (target.uuid === actor.uuid || (target.userUuid && target.userUuid === actor.userUuid)) {
    throw new ApiError(400, 'You cannot recover your own account.')
  }
}

/** A target that is enrolled, linked to an account and in a recoverable status. */
export function assertRecoverable(target: Member): asserts target is Member & {
  userUuid: string
  resetPasswordKey: string
} {
  if (!target.userUuid || !RECOVERABLE_STATUSES.includes(target.status)) {
    throw new ApiError(400, 'This member cannot be recovered.')
  }
  if (!target.resetPasswordKey) {
    throw new ApiError(400, 'This member is not enrolled in account recovery.')
  }
}

/** Accounts no recovery or takeover may reach: federated stand-ins and instance admins and owners. */
export const isRecoveryExcluded = (
  env: { ADMIN_EMAILS?: string },
  u: Pick<UserRow, 'passwordHash' | 'email' | 'instanceRole'>,
) => isStandInUser(u) || holdsInstanceRole(env, u)

/**
 * Targets an organisation must never recover (account takeover guards): federated members and
 * their stand-in accounts (their credentials live on the home instance), and accounts that also
 * belong to another organisation (the administrator would reach data they do not govern; revoked
 * memberships do not count), and instance admins and owners (an organisation admin must never
 * inherit instance rights). Returns the uuids of the blocked members.
 */
export async function unrecoverableMembers(
  db: Db,
  env: { ADMIN_EMAILS?: string },
  rows: { m: Member; u: Pick<UserRow, 'passwordHash' | 'email' | 'instanceRole'> }[],
): Promise<Set<string>> {
  const blocked = new Set<string>()
  if (rows.length === 0) return blocked
  for (const { m, u } of rows) {
    if (isRecoveryExcluded(env, u)) blocked.add(m.uuid)
  }
  for (const part of chunk(rows.map((r) => r.m.uuid))) {
    const federated = await db
      .select({ id: schema.federationMembers.organizationUserUuid })
      .from(schema.federationMembers)
      .where(inArray(schema.federationMembers.organizationUserUuid, part))
    for (const f of federated) blocked.add(f.id)
  }
  const userIds = [...new Set(rows.flatMap((r) => (r.m.userUuid ? [r.m.userUuid] : [])))]
  if (userIds.length) {
    const others: { userUuid: string | null; orgUuid: string }[] = []
    for (const part of chunk(userIds)) {
      others.push(
        ...(await db
          .select({
            userUuid: schema.usersOrganizations.userUuid,
            orgUuid: schema.usersOrganizations.organizationUuid,
          })
          .from(schema.usersOrganizations)
          .where(
            and(
              inArray(schema.usersOrganizations.userUuid, part),
              ne(schema.usersOrganizations.status, Status.Revoked),
            ),
          )),
      )
    }
    for (const { m } of rows) {
      if (others.some((o) => o.userUuid === m.userUuid && o.orgUuid !== m.organizationUuid)) {
        blocked.add(m.uuid)
      }
    }
  }
  return blocked
}

export async function assertNotUnrecoverable(
  db: Db,
  env: { ADMIN_EMAILS?: string },
  m: Member,
  u: Pick<UserRow, 'passwordHash' | 'email' | 'instanceRole'>,
) {
  if ((await unrecoverableMembers(db, env, [{ m, u }])).has(m.uuid)) {
    throw new ApiError(400, 'This member cannot be recovered.')
  }
}

type OrgRow = typeof schema.organizations.$inferSelect
type UserRow = typeof schema.users.$inferSelect

export function assertOrgKeys(org: OrgRow): asserts org is OrgRow & { privateKey: string } {
  if (!org.publicKey || !org.privateKey) {
    throw new ApiError(400, 'Organization does not have encryption keys.')
  }
}

/** `organizationUserResetPasswordDetails`: what the admin client needs to rewrap the user key. */
export const recoveryDetailsJson = (
  m: Member & { resetPasswordKey: string },
  u: UserRow,
  org: OrgRow & { privateKey: string },
) => ({
  object: 'organizationUserResetPasswordDetails',
  organizationUserId: m.uuid,
  kdf: u.kdfType,
  kdfIterations: u.kdfIterations,
  kdfMemory: u.kdfMemory,
  kdfParallelism: u.kdfParallelism,
  masterPasswordSalt: u.email,
  resetPasswordKey: m.resetPasswordKey,
  // The organisation private key, still encrypted with the organisation symmetric key.
  encryptedPrivateKey: org.privateKey,
})

/** Members of `orgUuid` enrolled in account recovery, joined to their accounts. */
export async function enrolledMembers(db: Db, orgUuid: string, ids: string[]) {
  const unique = [...new Set(ids)]
  if (unique.length === 0) return []
  const out: { m: Member; u: UserRow }[] = []
  for (const part of chunk(unique)) {
    out.push(
      ...(await db
        .select({ m: schema.usersOrganizations, u: schema.users })
        .from(schema.usersOrganizations)
        .innerJoin(schema.users, eq(schema.users.uuid, schema.usersOrganizations.userUuid))
        .where(
          and(
            eq(schema.usersOrganizations.organizationUuid, orgUuid),
            inArray(schema.usersOrganizations.uuid, part),
            isNotNull(schema.usersOrganizations.resetPasswordKey),
          ),
        )),
    )
  }
  return out
}

/** True when the account has a master password (TDE accounts created by SSO may not). */
export { hasMasterPassword } from '../sso/decryption'
