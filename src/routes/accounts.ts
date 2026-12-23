import { and, eq, inArray, isNotNull, isNull, ne, notInArray, or, sql } from 'drizzle-orm'
import { Hono } from 'hono'
import { z } from 'zod'
import { isAdminEmail } from '../admin/security'
import {
  accountKeysRequest,
  publicKeyPair,
  securityState,
  signatureKeyPair,
  v2KeysOf,
} from '../auth/account-keys'
import { authenticationData, checkNested, toKdfParams, unlockData } from '../auth/credentials'
import { randomB64u } from '../auth/crypto'
import { sendEmailChangeNotices } from '../auth/email-change'
import { requireAuth } from '../auth/middleware'
import { consumeOtp, issueOtp, MAX_ATTEMPTS } from '../auth/otp'
import { hashMasterPassword, verifyMasterPassword } from '../auth/passwords'
import {
  type AccountKeysV2,
  accountKeysJson,
  encryptionType,
  hasV2KeyShape,
  stampRotationStatements,
  storedV2,
} from '../auth/session'
import { verifyIdentity } from '../auth/twofactor'
import { sealUserSecret, viewUserSecret } from '../auth/user-secrets'
import { findUserByEmail, normalizeEmail } from '../auth/users'
import { createDb, type Db, runBatch, schema } from '../db'
import { createEmailTransport, genericEmail } from '../email'
import { later } from '../email/send'
import { emailVerifiedFor, mailConfigured } from '../emailless'
import type { Env, User } from '../env'
import { ApiError } from '../errors'
import { federatedProfileOrgs } from '../federation/replica'
import { MAX_CIPHER_NOTES, MAX_ENC_NAME, MAX_IMPORT_BODY } from '../limits'
import { LogOutReason, pushLogOut } from '../notifications/publish'
import { relayDeleteDevice } from '../notifications/relay'
import { EventType, Role, Status } from '../orgs/constants'
import { assertNotClaimed } from '../orgs/domains'
import { userEventStatements } from '../orgs/events'
import { assertNotSoleOwner } from '../orgs/members'
import { profileOrganizations } from '../orgs/views'
import { overLimit } from '../ratelimit'
import { hasMasterPassword } from '../sso/decryption'
import { type KdfParams, kdfProblem, parseBody, type StoredKdf, sameKdf } from '../validation'
import { userAttachmentKeys } from '../vault/attachments'
import { deleteBlobs } from '../vault/blobs'
import { fieldsSchema, opaque, packPayload } from '../vault/ciphers'
import { userSendKeys } from '../vault/sends'
import { EmergencyStatus } from './emergency-access'

export const accounts = new Hono<Env>()

type Ctx = import('hono').Context<Env>

const EMAIL_TOKEN_TTL_MS = 10 * 60 * 1000

// Same answer as for an address that is taken, so the ADMIN_EMAILS list cannot be probed.
const adminAddressWithoutMail = () => new ApiError(400, 'Email is already in use.')

/** An address with a pending invitation belongs to the invited person, not to whoever types it. */
async function hasPendingInvitation(db: Db, email: string): Promise<boolean> {
  const [row] = await db
    .select({ id: schema.invitations.uuid })
    .from(schema.invitations)
    .where(sql`lower(${schema.invitations.email}) = ${email}`)
    .limit(1)
  return row !== undefined
}

export async function profileJson(c: Ctx, user: User) {
  const [tf] = await createDb(c.env.DB)
    .select({ uuid: schema.twofactor.uuid })
    .from(schema.twofactor)
    .where(and(eq(schema.twofactor.userUuid, user.uuid), eq(schema.twofactor.enabled, true)))
    .limit(1)
  return {
    id: user.uuid,
    name: user.name,
    email: user.email,
    emailVerified: emailVerifiedFor(c.env, user),
    premium: true,
    premiumFromOrganization: false,
    masterPasswordHint: user.passwordHint,
    culture: 'en-US',
    twoFactorEnabled: tf !== undefined,
    key: user.akey || null,
    privateKey: user.privateKey,
    accountKeys: accountKeysJson(user),
    securityStamp: user.securityStamp,
    forcePasswordReset: user.forcePasswordReset,
    usesKeyConnector: user.usesKeyConnector,
    verifyDevices: user.verifyDevices,
    avatarColor: user.avatarColor,
    creationDate: new Date(user.createdAt).toISOString(),
    organizations: [
      ...(await profileOrganizations(createDb(c.env.DB), user.uuid)),
      ...(await federatedProfileOrgs(c.env, user.uuid)),
    ],
    providers: [],
    providerOrganizations: [],
    object: 'profile',
  }
}

async function reloadUser(c: Ctx, uuid: string): Promise<User> {
  const [u] = await createDb(c.env.DB)
    .select()
    .from(schema.users)
    .where(eq(schema.users.uuid, uuid))
    .limit(1)
  if (!u) throw new ApiError(404, 'User not found.')
  return u
}

async function requirePassword(user: User, masterPasswordHash: string) {
  if (!(await verifyMasterPassword(user, masterPasswordHash))) {
    throw new ApiError(400, 'Invalid password.', { masterPasswordHash: ['Invalid password.'] })
  }
}

const passwordOnly = z.object({ masterPasswordHash: z.string().min(1) })

accounts.get('/api/accounts/profile', requireAuth, async (c) =>
  c.json(await profileJson(c, c.var.user)),
)

const profileSchema = z.object({
  name: z.string().max(50).nullish(),
  masterPasswordHint: z.string().max(50).nullish(),
  culture: z.string().nullish(),
})
const updateProfile = async (c: Ctx) => {
  const body = await parseBody(c, profileSchema)
  const user = c.var.user
  await createDb(c.env.DB)
    .update(schema.users)
    .set({
      name: body.name ?? user.name,
      passwordHint:
        body.masterPasswordHint === undefined ? user.passwordHint : body.masterPasswordHint,
      updatedAt: Date.now(),
    })
    .where(eq(schema.users.uuid, user.uuid))
  return c.json(await profileJson(c, await reloadUser(c, user.uuid)))
}
accounts.put('/api/accounts/profile', requireAuth, updateProfile)
accounts.post('/api/accounts/profile', requireAuth, updateProfile)

// The avatar colour is a display preference only (a CSS hex colour, or null for the default).
const avatarSchema = z.object({
  avatarColor: z
    .string()
    .regex(/^#[0-9a-fA-F]{6}$/)
    .nullish(),
})
const updateAvatar = async (c: Ctx) => {
  const { avatarColor } = await parseBody(c, avatarSchema)
  await createDb(c.env.DB)
    .update(schema.users)
    .set({ avatarColor: avatarColor ?? null, updatedAt: Date.now() })
    .where(eq(schema.users.uuid, c.var.user.uuid))
  return c.json(await profileJson(c, await reloadUser(c, c.var.user.uuid)))
}
accounts.put('/api/accounts/avatar', requireAuth, updateAvatar)
accounts.post('/api/accounts/avatar', requireAuth, updateAvatar)

accounts.get('/api/accounts/keys', requireAuth, (c) => {
  const user = c.var.user
  return c.json({
    key: user.akey,
    publicKey: user.publicKey,
    privateKey: user.privateKey,
    accountKeys: accountKeysJson(user),
    object: 'keys',
  })
})

accounts.get('/api/accounts/organizations', requireAuth, async (c) =>
  c.json({
    data: await profileOrganizations(createDb(c.env.DB), c.var.user.uuid),
    object: 'list',
    continuationToken: null,
  }),
)

// Vault writes bump `users.updatedAt` (TASKS #43), so it is the account revision date.
accounts.get('/api/accounts/revision-date', requireAuth, (c) => c.json(c.var.user.updatedAt))

// The SDK (2026.x) reports the identifier of the user key after unlock (`SetUserKeyIdRequestModel`).
// It is returned as `userDecryption.userKeyId` in sync, which stops clients from backfilling it on
// every sync; key rotation clears it because the new user key has a new id.
const userKeyIdSchema = z.object({ userKeyId: z.string().min(1).max(200) })
accounts.post('/api/accounts/key-management/user-key-id', requireAuth, async (c) => {
  const { userKeyId } = await parseBody(c, userKeyIdSchema)
  const db = createDb(c.env.DB)
  await runBatch(db, [
    db.update(schema.users).set({ userKeyId }).where(eq(schema.users.uuid, c.var.user.uuid)),
  ])
  return c.body(null, 200)
})

accounts.post('/api/accounts/verify-password', requireAuth, async (c) => {
  const { masterPasswordHash } = await parseBody(c, passwordOnly)
  await requirePassword(c.var.user, masterPasswordHash)
  return c.body(null, 200)
})

// Password and KDF changes accept the legacy flat body (newMasterPasswordHash, key) and the
// nested body of clients 2026.9 (authenticationData, unlockData).
const credentialChange = z.object({
  masterPasswordHash: z.string().min(1),
  masterPasswordHint: z.string().max(50).nullish(),
  newMasterPasswordHash: z.string().min(1).nullish(),
  key: z.string().min(1).nullish(),
  kdf: z.number().int().nullish(),
  kdfIterations: z.number().int().nullish(),
  kdfMemory: z.number().int().nullish(),
  kdfParallelism: z.number().int().nullish(),
  authenticationData: authenticationData.nullish(),
  unlockData: unlockData.nullish(),
})

interface CredentialChange {
  newHash: string
  key: string
  /** Present when the request carries KDF settings. */
  kdf: KdfParams | null
}

function resolveChange(
  body: z.infer<typeof credentialChange>,
  email: string,
  opts?: { allowLegacy?: boolean; storedKdf?: StoredKdf },
): CredentialChange {
  if (body.authenticationData && body.unlockData) {
    const kdf = checkNested(body.authenticationData, body.unlockData, email, opts)
    return {
      newHash: body.authenticationData.masterPasswordAuthenticationHash,
      key: body.unlockData.masterKeyWrappedUserKey,
      kdf,
    }
  }
  if (!body.newMasterPasswordHash || !body.key) {
    throw new ApiError(400, 'The request is invalid.', {
      newMasterPasswordHash: ['newMasterPasswordHash and key are required'],
    })
  }
  const kdf =
    body.kdf != null && body.kdfIterations != null
      ? {
          kdf: body.kdf,
          kdfIterations: body.kdfIterations,
          kdfMemory: body.kdfMemory,
          kdfParallelism: body.kdfParallelism,
        }
      : null
  return { newHash: body.newMasterPasswordHash, key: body.key, kdf }
}

const kdfColumns = (k: KdfParams) => ({
  kdfType: k.kdf,
  kdfIterations: k.kdfIterations,
  kdfMemory: k.kdf === 1 ? (k.kdfMemory ?? null) : null,
  kdfParallelism: k.kdf === 1 ? (k.kdfParallelism ?? null) : null,
})

accounts.post('/api/accounts/password', requireAuth, async (c) => {
  const body = await parseBody(c, credentialChange)
  const user = c.var.user
  const change = resolveChange(body, user.email, { storedKdf: user })
  // A password change must not alter the KDF (the client would derive the wrong hash).
  if (change.kdf && !sameKdf(change.kdf, user)) {
    throw new ApiError(400, 'KDF settings cannot change here; use the KDF change.')
  }
  await requirePassword(user, body.masterPasswordHash)
  const db = createDb(c.env.DB)
  await runBatch(db, [
    db
      .update(schema.users)
      .set({
        ...(await hashMasterPassword(change.newHash)),
        akey: change.key,
        passwordHint: body.masterPasswordHint ?? null,
        forcePasswordReset: false,
      })
      .where(eq(schema.users.uuid, user.uuid)),
    ...(await userEventStatements(db, c, user.uuid, EventType.UserChangedPassword)),
    ...stampRotationStatements(db, user.uuid),
  ])
  c.executionCtx.waitUntil(pushLogOut(c.env, user.uuid, c.var.auth.deviceIdentifier))
  return c.body(null, 200)
})

// After an account recovery the user must replace the temporary password the administrator set
// (TASKS #240). No current password is asked: the client proved it can decrypt the vault with it.
const tempPasswordSchema = z.object({
  newMasterPasswordHash: z.string().min(1).nullish(),
  key: z.string().min(1).nullish(),
  masterPasswordHint: z.string().max(50).nullish(),
  authenticationData: authenticationData.nullish(),
  unlockData: unlockData.nullish(),
})
accounts.put('/api/accounts/update-temp-password', requireAuth, async (c) => {
  const body = await parseBody(c, tempPasswordSchema)
  const user = c.var.user
  if (!user.forcePasswordReset) {
    throw new ApiError(400, 'User does not have a temporary password to update.')
  }
  const change = resolveChange({ masterPasswordHash: '', ...body }, user.email, { storedKdf: user })
  if (change.kdf) {
    const problem = kdfProblem(change.kdf, { storedKdf: user })
    if (problem) throw new ApiError(400, problem)
  }
  // The temporary password is known to the administrator, so it cannot be kept.
  if (await verifyMasterPassword(user, change.newHash)) {
    throw new ApiError(400, 'Choose a master password different from the temporary one.')
  }
  const db = createDb(c.env.DB)
  await runBatch(db, [
    db
      .update(schema.users)
      .set({
        ...(await hashMasterPassword(change.newHash)),
        akey: change.key,
        passwordHint: body.masterPasswordHint || null,
        forcePasswordReset: false,
        ...(change.kdf ? kdfColumns(change.kdf) : {}),
      })
      .where(eq(schema.users.uuid, user.uuid)),
    ...(await userEventStatements(db, c, user.uuid, EventType.UserUpdatedTempPassword)),
    ...stampRotationStatements(db, user.uuid),
  ])
  c.executionCtx.waitUntil(pushLogOut(c.env, user.uuid, c.var.auth.deviceIdentifier))
  return c.body(null, 200)
})

accounts.post('/api/accounts/kdf', requireAuth, async (c) => {
  const body = await parseBody(c, credentialChange)
  const user = c.var.user
  const change = resolveChange(body, user.email)
  if (!change.kdf) throw new ApiError(400, 'KDF settings are required.')
  const problem = kdfProblem(change.kdf)
  if (problem) throw new ApiError(400, problem)
  await requirePassword(user, body.masterPasswordHash)
  const db = createDb(c.env.DB)
  await runBatch(db, [
    db
      .update(schema.users)
      .set({
        ...(await hashMasterPassword(change.newHash)),
        akey: change.key,
        ...kdfColumns(change.kdf),
        forcePasswordReset: false,
      })
      .where(eq(schema.users.uuid, user.uuid)),
    ...stampRotationStatements(db, user.uuid),
  ])
  c.executionCtx.waitUntil(pushLogOut(c.env, user.uuid, c.var.auth.deviceIdentifier))
  return c.body(null, 200)
})

accounts.post('/api/accounts/security-stamp', requireAuth, async (c) => {
  const { masterPasswordHash } = await parseBody(c, passwordOnly)
  const user = c.var.user
  await requirePassword(user, masterPasswordHash)
  const db = createDb(c.env.DB)
  await runBatch(db, stampRotationStatements(db, user.uuid))
  c.executionCtx.waitUntil(pushLogOut(c.env, user.uuid, c.var.auth.deviceIdentifier))
  return c.body(null, 200)
})

const keysSchema = z.object({
  publicKey: z.string().min(1),
  encryptedPrivateKey: z.string().min(1),
})
accounts.post('/api/accounts/keys', requireAuth, async (c) => {
  const body = await parseBody(c, keysSchema)
  const user = c.var.user
  // Keys may be set once (accounts registered without them); replacing needs key rotation.
  if (user.privateKey || user.publicKey) throw new ApiError(400, 'Account keys are already set.')
  await createDb(c.env.DB)
    .update(schema.users)
    .set({ publicKey: body.publicKey, privateKey: body.encryptedPrivateKey, updatedAt: Date.now() })
    .where(eq(schema.users.uuid, user.uuid))
  return c.json({ publicKey: body.publicKey, privateKey: body.encryptedPrivateKey, object: 'keys' })
})

const apiKeyHandler = (rotate: boolean) => async (c: Ctx) => {
  const { masterPasswordHash } = await parseBody(c, passwordOnly)
  const user = c.var.user
  await requirePassword(user, masterPasswordHash)
  const generate = () => randomB64u(24).replace(/[-_]/g, 'x')
  let apiKey: string
  if (rotate) {
    // Rotation is the one deliberate overwrite.
    apiKey = generate()
    await createDb(c.env.DB)
      .update(schema.users)
      .set({
        apiKey: await sealUserSecret(c.env, user.uuid, 'api-key', apiKey),
        updatedAt: Date.now(),
      })
      .where(eq(schema.users.uuid, user.uuid))
  } else {
    apiKey = await viewUserSecret(c.env, user.uuid, 'api-key', user.apiKey, generate)
  }
  return c.json({ apiKey, revisionDate: new Date().toISOString(), object: 'apiKey' })
}
accounts.post('/api/accounts/api-key', requireAuth, apiKeyHandler(false))
accounts.post('/api/accounts/rotate-api-key', requireAuth, apiKeyHandler(true))

// Email change: the code is stored and emailed to the new address when a transport is bound.
const emailTokenSchema = z.object({
  newEmail: z.string().email(),
  masterPasswordHash: z.string().min(1),
})
accounts.post('/api/accounts/email-token', requireAuth, async (c) => {
  const body = await parseBody(c, emailTokenSchema)
  const user = c.var.user
  await requirePassword(user, body.masterPasswordHash)
  const db = createDb(c.env.DB)
  await assertNotClaimed(
    db,
    user,
    'Your account is claimed by an organization; its email address cannot be changed.',
  )
  const newEmail = normalizeEmail(body.newEmail)
  if (await findUserByEmail(db, newEmail)) throw new ApiError(400, 'Email is already in use.')
  const mailOn = mailConfigured(c.env)
  // Without mail an invited address cannot be proven by whoever types it, so it stays the invitee's.
  if (!mailOn && (await hasPendingInvitation(db, newEmail))) {
    throw new ApiError(400, 'Email is already in use.')
  }
  // Without mail the new address cannot be proven, so it must not be one that grants admin rights.
  if (!mailOn && isAdminEmail(c.env.ADMIN_EMAILS, newEmail)) throw adminAddressWithoutMail()
  // With mail the code lives hashed in the shared OTP columns (single use, capped attempts).
  const code = mailOn ? await issueOtp(db, user.uuid, 'email-change', newEmail) : null
  if (mailOn && !code) throw new ApiError(429, 'Too many requests. Try again later.')
  await db
    .update(schema.users)
    .set({
      emailNew: newEmail,
      // No code is stored here; without mail the master password given here and again on the change is the proof.
      emailNewToken: null,
      emailNewExpiresAt: Date.now() + EMAIL_TOKEN_TTL_MS,
    })
    .where(eq(schema.users.uuid, user.uuid))
  const transport = createEmailTransport(c.env)
  if (transport.configured) {
    await transport.send({
      to: newEmail,
      ...genericEmail('Your email change code', [
        `Your verification code is ${code}. It expires in 10 minutes.`,
        'If you did not request this change you can ignore this message.',
      ]),
    })
  }
  return c.body(null, 204)
})

const emailSchema = z.object({
  newEmail: z.string().email(),
  masterPasswordHash: z.string().min(1),
  newMasterPasswordHash: z.string().min(1),
  token: z.string().nullish(),
  key: z.string().min(1),
})
accounts.post('/api/accounts/email', requireAuth, async (c) => {
  const body = await parseBody(c, emailSchema)
  const user = c.var.user
  await requirePassword(user, body.masterPasswordHash)
  const newEmail = normalizeEmail(body.newEmail)
  const mailOn = mailConfigured(c.env)
  if (!mailOn && isAdminEmail(c.env.ADMIN_EMAILS, newEmail)) throw adminAddressWithoutMail()
  // With mail the emailed code proves the new address. Without it the pending request made with
  // the master password (checked again above) is required instead; no code exists to be guessed.
  const db = createDb(c.env.DB)
  const pending =
    user.emailNew === newEmail &&
    user.emailNewToken === null &&
    (user.emailNewExpiresAt ?? 0) > Date.now()
  if (!pending) throw new ApiError(400, 'Invalid token.')
  if (mailOn && !(await consumeOtp(db, user.uuid, 'email-change', body.token ?? '', newEmail))) {
    // A spent attempt budget voids the pending change; a fresh request is needed.
    const [cur] = await db
      .select({ n: schema.users.otpAttempts })
      .from(schema.users)
      .where(eq(schema.users.uuid, user.uuid))
    if ((cur?.n ?? 0) >= MAX_ATTEMPTS) {
      await db
        .update(schema.users)
        .set({ emailNew: null, emailNewExpiresAt: null })
        .where(eq(schema.users.uuid, user.uuid))
    }
    throw new ApiError(400, 'Invalid token.')
  }
  if (!mailOn && (await hasPendingInvitation(db, newEmail))) {
    throw new ApiError(400, 'Email is already in use.')
  }
  try {
    await runBatch(db, [
      db
        .update(schema.users)
        .set({
          email: newEmail,
          // Without mail nothing proves the new address: it must not count as verified.
          ...(mailOn ? {} : { verifiedAt: null }),
          // A granted instance role belongs to the old address: a new one needs a fresh grant (TASKS #360).
          instanceRole: 'user',
          ...(await hashMasterPassword(body.newMasterPasswordHash)),
          akey: body.key,
          emailNew: null,
          emailNewToken: null,
          emailNewExpiresAt: null,
        })
        .where(eq(schema.users.uuid, user.uuid)),
      ...stampRotationStatements(db, user.uuid),
    ])
  } catch {
    throw new ApiError(400, 'Email is already in use.')
  }
  later(c, sendEmailChangeNotices(c.env, user.email, newEmail))
  return c.body(null, 200)
})

// Key rotation: replaces the account key, private key and every re-encrypted vault item
// in one batch, so a failure leaves the vault untouched. Validation runs first.
const rotateSchema = z.object({
  masterPasswordHash: z.string().min(1),
  key: z.string().min(1),
  privateKey: z.string().min(1),
  folders: z.array(z.object({ id: z.string(), name: z.string().max(MAX_ENC_NAME) })).default([]),
  ciphers: z
    .array(
      z
        .object({
          id: z.string(),
          name: z.string().max(MAX_ENC_NAME),
          notes: z.string().max(MAX_CIPHER_NOTES).nullish(),
          key: z.string().max(MAX_ENC_NAME).nullish(),
          lastKnownRevisionDate: z.string().nullish(),
          fields: fieldsSchema.optional(),
          passwordHistory: opaque.optional(),
          login: opaque.optional(),
          card: opaque.optional(),
          identity: opaque.optional(),
          secureNote: opaque.optional(),
          sshKey: opaque.optional(),
        })
        .passthrough(),
    )
    .default([]),
  sends: z
    .array(
      z.object({
        id: z.string(),
        key: z.string().max(MAX_ENC_NAME),
        name: z.string().max(MAX_ENC_NAME).nullish(),
      }),
    )
    .default([]),
})

/** The V2 upgrade token of a rotation to a V2 user key: each key wrapped by the other. */
const emergencyUnlock = z.array(
  z.object({ id: z.string().min(1), keyEncrypted: z.string().min(1).max(10_000) }),
)

const upgradeToken = z.object({
  wrappedUserKey1: z.string().min(1).max(10_000),
  wrappedUserKey2: z.string().min(1).max(10_000),
})

type RotationInput = Omit<z.infer<typeof rotateSchema>, 'masterPasswordHash' | 'key'> & {
  /** The master key (or key connector key) wrapped user key; absent for trusted device accounts. */
  key?: string
  publicKey?: string | null
  /** The V2 parts of the new account keys; null for a V1 rotation. */
  v2Keys?: AccountKeysV2 | null
  /** Identifier of the new user key, when the client sent it. */
  newUserKeyId?: string | null
  /** New master password credentials (key-management endpoint rotates them together). */
  credentials?: { hash: string; kdf: KdfParams; hint: string | null }
  /** Re-wrapped passkey keysets (key-management endpoint only). */
  passkeys?: z.infer<typeof passkeyUnlock>
  /** Re-wrapped trusted device keys (TASKS #284); trusted devices left out lose their trust. */
  devices?: z.infer<typeof deviceUnlock>
  /**
   * Account recovery keys re-wrapped with the new user key (key-management endpoint only). A null
   * key leaves the enrolment on the old key and records the V2 upgrade token for an administrator.
   */
  recovery?: { organizationId: string; resetPasswordKey: string | null }[]
  /**
   * Emergency access grants whose key copy is re-wrapped. Every confirmed grant must be named
   * exactly once; the legacy endpoint sends none and is refused while a confirmed grant exists.
   */
  emergency?: z.infer<typeof emergencyUnlock>
  /** Token that lets an administrator re-wrap the recovery keys left on the old key. */
  recoveryUpgradeToken?: z.infer<typeof upgradeToken> | null
}

/**
 * Account recovery enrolments wrap the user key, so a rotation must re-wrap each one (TASKS #240).
 * The key-management endpoint must name every enrolled organisation exactly once. The legacy
 * endpoint carries no recovery data, so enrolments are withdrawn rather than left wrapping a
 * stale key: an administrator reset with a stale key would lock the user out of their vault.
 */
async function recoveryRotation(
  db: ReturnType<typeof createDb>,
  userUuid: string,
  given: RotationInput['recovery'],
  token: RotationInput['recoveryUpgradeToken'],
  /** A V1 to V2 upgrade: the keys cannot be re-wrapped and an administrator finishes the job. */
  upgrade: boolean,
) {
  const uo = schema.usersOrganizations
  const enrolled = await db
    .select({ uuid: uo.uuid, orgUuid: uo.organizationUuid })
    .from(uo)
    .where(and(eq(uo.userUuid, userUuid), isNotNull(uo.resetPasswordKey)))
  const now = Date.now()
  if (given === undefined) {
    return enrolled.map((m) =>
      db
        .update(uo)
        .set({ resetPasswordKey: null, v2UpgradeToken: null, updatedAt: now })
        .where(eq(uo.uuid, m.uuid)),
    )
  }
  const byOrg = new Map(given.map((g) => [g.organizationId, g.resetPasswordKey]))
  if (
    byOrg.size !== given.length ||
    byOrg.size !== enrolled.length ||
    enrolled.some((m) => !byOrg.has(m.orgUuid))
  ) {
    throw new ApiError(400, 'Rotation must include every account recovery enrolment exactly once.')
  }
  if (upgrade) {
    // The organisation public key is not trusted during the upgrade, so no key can be re-wrapped.
    if (given.some((g) => g.resetPasswordKey !== null)) {
      throw new ApiError(
        400,
        'Account recovery keys cannot be rotated during a V1 to V2 upgrade rotation.',
      )
    }
  } else if (given.some((g) => !g.resetPasswordKey)) {
    throw new ApiError(400, 'Account recovery keys cannot be null or empty during rotation.')
  }
  return enrolled.map((m) => {
    const key = byOrg.get(m.orgUuid) ?? null
    return db
      .update(uo)
      .set(
        upgrade
          ? { v2UpgradeToken: JSON.stringify(token), updatedAt: now }
          : { resetPasswordKey: key, v2UpgradeToken: null, updatedAt: now },
      )
      .where(and(eq(uo.uuid, m.uuid), isNotNull(uo.resetPasswordKey)))
  })
}

/**
 * Passkey keysets wrap the user key, so a rotation must re-wrap each one. The client sends the
 * new wrapped user and public keys per credential; a credential with a keyset that is missing
 * from the request cannot unlock the new key and loses its keyset (it stays usable as a login
 * credential and can enable encryption again).
 */
export async function passkeyRotation(
  db: ReturnType<typeof createDb>,
  userUuid: string,
  given: z.infer<typeof passkeyUnlock> | undefined,
) {
  // Callers that do not carry passkey data (the legacy rotation) cannot re-wrap anything, so
  // every keyset is dropped rather than left wrapping the old user key.
  const items = given ?? []
  const table = schema.webauthnCredentials
  const owned = await db.select().from(table).where(eq(table.userUuid, userUuid))
  const byId = new Map(owned.map((r) => [r.uuid, r]))
  const seen = new Set<string>()
  for (const g of items) {
    if (!byId.get(g.id)?.encryptedUserKey || seen.has(g.id)) {
      throw new ApiError(400, 'Rotation names a passkey that has no keyset.')
    }
    seen.add(g.id)
  }
  const now = Date.now()
  const none = {
    encryptedUserKey: null,
    encryptedPublicKey: null,
    encryptedPrivateKey: null,
    updatedAt: now,
  }
  const mine = eq(table.userUuid, userUuid)
  return [
    // Re-wrap, guarded by the row version read above: a concurrent keyset update changes
    // `updated_at`, so this misses it and the next statement removes the old-key wrap.
    ...items.map((g) =>
      db
        .update(table)
        .set({
          encryptedUserKey: g.encryptedUserKey,
          encryptedPublicKey: g.encryptedPublicKey,
          updatedAt: now,
        })
        .where(
          and(
            mine,
            eq(table.uuid, g.id),
            eq(table.updatedAt, (byId.get(g.id) as (typeof owned)[0]).updatedAt),
          ),
        ),
    ),
    ...items.map((g) =>
      db
        .update(table)
        .set(none)
        .where(
          and(
            mine,
            eq(table.uuid, g.id),
            or(isNull(table.encryptedUserKey), ne(table.encryptedUserKey, g.encryptedUserKey)),
          ),
        ),
    ),
    // Everything not re-wrapped, including keysets stored after the read above, is cleared.
    db
      .update(table)
      .set(none)
      .where(
        and(
          mine,
          isNotNull(table.encryptedUserKey),
          ...(items.length
            ? [
                notInArray(
                  table.uuid,
                  items.map((g) => g.id),
                ),
              ]
            : []),
        ),
      ),
  ]
}

/**
 * Re-wraps the key copy of the confirmed emergency access grants. Every grant that holds a key
 * copy must come back exactly once with a key, or the grantee could no longer open the vault.
 */
async function emergencyRotation(
  db: ReturnType<typeof createDb>,
  userUuid: string,
  given: z.infer<typeof emergencyUnlock> | undefined,
) {
  const ea = schema.emergencyAccess
  // A grant that is not confirmed holds no key copy, so there is nothing to re-wrap.
  const owned = await db
    .select({ id: ea.uuid })
    .from(ea)
    .where(and(eq(ea.grantorUuid, userUuid), isNotNull(ea.keyEncrypted)))
  if (owned.length === 0) return []
  const byId = new Map<string, string | null>()
  for (const g of given ?? []) {
    if (byId.has(g.id)) {
      throw new ApiError(400, 'Rotation must include every emergency access grant exactly once.')
    }
    byId.set(g.id, g.keyEncrypted)
  }
  for (const { id } of owned) {
    if (!byId.has(id)) {
      throw new ApiError(
        400,
        'All existing emergency access keys must be included in the rotation.',
      )
    }
    if (!byId.get(id)) {
      throw new ApiError(400, 'Emergency access keys cannot be set to null during rotation.')
    }
  }
  return owned.map(({ id }) =>
    db
      .update(ea)
      .set({ keyEncrypted: byId.get(id) as string, updatedAt: Date.now() })
      .where(and(eq(ea.uuid, id), eq(ea.grantorUuid, userUuid), isNotNull(ea.keyEncrypted))),
  )
}

/**
 * The account keys of a rotation, as the official server checks them: a V2 account sends a full
 * V2 set with the verifying key it already has, a V1 account upgrades with a full V2 set or
 * keeps a private key wrapped with AES-CBC-HMAC, and partial V2 data is refused.
 */
function validateAccountKeys(user: User, body: Pick<RotationInput, 'privateKey' | 'v2Keys'>) {
  const v2 = body.v2Keys ?? null
  const sig = v2?.signatureKeyPair ?? null
  const bad = (message: string): never => {
    throw new ApiError(400, message)
  }
  const requireV2 = () => {
    if (!v2 || !sig) bad('Signature key pair data is required for V2 encryption.')
    if (encryptionType(sig?.wrappedSigningKey) !== 7) {
      bad('The provided signing key data is not wrapped with XChaCha20-Poly1305.')
    }
    if (!sig?.verifyingKey) bad('The signature key pair data does not contain a verifying key.')
    if (encryptionType(body.privateKey) !== 7) {
      bad('The provided account private key is not wrapped with XChaCha20-Poly1305.')
    }
    if (!v2?.signedPublicKey) bad('A signed public key is required for V2 encryption.')
    if (!v2?.securityState?.securityState) bad('A signed security state is required for V2 users.')
  }
  if (hasV2KeyShape(user)) {
    requireV2()
    const current = storedV2(user).signatureKeyPair?.verifyingKey
    if (!current) bad('The account does not have a signature key pair.')
    if (sig?.verifyingKey !== current) {
      bad('The provided verifying key does not match the current verifying key.')
    }
  } else if (sig) {
    requireV2()
  } else {
    if (v2) bad('Partial V2 account keys are not accepted without a signature key pair.')
    if (encryptionType(body.privateKey) !== 2) {
      bad('The provided account private key was not wrapped with AES-256-CBC-HMAC.')
    }
  }
}

const ROTATION_SENTINEL = -1

function isRotationConflict(err: unknown): boolean {
  let cur: unknown = err
  while (cur instanceof Error) {
    if (cur.message.includes('NOT NULL constraint failed: users.email')) return true
    cur = cur.cause
  }
  return false
}

async function applyRotation(c: Ctx, user: User, body: RotationInput) {
  const db = createDb(c.env.DB)

  const [folderRows, cipherRows, sendRows] = await Promise.all([
    db
      .select({ id: schema.folders.uuid, updatedAt: schema.folders.updatedAt })
      .from(schema.folders)
      .where(eq(schema.folders.userUuid, user.uuid)),
    db
      .select({
        id: schema.ciphers.uuid,
        type: schema.ciphers.atype,
        updatedAt: schema.ciphers.updatedAt,
      })
      .from(schema.ciphers)
      .where(eq(schema.ciphers.userUuid, user.uuid)),
    db
      .select({ id: schema.sends.uuid, updatedAt: schema.sends.updatedAt })
      .from(schema.sends)
      .where(eq(schema.sends.userUuid, user.uuid)),
  ])
  const folderUpdatedAt = new Map(folderRows.map((r) => [r.id, r.updatedAt]))
  const cipherUpdatedAt = new Map(cipherRows.map((r) => [r.id, r.updatedAt]))
  const sendUpdatedAt = new Map(sendRows.map((r) => [r.id, r.updatedAt]))
  const storedTypes = new Map(cipherRows.map((r) => [r.id, r.type]))
  const same = (given: { id: string }[], have: Map<string, number>) =>
    given.length === have.size &&
    given.every((g) => have.has(g.id)) &&
    new Set(given.map((g) => g.id)).size === have.size
  if (
    !same(body.folders, folderUpdatedAt) ||
    !same(body.ciphers, cipherUpdatedAt) ||
    !same(body.sends, sendUpdatedAt)
  ) {
    throw new ApiError(400, 'Rotation must include every folder, cipher and send exactly once.')
  }

  // The stored type decides which payload is kept; a mismatching type would drop data.
  if (body.ciphers.some((ci) => ci.type !== undefined && ci.type !== storedTypes.get(ci.id))) {
    throw new ApiError(400, 'Cipher type cannot change during key rotation.')
  }

  for (const ci of body.ciphers) {
    if (!ci.lastKnownRevisionDate) continue
    const known = Date.parse(ci.lastKnownRevisionDate)
    if (Number.isNaN(known)) {
      throw new ApiError(400, 'The request is invalid.', {
        lastKnownRevisionDate: ['Invalid date.'],
      })
    }
    const stored = cipherUpdatedAt.get(ci.id) as number
    if (stored > known) {
      throw new ApiError(409, 'Vault data changed during key rotation. Sync and try again.')
    }
  }

  validateAccountKeys(user, body)
  // A token only fits a V1 user moving to V2; the sessions then stay, and an administrator
  // finishes the account recovery keys. Every other rotation ends all sessions.
  const upgrade = Boolean(body.recoveryUpgradeToken) && !hasV2KeyShape(user)

  const passkeyStatements = await passkeyRotation(db, user.uuid, body.passkeys)
  const deviceStatements = await deviceTrustRotation(db, user.uuid, body.devices ?? [])
  const recoveryStatements = await recoveryRotation(
    db,
    user.uuid,
    body.recovery,
    body.recoveryUpgradeToken,
    upgrade,
  )

  const emergencyStatements = await emergencyRotation(db, user.uuid, body.emergency)

  const now = Date.now()
  // Guard every folder, cipher and send write with the updated_at read above using a negative
  // sentinel timestamp that normal writes never produce. The user update then checks that the
  // user row and every vault item matched; if anything changed concurrently, setting email to
  // NULL trips the NOT NULL constraint and rolls back the entire batch atomically.
  const vaultUnchanged = sql`${schema.users.updatedAt} = ${user.updatedAt}
    and (select count(*) from ${schema.ciphers} where ${schema.ciphers.userUuid} = ${user.uuid}) = ${cipherRows.length}
    and (select count(*) from ${schema.ciphers} where ${schema.ciphers.userUuid} = ${user.uuid} and ${schema.ciphers.updatedAt} = ${ROTATION_SENTINEL}) = ${cipherRows.length}
    and (select count(*) from ${schema.folders} where ${schema.folders.userUuid} = ${user.uuid}) = ${folderRows.length}
    and (select count(*) from ${schema.folders} where ${schema.folders.userUuid} = ${user.uuid} and ${schema.folders.updatedAt} = ${ROTATION_SENTINEL}) = ${folderRows.length}
    and (select count(*) from ${schema.sends} where ${schema.sends.userUuid} = ${user.uuid}) = ${sendRows.length}
    and (select count(*) from ${schema.sends} where ${schema.sends.userUuid} = ${user.uuid} and ${schema.sends.updatedAt} = ${ROTATION_SENTINEL}) = ${sendRows.length}`

  try {
    await runBatch(db, [
      ...emergencyStatements,
      ...passkeyStatements,
      ...deviceStatements,
      ...recoveryStatements,
      ...body.folders.map((f) =>
        db
          .update(schema.folders)
          .set({ name: f.name, updatedAt: ROTATION_SENTINEL })
          .where(
            and(
              eq(schema.folders.uuid, f.id),
              eq(schema.folders.userUuid, user.uuid),
              eq(schema.folders.updatedAt, folderUpdatedAt.get(f.id) as number),
            ),
          ),
      ),
      ...body.ciphers.map((ci) => {
        const data = packPayload(ci, storedTypes.get(ci.id))
        return db
          .update(schema.ciphers)
          .set({
            name: ci.name,
            notes: ci.notes ?? null,
            key: ci.key ?? null,
            fields: ci.fields == null ? null : JSON.stringify(ci.fields),
            passwordHistory: ci.passwordHistory == null ? null : JSON.stringify(ci.passwordHistory),
            data,
            updatedAt: ROTATION_SENTINEL,
          })
          .where(
            and(
              eq(schema.ciphers.uuid, ci.id),
              eq(schema.ciphers.userUuid, user.uuid),
              eq(schema.ciphers.updatedAt, cipherUpdatedAt.get(ci.id) as number),
            ),
          )
      }),
      ...body.sends.map((s) =>
        db
          .update(schema.sends)
          .set({ akey: s.key, ...(s.name ? { name: s.name } : {}), updatedAt: ROTATION_SENTINEL })
          .where(
            and(
              eq(schema.sends.uuid, s.id),
              eq(schema.sends.userUuid, user.uuid),
              eq(schema.sends.updatedAt, sendUpdatedAt.get(s.id) as number),
            ),
          ),
      ),
      db
        .update(schema.users)
        .set({
          email: sql<string>`case when (${vaultUnchanged}) then ${schema.users.email} else null end`,
          ...(body.key === undefined ? {} : { akey: body.key }),
          userKeyId: body.newUserKeyId ?? null,
          privateKey: body.privateKey,
          ...(body.publicKey ? { publicKey: body.publicKey } : {}),
          accountKeysV2: body.v2Keys ? JSON.stringify(body.v2Keys) : null,
          v2UpgradeToken: upgrade ? JSON.stringify(body.recoveryUpgradeToken) : null,
          ...(body.credentials
            ? {
                ...(await hashMasterPassword(body.credentials.hash)),
                ...kdfColumns(body.credentials.kdf),
                passwordHint: body.credentials.hint,
                // A new master password replaces any temporary one set by an account recovery.
                forcePasswordReset: false,
              }
            : {}),
          updatedAt: now,
        })
        .where(eq(schema.users.uuid, user.uuid)),
      ...(folderRows.length > 0
        ? [
            db
              .update(schema.folders)
              .set({ updatedAt: now })
              .where(
                and(
                  eq(schema.folders.userUuid, user.uuid),
                  eq(schema.folders.updatedAt, ROTATION_SENTINEL),
                ),
              ),
          ]
        : []),
      ...(cipherRows.length > 0
        ? [
            db
              .update(schema.ciphers)
              .set({ updatedAt: now })
              .where(
                and(
                  eq(schema.ciphers.userUuid, user.uuid),
                  eq(schema.ciphers.updatedAt, ROTATION_SENTINEL),
                ),
              ),
          ]
        : []),
      ...(sendRows.length > 0
        ? [
            db
              .update(schema.sends)
              .set({ updatedAt: now })
              .where(
                and(
                  eq(schema.sends.userUuid, user.uuid),
                  eq(schema.sends.updatedAt, ROTATION_SENTINEL),
                ),
              ),
          ]
        : []),
      ...(upgrade ? [] : stampRotationStatements(db, user.uuid)),
    ])
  } catch (err) {
    if (isRotationConflict(err)) {
      throw new ApiError(409, 'Vault data changed during key rotation. Sync and try again.')
    }
    throw err
  }
  c.executionCtx.waitUntil(
    pushLogOut(
      c.env,
      user.uuid,
      c.var.auth.deviceIdentifier,
      upgrade ? LogOutReason.KeyRotation : undefined,
    ),
  )
  return c.body(null, 200)
}

accounts.post('/api/accounts/key', requireAuth, async (c) => {
  const { masterPasswordHash, ...rest } = await parseBody(c, rotateSchema, MAX_IMPORT_BODY)
  await requirePassword(c.var.user, masterPasswordHash)
  await applyRotation(c, c.var.user, rest)
  return c.body(null, 200)
})

const deviceUnlock = z.array(
  z.object({
    deviceId: z.string().min(1),
    encryptedPublicKey: z.string().min(1),
    encryptedUserKey: z.string().min(1),
  }),
)

/**
 * Trusted devices hold the user key wrapped for them; after a rotation those wrappings are stale.
 * Devices the client re-wrapped get the new values, every other trusted device is untrusted.
 */
async function deviceTrustRotation(
  db: ReturnType<typeof createDb>,
  userUuid: string,
  given: z.infer<typeof deviceUnlock>,
) {
  const rows = await db
    .select({ uuid: schema.devices.uuid, key: schema.devices.encryptedUserKey })
    .from(schema.devices)
    .where(eq(schema.devices.userUuid, userUuid))
  const byId = new Map(given.map((g) => [g.deviceId, g]))
  return rows
    .filter((r) => r.key !== null)
    .map((r) => {
      const g = byId.get(r.uuid)
      return db
        .update(schema.devices)
        .set(
          g
            ? { encryptedPublicKey: g.encryptedPublicKey, encryptedUserKey: g.encryptedUserKey }
            : { encryptedPublicKey: null, encryptedUserKey: null, encryptedPrivateKey: null },
        )
        .where(eq(schema.devices.uuid, r.uuid))
    })
}

// Rotation as sent by clients 2026.9 (web vault).
const passkeyUnlock = z.array(
  z.object({
    id: z.string(),
    encryptedPublicKey: z.string().min(1),
    encryptedUserKey: z.string().min(1),
  }),
)
/** The new key id must not follow a key id other than the stored one. */
function checkOldUserKeyId(user: User, old: string | null | undefined) {
  if (old && user.userKeyId && old !== user.userKeyId) {
    throw new ApiError(409, 'The user key id does not match the current user key.')
  }
}

const rotateAccountKeys = z.object({
  oldMasterKeyAuthenticationHash: z.string().min(1),
  accountUnlockData: z.object({
    masterPasswordUnlockData: z.object({
      kdfType: z.number().int(),
      kdfIterations: z.number().int(),
      kdfMemory: z.number().int().nullish(),
      kdfParallelism: z.number().int().nullish(),
      email: z.string(),
      masterKeyAuthenticationHash: z.string().min(1),
      masterKeyEncryptedUserKey: z.string().min(1),
      masterPasswordHint: z.string().max(50).nullish(),
    }),
    passkeyUnlockData: passkeyUnlock.default([]),
    deviceKeyUnlockData: deviceUnlock.nullish(),
    emergencyAccessUnlockData: emergencyUnlock.nullish(),
    organizationAccountRecoveryUnlockData: z
      .array(
        z.object({
          organizationId: z.string().min(1),
          resetPasswordKey: z.string().min(1).max(10_000),
        }),
      )
      .nullish()
      .transform((v) => v ?? []),
  }),
  accountKeys: accountKeysRequest,
  accountData: z.object({
    ciphers: rotateSchema.shape.ciphers,
    folders: rotateSchema.shape.folders,
    sends: rotateSchema.shape.sends,
  }),
  oldUserKeyId: z.string().max(200).nullish(),
  newUserKeyId: z.string().max(200).nullish(),
})
accounts.post('/api/accounts/key-management/rotate-user-account-keys', requireAuth, async (c) => {
  const body = await parseBody(c, rotateAccountKeys, MAX_IMPORT_BODY)
  const user = c.var.user
  const m = body.accountUnlockData.masterPasswordUnlockData
  if (m.email.trim().toLowerCase() !== user.email) {
    throw new ApiError(400, 'The salt must match the account email.')
  }
  const kdf = toKdfParams({
    kdfType: m.kdfType,
    iterations: m.kdfIterations,
    memory: m.kdfMemory,
    parallelism: m.kdfParallelism,
  })
  const problem = kdfProblem(kdf, { storedKdf: user })
  if (problem) throw new ApiError(400, problem)
  const pair = body.accountKeys.publicKeyEncryptionKeyPair
  const newPublic = body.accountKeys.accountPublicKey ?? pair?.publicKey
  const newPrivate = body.accountKeys.userKeyEncryptedAccountPrivateKey ?? pair?.wrappedPrivateKey
  if (!newPrivate) throw new ApiError(400, 'The wrapped account private key is required.')
  if (newPublic && user.publicKey && newPublic !== user.publicKey) {
    throw new ApiError(400, 'The account public key cannot change during key rotation.')
  }
  await requirePassword(user, body.oldMasterKeyAuthenticationHash)
  checkOldUserKeyId(user, body.oldUserKeyId)
  await applyRotation(c, user, {
    key: m.masterKeyEncryptedUserKey,
    privateKey: newPrivate,
    publicKey: newPublic,
    v2Keys: v2KeysOf(body.accountKeys),
    newUserKeyId: body.newUserKeyId,
    ...body.accountData,
    passkeys: body.accountUnlockData.passkeyUnlockData,
    devices: body.accountUnlockData.deviceKeyUnlockData ?? [],
    emergency: body.accountUnlockData.emergencyAccessUnlockData ?? [],
    recovery: body.accountUnlockData.organizationAccountRecoveryUnlockData,
    credentials: {
      hash: m.masterKeyAuthenticationHash,
      kdf,
      hint: m.masterPasswordHint === undefined ? user.passwordHint : m.masterPasswordHint,
    },
  })
  return c.body(null, 200)
})

// Key rotation of the 2026.11 clients: the unlock method is explicit, so accounts that unlock with
// a trusted device or the key connector rotate too. The request carries no master password proof
// (a master password account keeps its authentication hash), so, like the other account
// endpoints, it relies on the session; every other session ends when it succeeds.
const kdfRequest = z.object({
  kdfType: z.number().int(),
  iterations: z.number().int(),
  memory: z.number().int().nullish(),
  parallelism: z.number().int().nullish(),
})
const rotateUserKeys = z.object({
  wrappedAccountCryptographicState: z.object({
    publicKeyEncryptionKeyPair: publicKeyPair,
    signatureKeyPair: signatureKeyPair.nullish(),
    securityState: securityState.nullish(),
  }),
  unlockData: z.object({
    organizationAccountRecoveryUnlockData: z
      .array(
        z.object({
          organizationId: z.string().min(1),
          resetPasswordKey: z.string().min(1).max(10_000).nullish(),
        }),
      )
      .nullish()
      .transform((v) => v ?? []),
    passkeyUnlockData: passkeyUnlock.nullish(),
    deviceKeyUnlockData: deviceUnlock.nullish(),
    emergencyAccessUnlockData: emergencyUnlock.nullish(),
    v2UpgradeToken: upgradeToken.nullish(),
  }),
  accountData: z.object({
    ciphers: rotateSchema.shape.ciphers,
    folders: rotateSchema.shape.folders,
    sends: rotateSchema.shape.sends,
  }),
  unlockMethodData: z.object({
    unlockMethod: z.union([z.literal(0), z.literal(1), z.literal(2)]),
    masterPasswordUnlockData: z
      .object({
        kdf: kdfRequest,
        masterKeyWrappedUserKey: z.string().min(1),
        salt: z.string().min(1),
        containedKeyId: z.string().nullish(),
      })
      .nullish(),
    keyConnectorKeyWrappedUserKey: z.string().min(1).nullish(),
  }),
  oldUserKeyId: z.string().max(200).nullish(),
  newUserKeyId: z.string().max(200).nullish(),
})
accounts.post('/api/accounts/key-management/rotate-user-keys', requireAuth, async (c) => {
  const body = await parseBody(c, rotateUserKeys, MAX_IMPORT_BODY)
  const user = c.var.user
  const state = body.wrappedAccountCryptographicState
  const method = body.unlockMethodData
  let key: string | undefined
  if (method.unlockMethod === 1) {
    const m = method.masterPasswordUnlockData
    if (!hasMasterPassword(user) || user.usesKeyConnector) {
      throw new ApiError(400, 'The unlock method does not match the account.')
    }
    if (!m) throw new ApiError(400, 'The master password unlock data is required.')
    if (m.salt.trim().toLowerCase() !== user.email) {
      throw new ApiError(400, 'The salt must match the account email.')
    }
    // The authentication hash stays, so the KDF settings must stay too.
    const kdf = toKdfParams(m.kdf)
    if (
      kdf.kdf !== user.kdfType ||
      kdf.kdfIterations !== user.kdfIterations ||
      (kdf.kdfMemory ?? null) !== (user.kdfMemory ?? null) ||
      (kdf.kdfParallelism ?? null) !== (user.kdfParallelism ?? null)
    ) {
      throw new ApiError(400, 'The KDF settings cannot change during this key rotation.')
    }
    if (m.containedKeyId && m.containedKeyId !== (body.newUserKeyId ?? null)) {
      throw new ApiError(
        400,
        'The key id of the wrapped user key does not match the new user key id.',
      )
    }
    key = m.masterKeyWrappedUserKey
  } else if (method.unlockMethod === 2) {
    if (!user.usesKeyConnector) {
      throw new ApiError(400, 'The unlock method does not match the account.')
    }
    if (!method.keyConnectorKeyWrappedUserKey) {
      throw new ApiError(400, 'The key connector wrapped user key is required.')
    }
    key = method.keyConnectorKeyWrappedUserKey
  } else if (hasMasterPassword(user) || user.usesKeyConnector) {
    throw new ApiError(400, 'The unlock method does not match the account.')
  }
  const pair = state.publicKeyEncryptionKeyPair
  if (user.publicKey && pair.publicKey !== user.publicKey) {
    throw new ApiError(400, 'The account public key cannot change during key rotation.')
  }
  checkOldUserKeyId(user, body.oldUserKeyId)
  await applyRotation(c, user, {
    ...(key === undefined ? {} : { key }),
    privateKey: pair.wrappedPrivateKey,
    publicKey: pair.publicKey,
    v2Keys: v2KeysOf(state),
    newUserKeyId: body.newUserKeyId,
    ...body.accountData,
    passkeys: body.unlockData.passkeyUnlockData ?? [],
    devices: body.unlockData.deviceKeyUnlockData ?? [],
    emergency: body.unlockData.emergencyAccessUnlockData ?? [],
    recovery: body.unlockData.organizationAccountRecoveryUnlockData.map((r) => ({
      organizationId: r.organizationId,
      resetPasswordKey: r.resetPasswordKey ?? null,
    })),
    recoveryUpgradeToken: body.unlockData.v2UpgradeToken,
  })
  return c.body(null, 200)
})

// What a client must re-wrap when it rotates the user key, in one read.
accounts.get('/api/accounts/key-management/key-rotation-data', requireAuth, async (c) => {
  const db = createDb(c.env.DB)
  const userUuid = c.var.user.uuid
  const uo = schema.usersOrganizations
  const ea = schema.emergencyAccess
  const [orgs, grants, devices, passkeys] = await Promise.all([
    db
      .select({
        id: schema.organizations.uuid,
        name: schema.organizations.name,
        publicKey: schema.organizations.publicKey,
      })
      .from(uo)
      .innerJoin(schema.organizations, eq(schema.organizations.uuid, uo.organizationUuid))
      .where(and(eq(uo.userUuid, userUuid), isNotNull(uo.resetPasswordKey))),
    db
      .select({
        id: ea.uuid,
        granteeId: schema.users.uuid,
        granteeName: schema.users.name,
        granteeEmail: schema.users.email,
        publicKey: schema.users.publicKey,
      })
      .from(ea)
      .innerJoin(schema.users, eq(schema.users.uuid, ea.granteeUuid))
      .where(and(eq(ea.grantorUuid, userUuid), isNotNull(ea.keyEncrypted))),
    db
      .select({
        id: schema.devices.uuid,
        encryptedPublicKey: schema.devices.encryptedPublicKey,
        encryptedUserKey: schema.devices.encryptedUserKey,
      })
      .from(schema.devices)
      .where(
        and(eq(schema.devices.userUuid, userUuid), isNotNull(schema.devices.encryptedUserKey)),
      ),
    db
      .select({
        id: schema.webauthnCredentials.uuid,
        encryptedPublicKey: schema.webauthnCredentials.encryptedPublicKey,
        encryptedUserKey: schema.webauthnCredentials.encryptedUserKey,
      })
      .from(schema.webauthnCredentials)
      .where(
        and(
          eq(schema.webauthnCredentials.userUuid, userUuid),
          isNotNull(schema.webauthnCredentials.encryptedUserKey),
        ),
      ),
  ])
  return c.json({
    object: 'keyRotationData',
    organizationPasswordResetKeyData: orgs.map((o) => ({
      object: 'organizationPasswordResetKeyData',
      organizationId: o.id,
      organizationName: o.name,
      organizationPublicKey: o.publicKey,
    })),
    emergencyAccessKeyData: grants.map((g) => ({
      object: 'emergencyAccessKeyData',
      id: g.id,
      granteeId: g.granteeId,
      granteeName: g.granteeName,
      granteeEmail: g.granteeEmail,
      publicKey: g.publicKey,
    })),
    trustedDeviceKeyData: devices.map((d) => ({ object: 'trustedDeviceKeyData', ...d })),
    passkeyKeyData: passkeys.map((p) => ({ object: 'passkeyKeyData', ...p })),
  })
})

// Replaces the key pair of an account, as the official command does for a client that repaired a
// lost or broken pair. Organisation keys and emergency access copies were wrapped with the old
// public key, so every confirmed membership and every grant the user received returns to
// Accepted and the inviter confirms it again.
const regenerateKeys = z.object({
  userPublicKey: z.string().min(1).max(10_000),
  userKeyEncryptedUserPrivateKey: z.string().min(1).max(10_000),
  masterPasswordHash: z.string().nullish(),
  userVerificationToken: z.string().nullish(),
  otp: z.string().nullish(),
  oTP: z.string().nullish(),
})
accounts.post('/api/accounts/key-management/regenerate-keys', requireAuth, async (c) => {
  const body = await parseBody(c, regenerateKeys)
  const user = c.var.user
  if (await overLimit(c, 'two-factor-verify', user.uuid)) {
    throw new ApiError(429, 'Too many requests. Try again later.')
  }
  await verifyIdentity(c.env, user, { ...body, otp: body.otp ?? body.oTP })
  const db = createDb(c.env.DB)
  const now = Date.now()
  const uo = schema.usersOrganizations
  const ea = schema.emergencyAccess
  // Check the sole-owner invariant inside the atomic batch so two co-owners calling concurrently
  // cannot both demote themselves and leave an organisation without a confirmed owner.
  const notSoleOwner = sql`not exists (
    select 1 from users_organizations uo1
    where uo1.user_uuid = ${user.uuid}
      and uo1.atype = ${Role.Owner}
      and uo1.status = ${Status.Confirmed}
      and not exists (
        select 1 from users_organizations uo2
        where uo2.organization_uuid = uo1.organization_uuid
          and uo2.atype = ${Role.Owner}
          and uo2.status = ${Status.Confirmed}
          and uo2.uuid != uo1.uuid
      )
  )`
  try {
    await runBatch(db, [
      db
        .update(schema.users)
        .set({
          email: sql<string>`case when (${notSoleOwner}) then ${schema.users.email} else null end`,
          publicKey: body.userPublicKey,
          privateKey: body.userKeyEncryptedUserPrivateKey,
          updatedAt: now,
        })
        .where(eq(schema.users.uuid, user.uuid)),
      db
        .update(ea)
        .set({ status: EmergencyStatus.Accepted, keyEncrypted: null, updatedAt: now })
        .where(
          and(
            eq(ea.granteeUuid, user.uuid),
            inArray(ea.status, [
              EmergencyStatus.Confirmed,
              EmergencyStatus.RecoveryInitiated,
              EmergencyStatus.RecoveryApproved,
            ]),
          ),
        ),
      db
        .update(uo)
        .set({ status: Status.Accepted, akey: '', updatedAt: now })
        .where(and(eq(uo.userUuid, user.uuid), eq(uo.status, Status.Confirmed))),
    ])
  } catch (err) {
    if (isRotationConflict(err)) {
      throw new ApiError(
        400,
        'You are the only owner of an organization. Transfer ownership or delete the organization first.',
      )
    }
    throw err
  }
  return c.body(null, 200)
})

/** Deletes the account and everything it owns; blobs are removed after the response. */
export async function eraseAccount(c: Ctx, user: User) {
  const db = createDb(c.env.DB)
  await assertNotClaimed(
    db,
    user,
    'Your account is claimed by an organization and cannot be deleted. Contact your administrator.',
  )
  await assertNotSoleOwner(db, user.uuid)
  // Child rows (devices, folders, ciphers, sends, 2FA) cascade from the user row.
  const keys = [
    ...(await userAttachmentKeys(db, user.uuid)),
    ...(await userSendKeys(db, user.uuid)),
  ]
  const mobile = await db
    .select()
    .from(schema.devices)
    .where(and(eq(schema.devices.userUuid, user.uuid), isNotNull(schema.devices.pushToken)))
  await runBatch(db, [db.delete(schema.users).where(eq(schema.users.uuid, user.uuid))])
  // Best effort: stop the relay pushing to phones of a deleted account.
  later(c, Promise.all(mobile.map((d) => relayDeleteDevice(c.env, { ...d, userUuid: user.uuid }))))
  deleteBlobs(c, keys)
}

const deleteAccount = async (c: Ctx) => {
  const { masterPasswordHash } = await parseBody(c, passwordOnly)
  await requirePassword(c.var.user, masterPasswordHash)
  await eraseAccount(c, c.var.user)
  return c.body(null, 200)
}
accounts.delete('/api/accounts', requireAuth, deleteAccount)
accounts.post('/api/accounts/delete', requireAuth, deleteAccount)
