import { and, eq } from 'drizzle-orm'
import type { Db } from '../db'
import { createDb, schema } from '../db'
import { emailVerifiedFor } from '../emailless'
import type { AccessTokenClaims, Bindings, User } from '../env'
import { ApiError } from '../errors'
import { isStandInUser } from '../federation/standin'
import { masterPasswordPolicyFor } from '../orgs/policies'
import { decryptionOptions, hasMasterPassword } from '../sso/decryption'
import { signAccessJwt } from './access-keys'
import { randomB64u, sha256B64u } from './crypto'
import { issuerFor } from './middleware'
import type { prfOptionJson } from './passkeys'

export const ACCESS_TOKEN_TTL_SECONDS = 3600
/** Refresh tokens expire this long after the device last logged in or refreshed. */
export const REFRESH_TOKEN_TTL_MS = 30 * 24 * 3600 * 1000
/** Grace period during which the previous refresh token is still accepted once after rotation. */
export const REFRESH_TOKEN_GRACE_MS = 60 * 1000

export interface DeviceInput {
  identifier: string
  name: string
  type: number
}

/**
 * Creates or updates the device row for (user, identifier) and issues a fresh refresh
 * token secret. Returns the opaque refresh token the client stores.
 */
export async function registerDevice(
  db: Db,
  user: Pick<User, 'uuid' | 'securityStamp'>,
  d: DeviceInput,
): Promise<string> {
  const userUuid = user.uuid
  const now = Date.now()
  const uuid = crypto.randomUUID()
  const secret = randomB64u(32)
  await db
    .insert(schema.devices)
    .values({
      uuid,
      identifier: d.identifier,
      userUuid,
      name: d.name,
      type: d.type,
      refreshToken: await sha256B64u(secret),
      // The stamp the caller authenticated against, so a revocation that lands in between wins.
      refreshStamp: user.securityStamp,
      createdAt: now,
      updatedAt: now,
    })
    .onConflictDoUpdate({
      target: [schema.devices.userUuid, schema.devices.identifier],
      set: {
        name: d.name,
        type: d.type,
        refreshToken: await sha256B64u(secret),
        refreshStamp: user.securityStamp,
        updatedAt: now,
      },
    })
  const [row] = await db
    .select({ uuid: schema.devices.uuid })
    .from(schema.devices)
    .where(and(eq(schema.devices.userUuid, userUuid), eq(schema.devices.identifier, d.identifier)))
    .limit(1)
  return `${row?.uuid ?? uuid}.${secret}`
}

export async function signAccessToken(
  env: Bindings,
  user: User,
  deviceIdentifier: string,
  scope: string[],
  clientId?: string,
): Promise<string> {
  const now = Math.floor(Date.now() / 1000)
  const claims: AccessTokenClaims = {
    nbf: now,
    exp: now + ACCESS_TOKEN_TTL_SECONDS,
    iss: issuerFor(env.DOMAIN),
    sub: user.uuid,
    email: user.email,
    name: user.name,
    premium: true,
    email_verified: emailVerifiedFor(env, user),
    sstamp: user.securityStamp,
    device: deviceIdentifier,
    scope,
    amr: ['Application'],
    ...(clientId ? { client_id: clientId } : {}),
  }
  return signAccessJwt(env, claims)
}

/**
 * Master password unlock data: KDF settings, salt and the wrapped user key (token and sync).
 * Null for accounts without a master password (SSO with trusted devices or key connector).
 */
export function masterPasswordUnlockJson(user: User) {
  if (!hasMasterPassword(user) || !user.akey) return null
  return {
    kdf: {
      kdfType: user.kdfType,
      iterations: user.kdfIterations,
      memory: user.kdfMemory,
      parallelism: user.kdfParallelism,
    },
    masterKeyEncryptedUserKey: user.akey,
    salt: user.email,
  }
}

/** The V2 parts of the account keys, as stored in `users.accountKeysV2`. */
export interface AccountKeysV2 {
  signedPublicKey: string | null
  signatureKeyPair: {
    signatureAlgorithm: string | null
    wrappedSigningKey: string | null
    verifyingKey: string | null
  } | null
  securityState: { securityState: string | null; securityVersion: number } | null
}

/** The encryption type of an encrypted string (`2.iv|data|mac`, `7.base64`), or null when it has none. */
export function encryptionType(value: string | null | undefined): number | null {
  const m = /^(\d+)\./.exec(value ?? '')
  return m ? Number(m[1]) : null
}

/** Whether the account holds V2 keys: stored V2 parts or a private key wrapped for a V2 user key. */
export function hasV2KeyShape(user: Pick<User, 'accountKeysV2' | 'privateKey'>): boolean {
  const v2 = storedV2(user)
  return (
    Boolean(v2.signatureKeyPair || v2.signedPublicKey || v2.securityState) ||
    encryptionType(user.privateKey) === 7
  )
}

/** The V1 to V2 upgrade token kept on the user, parsed; null when there is none. */
export function userUpgradeToken(user: Pick<User, 'v2UpgradeToken'>) {
  if (!user.v2UpgradeToken) return null
  try {
    return JSON.parse(user.v2UpgradeToken) as { wrappedUserKey1: string; wrappedUserKey2: string }
  } catch {
    return null
  }
}

/** The stored V2 parts of the account keys; empty for a V1 account. */
export function storedV2(user: Pick<User, 'accountKeysV2'>): Partial<AccountKeysV2> {
  if (!user.accountKeysV2) return {}
  try {
    return JSON.parse(user.accountKeysV2) as Partial<AccountKeysV2>
  } catch {
    return {}
  }
}

/** Account keys, with the signature key pair and security state of a V2 account; null without a key pair. */
export function accountKeysJson(user: User) {
  if (!user.privateKey || !user.publicKey) return null
  const v2 = storedV2(user)
  return {
    publicKeyEncryptionKeyPair: {
      wrappedPrivateKey: user.privateKey,
      publicKey: user.publicKey,
      signedPublicKey: v2.signedPublicKey ?? null,
    },
    signatureKeyPair: v2.signatureKeyPair ?? null,
    securityState: v2.securityState ?? null,
  }
}

/** Token endpoint success body, in the shape the official clients read. */
export async function tokenResponse(
  env: Bindings,
  user: User,
  opts: {
    deviceIdentifier: string
    scope: string[]
    refreshToken?: string
    clientId?: string
    /** Passkey login: the PRF keyset of the credential used, so the client can unlock. */
    webAuthnPrf?: ReturnType<typeof prfOptionJson>
    /** SSO login: the organisation whose identity provider authenticated the user (TASKS #280). */
    ssoOrgUuid?: string
  },
) {
  // No grant (password, refresh, SSO, passkey, device approval, API key) signs in a stand-in
  // account of a federated member (TASKS #303).
  if (isStandInUser(user)) {
    throw new ApiError(
      400,
      'This account belongs to another server (federated) and cannot sign in here.',
    )
  }
  const mp = hasMasterPassword(user)
  const extraOptions = await decryptionOptions(createDb(env.DB), user, {
    env,
    deviceIdentifier: opts.deviceIdentifier,
    ...(opts.ssoOrgUuid ? { ssoOrgUuid: opts.ssoOrgUuid } : {}),
  })
  return {
    access_token: await signAccessToken(
      env,
      user,
      opts.deviceIdentifier,
      opts.scope,
      opts.clientId,
    ),
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    token_type: 'Bearer',
    ...(opts.refreshToken ? { refresh_token: opts.refreshToken } : {}),
    scope: opts.scope.join(' '),
    Key: user.akey || null,
    PrivateKey: user.privateKey,
    AccountKeys: accountKeysJson(user),
    Kdf: user.kdfType,
    KdfIterations: user.kdfIterations,
    KdfMemory: user.kdfMemory,
    KdfParallelism: user.kdfParallelism,
    ResetMasterPassword: false,
    ForcePasswordReset: user.forcePasswordReset,
    MasterPasswordPolicy: await masterPasswordPolicyJson(env, user.uuid),
    ...(user.usesKeyConnector ? { ApiUseKeyConnector: true } : {}),
    UserDecryptionOptions: {
      HasMasterPassword: mp,
      ...(mp ? { MasterPasswordUnlock: masterPasswordUnlockJson(user) } : {}),
      ...(opts.webAuthnPrf ? { WebAuthnPrfOption: opts.webAuthnPrf } : {}),
      ...extraOptions,
      Object: 'userDecryptionOptions',
    },
    UnofficialServer: true,
    Object: 'token',
  }
}

/**
 * Statements that revoke every session of a user: they rotate the security stamp, blank the
 * refresh tokens and remembered two-step devices, and delete the login-with-device requests
 * (an approved one would otherwise mint a fresh session). Include them in the same `runBatch`
 * as the credential change they accompany.
 */
export function stampRotationStatements(db: Db, userUuid: string) {
  return [
    db
      .update(schema.users)
      .set({ securityStamp: crypto.randomUUID(), updatedAt: Date.now() })
      .where(eq(schema.users.uuid, userUuid)),
    db
      .update(schema.devices)
      .set({ refreshToken: '', twofactorRemember: null })
      .where(eq(schema.devices.userUuid, userUuid)),
    db.delete(schema.authRequests).where(eq(schema.authRequests.userUuid, userUuid)),
  ]
}

/** Requirements merged across the user's organisations, in the identity service's casing. */
async function masterPasswordPolicyJson(env: Bindings, userUuid: string) {
  const p = await masterPasswordPolicyFor(createDb(env.DB), userUuid)
  if (!p) return { Object: 'masterPasswordPolicy' }
  return {
    MinComplexity: p.minComplexity,
    MinLength: p.minLength,
    RequireUpper: p.requireUpper,
    RequireLower: p.requireLower,
    RequireNumbers: p.requireNumbers,
    RequireSpecial: p.requireSpecial,
    EnforceOnLogin: p.enforceOnLogin,
    Object: 'masterPasswordPolicy',
  }
}
