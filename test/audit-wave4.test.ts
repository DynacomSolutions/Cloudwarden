import { SELF } from 'cloudflare:test'
import { env } from 'cloudflare:workers'
import { describe, expect, it } from 'vitest'
import { issueOtp } from '../src/auth/otp'
import { createDb } from '../src/db'
import app from '../src/index'
import { provisionSsoUser } from '../src/sso/flow'
import {
  authed,
  BASE,
  createSession,
  dbWithRace,
  form,
  json,
  login,
  registerUser,
  withEnv,
} from './helpers'
import { bearer, orgApiKey, orgToken } from './org-api-helpers'
import { actor, addMember, createOrg, enableRecoveryPolicy, loginCipher } from './org-helpers'

const PW = 'client-derived-hash'

const textSend = (extra: Record<string, unknown> = {}) => ({
  type: 0,
  name: '2.sendname',
  key: '2.sendkey',
  text: { text: '2.secret', hidden: false },
  deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
  ...extra,
})

const fileSend = (extra: Record<string, unknown> = {}) => ({
  type: 1,
  name: '2.filesend',
  key: '2.sendkey',
  fileLength: 128,
  file: { fileName: '2.file.bin' },
  deletionDate: new Date(Date.now() + 86_400_000).toISOString(),
  ...extra,
})

describe('F-07: regenerate-keys requires re-authentication and blocks sole owners', () => {
  const path = '/api/accounts/key-management/regenerate-keys'

  it('rejects missing or wrong password proof', async () => {
    const user = await actor('f07-noproof@example.com')
    const noProof = await user.call(path, 'POST', {
      userPublicKey: 'new-pub',
      userKeyEncryptedUserPrivateKey: '2.newPriv',
    })
    expect(noProof.status).toBe(400)

    const wrongPw = await user.call(path, 'POST', {
      userPublicKey: 'new-pub',
      userKeyEncryptedUserPrivateKey: '2.newPriv',
      masterPasswordHash: 'wrong-hash',
    })
    expect(wrongPw.status).toBe(400)

    const profile = await user.json('/api/accounts/profile')
    expect(profile.privateKey).toBe('2.pk')
  })

  it('blocks a sole owner even with a valid password and keeps ownership intact', async () => {
    const owner = await actor('f07-sole@example.com')
    const org = await createOrg(owner, 'SoleOrg')

    const res = await owner.call(path, 'POST', {
      userPublicKey: 'new-pub',
      userKeyEncryptedUserPrivateKey: '2.newPriv',
      masterPasswordHash: PW,
    })
    expect(res.status).toBe(400)

    const row = await env.DB.prepare(
      'SELECT status, akey FROM users_organizations WHERE organization_uuid = ?1 AND user_uuid = ?2',
    )
      .bind(org.id, owner.uuid)
      .first<{ status: number; akey: string }>()
    expect(row?.status).toBe(2)
    expect(row?.akey).toBeTruthy()
    expect((await owner.call(`/api/organizations/${org.id}`)).status).toBe(200)
  })

  it('allows a co-owner or non-owner with valid password or verification token', async () => {
    const owner1 = await actor('f07-co1@example.com')
    const owner2 = await actor('f07-co2@example.com')
    const org = await createOrg(owner1, 'CoOrg')
    await addMember(owner1, org.id, owner2, { type: 0 })

    // Obtain a userVerificationToken from two-factor management endpoint.
    const got = await owner2.json('/api/two-factor/get-authenticator', 'POST', {
      masterPasswordHash: PW,
    })
    expect(got.userVerificationToken).toBeTruthy()

    const withToken = await owner2.call(path, 'POST', {
      userPublicKey: 'co2-pub',
      userKeyEncryptedUserPrivateKey: '2.co2Priv',
      userVerificationToken: got.userVerificationToken,
    })
    expect(withToken.status).toBe(200)
    expect((await owner2.json('/api/accounts/profile')).privateKey).toBe('2.co2Priv')
  })

  it('allows a passwordless account to regenerate keys with an emailed verification OTP', async () => {
    const user = await actor('f07-passwordless@example.com')
    // Clear password_hash to simulate a passwordless SSO/trusted-device account.
    await env.DB.prepare("UPDATE users SET password_hash = '' WHERE uuid = ?1")
      .bind(user.uuid)
      .run()

    const otp = await issueOtp(createDb(env.DB), user.uuid, 'user-verification')
    expect(otp).toBeTruthy()

    const badOtp = await user.call(path, 'POST', {
      userPublicKey: 'pl-pub',
      userKeyEncryptedUserPrivateKey: '2.plPriv',
      otp: '000000',
    })
    expect(badOtp.status).toBe(400)

    const ok = await user.call(path, 'POST', {
      userPublicKey: 'pl-pub',
      userKeyEncryptedUserPrivateKey: '2.plPriv',
      otp,
    })
    expect(ok.status).toBe(200)
    expect((await user.json('/api/accounts/profile')).privateKey).toBe('2.plPriv')

    // Reusing the same single-use OTP fails.
    const reuse = await user.call(path, 'POST', {
      userPublicKey: 'pl-pub-2',
      userKeyEncryptedUserPrivateKey: '2.plPriv2',
      otp,
    })
    expect(reuse.status).toBe(400)
  })

  it('prevents two concurrent co-owners from both demoting themselves and leaving zero confirmed owners', async () => {
    const owner1 = await actor('f07-race-co1@example.com')
    const owner2 = await actor('f07-race-co2@example.com')
    const org = await createOrg(owner1, 'RaceCoOrg')
    await addMember(owner1, org.id, owner2, { type: 0 })

    const [r1, r2] = await Promise.all([
      owner1.call(path, 'POST', {
        userPublicKey: 'race-pub-1',
        userKeyEncryptedUserPrivateKey: '2.racePriv1',
        masterPasswordHash: PW,
      }),
      owner2.call(path, 'POST', {
        userPublicKey: 'race-pub-2',
        userKeyEncryptedUserPrivateKey: '2.racePriv2',
        masterPasswordHash: PW,
      }),
    ])
    const statuses = [r1.status, r2.status].sort((a, b) => a - b)
    expect(statuses).toEqual([200, 400])

    const confirmedOwners = await env.DB.prepare(
      'SELECT COUNT(*) AS n FROM users_organizations WHERE organization_uuid = ?1 AND atype = 0 AND status = 2',
    )
      .bind(org.id)
      .first<{ n: number }>()
    expect(confirmedOwners?.n).toBe(1)
  })

  it('rate-limits regenerate-keys via two-factor-verify', async () => {
    const user = await actor('f07-ratelimit@example.com')
    let hit429 = false
    for (let i = 0; i < 25; i++) {
      const res = await user.call(path, 'POST', {
        userPublicKey: 'rl-pub',
        userKeyEncryptedUserPrivateKey: '2.rlPriv',
        masterPasswordHash: 'wrong-hash',
      })
      if (res.status === 429) {
        hit429 = true
        break
      }
      expect(res.status).toBe(400)
    }
    expect(hit429).toBe(true)
  })
})

describe('F-15: default 1 MiB JSON body limit on parseBody', () => {
  it('rejects oversized bodies on unauthenticated and normal JSON routes with 413', async () => {
    const padding = 'a'.repeat(1_100_000)

    const regRes = await json('/identity/accounts/register', {
      email: 'f15-big@example.com',
      name: padding,
      masterPasswordHash: PW,
      key: '2.k',
      kdf: 0,
      kdfIterations: 600_000,
    })
    expect(regRes.status).toBe(413)

    // Chunked body (no Content-Length) must also be rejected with 413.
    const bytes = new TextEncoder().encode(JSON.stringify({ email: `${padding}@example.com` }))
    const stream = new ReadableStream({
      start(ctrl) {
        for (let i = 0; i < bytes.length; i += 65_536) ctrl.enqueue(bytes.slice(i, i + 65_536))
        ctrl.close()
      },
    })
    const chunked = await SELF.fetch(`${BASE}/identity/accounts/prelogin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: stream,
      duplex: 'half',
    } as RequestInit)
    expect(chunked.status).toBe(413)

    const s = await createSession('f15-auth@example.com')
    const profRes = await authed('/api/accounts/profile', s.access_token, 'PUT', { name: padding })
    expect(profRes.status).toBe(413)
  })

  it('keeps higher limits for vault import and key rotation', async () => {
    const s = await createSession('f15-large@example.com')
    // ~1.3 MiB import payload (> 1 MiB default, well below MAX_IMPORT_BODY).
    const ciphers = Array.from({ length: 140 }, (_, i) => ({
      type: 2,
      name: `2.item-${i}`,
      notes: 'n'.repeat(9500),
      secureNote: { type: 0 },
    }))
    const imp = await authed('/api/ciphers/import', s.access_token, 'POST', {
      ciphers,
      folders: [],
      folderRelationships: [],
    })
    expect(imp.status).toBe(200)

    // Key rotation carrying all ~1.3 MiB of ciphers must also succeed.
    const sync = (await (await authed('/api/sync', s.access_token)).json()) as {
      ciphers: { id: string; name: string; notes: string }[]
    }
    expect(sync.ciphers).toHaveLength(140)
    const rotated = await authed('/api/accounts/key', s.access_token, 'POST', {
      masterPasswordHash: PW,
      key: '2.rotatedKey',
      privateKey: '2.rotatedPriv',
      folders: [],
      sends: [],
      ciphers: sync.ciphers.map((c) => ({
        id: c.id,
        name: c.name,
        notes: c.notes,
        secureNote: { type: 0 },
      })),
    })
    expect(rotated.status).toBe(200)
  })

  it('allows >1 MiB bulk share on PUT /api/ciphers/share', async () => {
    const owner = await actor('f15-bulkshare@example.com')
    const org = await createOrg(owner, 'BulkShareOrg')
    const ciphers = Array.from({ length: 140 }, (_, i) => ({
      type: 2,
      name: `2.share-${i}`,
      notes: 's'.repeat(9500),
      secureNote: { type: 0 },
    }))
    const imp = await owner.call('/api/ciphers/import', 'POST', {
      ciphers,
      folders: [],
      folderRelationships: [],
    })
    expect(imp.status).toBe(200)

    const sync = (await owner.json('/api/sync')) as {
      ciphers: { id: string; name: string; notes: string }[]
    }
    expect(sync.ciphers).toHaveLength(140)

    const shared = await owner.call('/api/ciphers/share', 'PUT', {
      ciphers: sync.ciphers.map((c) => ({
        id: c.id,
        type: 2,
        organizationId: org.id,
        name: c.name,
        notes: c.notes,
        secureNote: { type: 0 },
      })),
      collectionIds: [org.defaultCollectionId],
    })
    expect(shared.status).toBe(200)
  })

  it('rejects oversized bodies with 413 on routes bypassing parseBody', async () => {
    const big = 'x'.repeat(1_100_000)

    // Azure Event Grid callbacks (sends & access-intelligence reports).
    const sendAzure = await json('/api/sends/file/validate/azure', [{ data: { pad: big } }])
    expect(sendAzure.status).toBe(413)
    const reportAzure = await json('/api/reports/organizations/file/validate/azure', [
      { data: { pad: big } },
    ])
    expect(reportAzure.status).toBe(413)

    // OAuth token endpoint.
    const tokRes = await form('/identity/connect/token', {
      grant_type: 'password',
      username: 'f15-tok@example.com',
      password: big,
    })
    expect(tokRes.status).toBe(413)

    // SCIM & Public API.
    const owner = await actor('f15-bypass-owner@example.com')
    const org = await createOrg(owner, 'BypassOrg')
    const scimKey = await orgApiKey(owner, org.id, 2)
    await owner.json(`/api/organizations/${org.id}/scim-config`, 'PUT', {
      enabled: true,
      provider: 1,
    })
    const scimRes = await SELF.fetch(`${BASE}/scim/v2/${org.id}/Users`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${scimKey}`,
        'Content-Type': 'application/scim+json',
      },
      body: JSON.stringify({ userName: `${big}@example.com` }),
    })
    expect(scimRes.status).toBe(413)

    const pubSecret = await orgApiKey(owner, org.id, 0)
    const pubTok = await orgToken(org.id, pubSecret)
    expect(pubTok.status).toBe(200)
    const pubRes = await SELF.fetch(`${BASE}/public/groups`, {
      method: 'POST',
      headers: {
        ...bearer(pubTok.body.access_token),
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ name: big, collections: [] }),
    })
    expect(pubRes.status).toBe(413)

    // PAM reason reader.
    const pamRes = await owner.call(`/api/leases/${crypto.randomUUID()}/revoke`, 'POST', {
      reason: big,
    })
    expect(pamRes.status).toBe(413)

    // Admin JSON readers (invitations, web-push, sso-rate-limit).
    const adminEnv = { ADMIN_ENABLED: 'true', ADMIN_EMAILS: owner.email }
    const invRes = await withEnv(adminEnv, '/api/cloudwarden/admin/invitations', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${owner.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ email: `${big}@example.com` }),
    })
    expect(invRes.status).toBe(413)

    const webPushRes = await withEnv(adminEnv, '/api/cloudwarden/admin/web-push', {
      method: 'PUT',
      headers: {
        Authorization: `Bearer ${owner.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ enabled: true, pad: big }),
    })
    expect(webPushRes.status).toBe(413)

    const ssoRlRes = await withEnv(adminEnv, '/api/cloudwarden/admin/sso-rate-limit', {
      method: 'PUT',
      headers: {
        Authorization: `Bearer ${owner.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ limit: 10, pad: big }),
    })
    expect(ssoRlRes.status).toBe(413)
  })
})

describe('F-24: server-side enforcement of DisableSend and SendOptions policies', () => {
  it('enforces DisableSend on create and update while allowing delete and exempting owners', async () => {
    const owner = await actor('f24-ds-owner@example.com')
    const member = await actor('f24-ds-member@example.com')
    const { id } = await createOrg(owner, 'SendPolOrg')
    await addMember(owner, id, member, { type: 2 })

    // Create one Send before the policy is enabled.
    const created = await member.json('/api/sends', 'POST', textSend())
    expect(created.id).toBeTruthy()

    // Enable DisableSend (type 6).
    await owner.json(`/api/organizations/${id}/policies/6`, 'PUT', { enabled: true })

    expect((await member.call('/api/sends', 'POST', textSend())).status).toBe(400)
    expect((await member.call('/api/sends/file/v2', 'POST', fileSend())).status).toBe(400)
    expect((await member.call(`/api/sends/${created.id}`, 'PUT', textSend())).status).toBe(400)
    expect((await member.call(`/api/sends/${created.id}/remove-password`, 'PUT')).status).toBe(400)

    // Listing and deleting existing Sends remain allowed.
    expect((await member.call('/api/sends')).status).toBe(200)
    expect((await member.call(`/api/sends/${created.id}`, 'DELETE')).status).toBe(200)

    // Owners are exempt.
    expect((await owner.call('/api/sends', 'POST', textSend())).status).toBe(200)

    // Disabling the policy restores Send creation for members.
    await owner.json(`/api/organizations/${id}/policies/6`, 'PUT', { enabled: false })
    expect((await member.call('/api/sends', 'POST', textSend())).status).toBe(200)
  })

  it('enforces SendOptions disableHideEmail on create and update', async () => {
    const owner = await actor('f24-so-owner@example.com')
    const member = await actor('f24-so-member@example.com')
    const { id } = await createOrg(owner, 'SendOptOrg')
    await addMember(owner, id, member, { type: 2 })

    await owner.json(`/api/organizations/${id}/policies/7`, 'PUT', {
      enabled: true,
      data: { disableHideEmail: true },
    })

    // Hiding email is rejected for members on text and file Send creation.
    expect((await member.call('/api/sends', 'POST', textSend({ hideEmail: true }))).status).toBe(
      400,
    )
    expect(
      (await member.call('/api/sends/file/v2', 'POST', fileSend({ hideEmail: true }))).status,
    ).toBe(400)

    // Creating without hideEmail succeeds, and updating to hideEmail: true is rejected.
    const visible = await member.json('/api/sends', 'POST', textSend({ hideEmail: false }))
    expect(visible.hideEmail).toBe(false)
    expect(
      (await member.call(`/api/sends/${visible.id}`, 'PUT', textSend({ hideEmail: true }))).status,
    ).toBe(400)
    expect(
      (await member.call(`/api/sends/${visible.id}`, 'PUT', textSend({ hideEmail: false }))).status,
    ).toBe(200)

    // Owners are exempt.
    expect((await owner.call('/api/sends', 'POST', textSend({ hideEmail: true }))).status).toBe(200)

    // When disableHideEmail is false, hiding email is permitted again.
    await owner.json(`/api/organizations/${id}/policies/7`, 'PUT', {
      enabled: true,
      data: { disableHideEmail: false },
    })
    expect((await member.call('/api/sends', 'POST', textSend({ hideEmail: true }))).status).toBe(
      200,
    )
  })
})

describe('F-28: PBKDF2 requires at least 600,000 iterations for new accounts and KDF changes', () => {
  it('rejects weak PBKDF2 iterations on registration and KDF change while allowing legacy login', async () => {
    expect((await registerUser('f28-low@example.com', { kdfIterations: 5000 })).status).toBe(400)
    expect((await registerUser('f28-almost@example.com', { kdfIterations: 599_999 })).status).toBe(
      400,
    )
    expect((await registerUser('f28-ok@example.com', { kdfIterations: 600_000 })).status).toBe(200)

    const s = await createSession('f28-kdf@example.com')
    const weakChange = await authed('/api/accounts/kdf', s.access_token, 'POST', {
      masterPasswordHash: PW,
      newMasterPasswordHash: 'new-hash',
      key: '2.newKey',
      kdf: 0,
      kdfIterations: 5000,
    })
    expect(weakChange.status).toBe(400)

    const goodChange = await authed('/api/accounts/kdf', s.access_token, 'POST', {
      masterPasswordHash: PW,
      newMasterPasswordHash: 'new-hash',
      key: '2.newKey',
      kdf: 0,
      kdfIterations: 650_000,
    })
    expect(goodChange.status).toBe(200)

    // Existing legacy account with 5,000 iterations can still prelogin, log in, and change password.
    await registerUser('f28-legacy@example.com')
    await env.DB.prepare('UPDATE users SET kdf_iterations = 5000 WHERE email = ?1')
      .bind('f28-legacy@example.com')
      .run()
    const pre = await json('/identity/accounts/prelogin', { email: 'f28-legacy@example.com' })
    expect(pre.status).toBe(200)
    expect(await pre.json()).toMatchObject({ kdf: 0, kdfIterations: 5000 })

    const logged = await login('f28-legacy@example.com')
    expect(logged.status).toBe(200)
    const tok = (await logged.json()) as { access_token: string }
    const pwChange = await authed('/api/accounts/password', tok.access_token, 'POST', {
      masterPasswordHash: PW,
      authenticationData: {
        salt: 'f28-legacy@example.com',
        kdf: { kdfType: 0, iterations: 5000 },
        masterPasswordAuthenticationHash: 'legacy-new-hash',
      },
      unlockData: {
        salt: 'f28-legacy@example.com',
        kdf: { kdfType: 0, iterations: 5000 },
        masterKeyWrappedUserKey: '2.legacyNewKey',
      },
    })
    expect(pwChange.status).toBe(200)
  })

  it('allows a 100,000-iteration legacy account to keep its unchanged KDF on recovery, temp-password update, and key rotation', async () => {
    const owner = await actor('f28-rec-owner@example.com')
    const legacyEmail = 'f28-legacy-100k@example.com'
    const member = await actor(legacyEmail)
    const org = await createOrg(owner, 'LegacyKdfOrg')
    const memberId = await addMember(owner, org.id, member, { type: 2 })

    // Enable account recovery policy and enrol the member.
    await enableRecoveryPolicy(owner, org.id)
    const enrol = await member.call(
      `/api/organizations/${org.id}/users/${member.uuid}/reset-password-enrollment`,
      'PUT',
      { resetPasswordKey: '4.wrappedUserKey', masterPasswordHash: PW },
    )
    expect(enrol.status).toBe(200)

    // Downgrade stored account to legacy 100,000 PBKDF2 iterations.
    await env.DB.prepare('UPDATE users SET kdf_type = 0, kdf_iterations = 100000 WHERE uuid = ?1')
      .bind(member.uuid)
      .run()

    // 1) PUT .../recover-account: rejecting changed <600k KDF (50,000), allowing unchanged 100,000.
    const recBad = await owner.call(
      `/api/organizations/${org.id}/users/${memberId}/recover-account`,
      'PUT',
      {
        resetMasterPassword: true,
        authenticationData: {
          salt: legacyEmail,
          kdf: { kdfType: 0, iterations: 50_000 },
          masterPasswordAuthenticationHash: 'temp-hash-bad',
        },
        unlockData: {
          salt: legacyEmail,
          kdf: { kdfType: 0, iterations: 50_000 },
          masterKeyWrappedUserKey: '2.tempKeyBad',
        },
      },
    )
    expect(recBad.status).toBe(400)

    const recOk = await owner.call(
      `/api/organizations/${org.id}/users/${memberId}/recover-account`,
      'PUT',
      {
        resetMasterPassword: true,
        authenticationData: {
          salt: legacyEmail,
          kdf: { kdfType: 0, iterations: 100_000 },
          masterPasswordAuthenticationHash: 'temp-hash-100k',
        },
        unlockData: {
          salt: legacyEmail,
          kdf: { kdfType: 0, iterations: 100_000 },
          masterKeyWrappedUserKey: '2.tempKey100k',
        },
      },
    )
    expect(recOk.status).toBe(200)

    // Log in with the temporary password.
    const logged = await login(legacyEmail, 'temp-hash-100k')
    expect(logged.status).toBe(200)
    const tok = ((await logged.json()) as { access_token: string }).access_token

    // 2) PUT /api/accounts/update-temp-password: reject 50,000, allow unchanged 100,000.
    const tempBad = await authed('/api/accounts/update-temp-password', tok, 'PUT', {
      authenticationData: {
        salt: legacyEmail,
        kdf: { kdfType: 0, iterations: 50_000 },
        masterPasswordAuthenticationHash: 'final-hash-bad',
      },
      unlockData: {
        salt: legacyEmail,
        kdf: { kdfType: 0, iterations: 50_000 },
        masterKeyWrappedUserKey: '2.final-bad',
      },
    })
    expect(tempBad.status).toBe(400)

    const tempOk = await authed('/api/accounts/update-temp-password', tok, 'PUT', {
      authenticationData: {
        salt: legacyEmail,
        kdf: { kdfType: 0, iterations: 100_000 },
        masterPasswordAuthenticationHash: 'final-hash-100k',
      },
      unlockData: {
        salt: legacyEmail,
        kdf: { kdfType: 0, iterations: 100_000 },
        masterKeyWrappedUserKey: '2.final-key',
      },
    })
    expect(tempOk.status).toBe(200)

    // 3) POST /api/accounts/key-management/rotate-user-account-keys: reject 50,000, allow 100,000.
    const logged2 = await login(legacyEmail, 'final-hash-100k')
    expect(logged2.status).toBe(200)
    const tok2 = ((await logged2.json()) as { access_token: string }).access_token
    const rotateBody = (iterations: number) => ({
      oldMasterKeyAuthenticationHash: 'final-hash-100k',
      accountUnlockData: {
        masterPasswordUnlockData: {
          kdfType: 0,
          kdfIterations: iterations,
          email: legacyEmail,
          masterKeyAuthenticationHash: 'rot-hash-100k',
          masterKeyEncryptedUserKey: '2.rotUserKey',
        },
        passkeyUnlockData: [],
        organizationAccountRecoveryUnlockData: [
          { organizationId: org.id, resetPasswordKey: '4.rotRecoveryKey' },
        ],
      },
      accountKeys: {
        userKeyEncryptedAccountPrivateKey: '2.rotPrivKey',
      },
      accountData: { ciphers: [], folders: [], sends: [] },
    })
    expect(
      (
        await authed(
          '/api/accounts/key-management/rotate-user-account-keys',
          tok2,
          'POST',
          rotateBody(50_000),
        )
      ).status,
    ).toBe(400)
    expect(
      (
        await authed(
          '/api/accounts/key-management/rotate-user-account-keys',
          tok2,
          'POST',
          rotateBody(100_000),
        )
      ).status,
    ).toBe(200)
  })
})

describe('F-30: refresh token 60s grace period', () => {
  const refresh = (token: string) =>
    form('/identity/connect/token', {
      grant_type: 'refresh_token',
      refresh_token: token,
      client_id: 'web',
    })

  it('accepts the previous refresh token once within 60 seconds and rejects further replays or wrong tokens', async () => {
    const s = await createSession('f30-grace@example.com')
    const r1 = await refresh(s.refresh_token)
    expect(r1.status).toBe(200)
    const b1 = (await r1.json()) as { refresh_token: string }
    expect(b1.refresh_token).not.toBe(s.refresh_token)

    // Wrong token during grace window is rejected.
    const wrong = await refresh(`${s.refresh_token.split('.')[0]}.wrong-secret`)
    expect(wrong.status).toBe(400)

    // Dropped response: retrying the previous token within 60s succeeds.
    const retry = await refresh(s.refresh_token)
    expect(retry.status).toBe(200)
    const b2 = (await retry.json()) as { refresh_token: string }
    expect(b2.refresh_token).not.toBe(s.refresh_token)
    expect(b2.refresh_token).not.toBe(b1.refresh_token)

    // Replaying the old token again after grace was consumed is rejected.
    const replay = await refresh(s.refresh_token)
    expect(replay.status).toBe(400)
    expect(((await replay.json()) as { error: string }).error).toBe('invalid_grant')

    // The newly issued token works.
    expect((await refresh(b2.refresh_token)).status).toBe(200)
  })

  it('rejects the previous token once the 60s grace window expires or after another rotation', async () => {
    const s = await createSession('f30-expire@example.com')
    const r1 = await refresh(s.refresh_token)
    expect(r1.status).toBe(200)
    const b1 = (await r1.json()) as { refresh_token: string }

    // Expire the grace window in the stored device row.
    const devUuid = s.refresh_token.split('.')[0]
    const row = await env.DB.prepare('SELECT refresh_token rt FROM devices WHERE uuid = ?1')
      .bind(devUuid)
      .first<{ rt: string }>()
    const parts = (row?.rt ?? '').split('|')
    expect(parts).toHaveLength(3)
    const expiredSlot = `${parts[0]}|${parts[1]}|${Date.now() - 1000}`
    await env.DB.prepare('UPDATE devices SET refresh_token = ?1 WHERE uuid = ?2')
      .bind(expiredSlot, devUuid)
      .run()

    // Old token is rejected once grace expired, while current token still works.
    expect((await refresh(s.refresh_token)).status).toBe(400)
    const r2 = await refresh(b1.refresh_token)
    expect(r2.status).toBe(200)
    const b2 = (await r2.json()) as { refresh_token: string }

    // Normal rotation to b2 immediately drops s.refresh_token and keeps only b1 in grace; rotating
    // again with b2 immediately drops b1.
    const r3 = await refresh(b2.refresh_token)
    expect(r3.status).toBe(200)
    expect((await refresh(b1.refresh_token)).status).toBe(400)
  })

  it('revokes both current and grace tokens on security stamp rotation', async () => {
    const s = await createSession('f30-revoke@example.com')
    const r1 = await refresh(s.refresh_token)
    expect(r1.status).toBe(200)
    const b1 = (await r1.json()) as { access_token: string; refresh_token: string }

    const stamped = await authed('/api/accounts/security-stamp', b1.access_token, 'POST', {
      masterPasswordHash: PW,
    })
    expect(stamped.status).toBe(200)

    expect((await refresh(s.refresh_token)).status).toBe(400)
    expect((await refresh(b1.refresh_token)).status).toBe(400)
  })
})

describe('F-33: SSO account creation is atomic', () => {
  it('leaves no orphan user row when SSO link or membership write fails', async () => {
    const owner = await actor('f33-owner@example.com')
    const { id: orgId } = await createOrg(owner, 'SsoAtomicOrg')

    // Claim domain sso-atomic.example.com for this organisation.
    const now = Date.now()
    await env.DB.prepare(
      'INSERT INTO organization_domains (uuid, organization_uuid, domain_name, txt, verified_at, next_run_at, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?5)',
    )
      .bind(crypto.randomUUID(), orgId, 'sso-atomic.example.com', 'tok', now)
      .run()

    // Case 1: seat limit is 1 (occupied by owner), so membership creation fails.
    await env.DB.prepare(
      'INSERT INTO organization_subscriptions (organization_uuid, seats, updated_at) VALUES (?1, 1, ?2)',
    )
      .bind(orgId, now)
      .run()

    const email1 = 'seat-fail@sso-atomic.example.com'
    await expect(
      provisionSsoUser(
        createDb(env.DB),
        orgId,
        { externalId: 'ext-seat-fail', email: email1, name: 'Seat Fail', emailVerified: true },
        null,
      ),
    ).rejects.toThrow()

    const orphan1 = await env.DB.prepare('SELECT uuid FROM users WHERE email = ?1')
      .bind(email1)
      .first()
    expect(orphan1).toBeNull()

    // Lift the seat limit and race a conflicting sso_users row right before the batch runs.
    await env.DB.prepare(
      'UPDATE organization_subscriptions SET seats = 10 WHERE organization_uuid = ?1',
    )
      .bind(orgId)
      .run()

    const email2 = 'link-fail@sso-atomic.example.com'
    const racingDb = dbWithRace(env.DB, /^insert into "users"/i, async () => {
      await env.DB.prepare(
        'INSERT INTO sso_users (organization_uuid, user_uuid, external_id, created_at) VALUES (?1, ?2, ?3, ?4)',
      )
        .bind(orgId, owner.uuid, 'ext-race-dup', now)
        .run()
    })

    await expect(
      provisionSsoUser(
        createDb(racingDb),
        orgId,
        { externalId: 'ext-race-dup', email: email2, name: 'Race Fail', emailVerified: true },
        null,
      ),
    ).rejects.toThrow()

    const orphan2 = await env.DB.prepare('SELECT uuid FROM users WHERE email = ?1')
      .bind(email2)
      .first()
    expect(orphan2).toBeNull()
  })

  it('aborts SSO invitation acceptance if the invitation is revoked concurrently', async () => {
    const owner = await actor('f33-inv-owner@example.com')
    const { id: orgId } = await createOrg(owner, 'SsoInviteOrg')
    const invitedEmail = 'f33-revoked-invite@example.com'
    const invUuid = crypto.randomUUID()
    const now = Date.now()
    await env.DB.prepare(
      'INSERT INTO users_organizations (uuid, organization_uuid, email, akey, status, atype, access_all, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, 0, 2, 0, ?5, ?5)',
    )
      .bind(invUuid, orgId, invitedEmail, '', now)
      .run()

    // Concurrently revoke the invitation right before the JIT provisioning batch commits.
    const racingDb = dbWithRace(env.DB, /^insert into "users"/i, async () => {
      await env.DB.prepare('UPDATE users_organizations SET status = -1 WHERE uuid = ?1')
        .bind(invUuid)
        .run()
    })

    await expect(
      provisionSsoUser(
        createDb(racingDb),
        orgId,
        {
          externalId: 'ext-revoked-inv',
          email: invitedEmail,
          name: 'Revoked',
          emailVerified: true,
        },
        null,
      ),
    ).rejects.toThrow()

    const memberRow = await env.DB.prepare(
      'SELECT status, user_uuid FROM users_organizations WHERE uuid = ?1',
    )
      .bind(invUuid)
      .first<{ status: number; user_uuid: string | null }>()
    expect(memberRow?.status).toBe(-1)
    expect(memberRow?.user_uuid).toBeNull()

    const orphan = await env.DB.prepare('SELECT uuid FROM users WHERE email = ?1')
      .bind(invitedEmail)
      .first()
    expect(orphan).toBeNull()
  })
})

describe('F-34: key rotation guards cipher writes with expected updated_at', () => {
  it('aborts rotation when a cipher is edited concurrently and preserves the edit', async () => {
    const s = await createSession('f34-race@example.com')
    const created = (await (
      await authed('/api/ciphers', s.access_token, 'POST', loginCipher('2.initial'))
    ).json()) as { id: string }

    const racingDb = dbWithRace(env.DB, /^update "ciphers"/i, async () => {
      const edit = await authed(
        `/api/ciphers/${created.id}`,
        s.access_token,
        'PUT',
        loginCipher('2.concurrent-edit'),
      )
      expect(edit.status).toBe(200)
    })

    const pending: Promise<unknown>[] = []
    const ctx = {
      waitUntil: (p: Promise<unknown>) => {
        pending.push(p)
      },
      passThroughOnException: () => {},
    } as unknown as ExecutionContext
    const rotateRes = await app.fetch(
      new Request(`${BASE}/api/accounts/key`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${s.access_token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          masterPasswordHash: PW,
          key: '2.rotatedKey',
          privateKey: '2.rotatedPriv',
          folders: [],
          sends: [],
          ciphers: [{ id: created.id, name: '2.stale-rotation', login: { username: '2.u' } }],
        }),
      }),
      { ...env, DB: racingDb },
      ctx,
    )
    await Promise.allSettled(pending)
    expect(rotateRes.status).toBe(409)

    // The concurrent edit was NOT overwritten and the account key was NOT rotated.
    const cipherRow = await env.DB.prepare('SELECT name FROM ciphers WHERE uuid = ?1')
      .bind(created.id)
      .first<{ name: string }>()
    expect(cipherRow?.name).toBe('2.concurrent-edit')

    const userRow = await env.DB.prepare('SELECT akey FROM users WHERE email = ?1')
      .bind('f34-race@example.com')
      .first<{ akey: string }>()
    expect(userRow?.akey).toBe('2.encryptedSymmetricKey')
  })

  it('aborts rotation even when only cipher updated_at changed concurrently', async () => {
    const s = await createSession('f34-cipher-only@example.com')
    const c1 = (await (
      await authed('/api/ciphers', s.access_token, 'POST', loginCipher('2.one'))
    ).json()) as { id: string }
    const c2 = (await (
      await authed('/api/ciphers', s.access_token, 'POST', loginCipher('2.two'))
    ).json()) as { id: string }

    const racingDb = dbWithRace(env.DB, /^update "ciphers"/i, async () => {
      await env.DB.prepare(
        'UPDATE ciphers SET name = ?1, updated_at = updated_at + 5000 WHERE uuid = ?2',
      )
        .bind('2.two-concurrent', c2.id)
        .run()
    })

    const pending: Promise<unknown>[] = []
    const ctx = {
      waitUntil: (p: Promise<unknown>) => {
        pending.push(p)
      },
      passThroughOnException: () => {},
    } as unknown as ExecutionContext
    const rotateRes = await app.fetch(
      new Request(`${BASE}/api/accounts/key`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${s.access_token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          masterPasswordHash: PW,
          key: '2.rotatedKey',
          privateKey: '2.rotatedPriv',
          folders: [],
          sends: [],
          ciphers: [
            { id: c1.id, name: '2.one-rot', login: { username: '2.u' } },
            { id: c2.id, name: '2.two-rot', login: { username: '2.u' } },
          ],
        }),
      }),
      { ...env, DB: racingDb },
      ctx,
    )
    await Promise.allSettled(pending)
    expect(rotateRes.status).toBe(409)

    // Neither cipher nor user key was partially mutated.
    const row1 = await env.DB.prepare('SELECT name FROM ciphers WHERE uuid = ?1')
      .bind(c1.id)
      .first<{ name: string }>()
    const row2 = await env.DB.prepare('SELECT name FROM ciphers WHERE uuid = ?1')
      .bind(c2.id)
      .first<{ name: string }>()
    const userRow = await env.DB.prepare('SELECT akey FROM users WHERE email = ?1')
      .bind('f34-cipher-only@example.com')
      .first<{ akey: string }>()
    expect(row1?.name).toBe('2.one')
    expect(row2?.name).toBe('2.two-concurrent')
    expect(userRow?.akey).toBe('2.encryptedSymmetricKey')
  })

  it('returns 409 Conflict when a cipher was edited before rotation and lastKnownRevisionDate is stale', async () => {
    const s = await createSession('f34-stale-rev@example.com')
    const created = (await (
      await authed('/api/ciphers', s.access_token, 'POST', loginCipher('2.v1'))
    ).json()) as { id: string; revisionDate: string }

    // Another client edits the cipher after the rotating client synced.
    const edited = (await (
      await authed(`/api/ciphers/${created.id}`, s.access_token, 'PUT', loginCipher('2.v2-edited'))
    ).json()) as { id: string; revisionDate: string }
    expect(edited.revisionDate).not.toBe(created.revisionDate)

    // Rotating with the stale lastKnownRevisionDate must fail with 409 instead of overwriting.
    const staleRot = await authed('/api/accounts/key', s.access_token, 'POST', {
      masterPasswordHash: PW,
      key: '2.rotatedKey',
      privateKey: '2.rotatedPriv',
      folders: [],
      sends: [],
      ciphers: [
        {
          id: created.id,
          name: '2.v1-reencrypted',
          lastKnownRevisionDate: created.revisionDate,
          login: { username: '2.u' },
        },
      ],
    })
    expect(staleRot.status).toBe(409)

    const cipherRow = await env.DB.prepare('SELECT name FROM ciphers WHERE uuid = ?1')
      .bind(created.id)
      .first<{ name: string }>()
    expect(cipherRow?.name).toBe('2.v2-edited')

    // Rotating with the current revisionDate succeeds.
    const freshRot = await authed('/api/accounts/key', s.access_token, 'POST', {
      masterPasswordHash: PW,
      key: '2.rotatedKey',
      privateKey: '2.rotatedPriv',
      folders: [],
      sends: [],
      ciphers: [
        {
          id: created.id,
          name: '2.v2-reencrypted',
          lastKnownRevisionDate: edited.revisionDate,
          login: { username: '2.u' },
        },
      ],
    })
    expect(freshRot.status).toBe(200)
  })
})
