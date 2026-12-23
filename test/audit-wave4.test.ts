import { SELF } from 'cloudflare:test'
import { env } from 'cloudflare:workers'
import { describe, expect, it } from 'vitest'
import { createDb } from '../src/db'
import app from '../src/index'
import { provisionSsoUser } from '../src/sso/flow'
import { authed, BASE, createSession, dbWithRace, form, json, login, registerUser } from './helpers'
import { actor, addMember, createOrg, loginCipher } from './org-helpers'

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
})
