import { env } from 'cloudflare:workers'
import { expect, it } from 'vitest'
import { verifyJwt } from '../src/auth/jwt'
import { authed, createSession, dbWithRace, form, login, registerUser, withEnv } from './helpers'

it('password grant returns the client-expected shape', async () => {
  await registerUser('shape@example.com')
  const res = await login('Shape@Example.com')
  expect(res.status).toBe(200)
  const body = (await res.json()) as Record<string, any>
  expect(body).toMatchObject({
    expires_in: 3600,
    token_type: 'Bearer',
    scope: 'api offline_access',
    Key: '2.encryptedSymmetricKey',
    PrivateKey: '2.pk',
    AccountKeys: {
      publicKeyEncryptionKeyPair: {
        wrappedPrivateKey: '2.pk',
        publicKey: 'public-key',
        signedPublicKey: null,
      },
      signatureKeyPair: null,
      securityState: null,
    },
    Kdf: 0,
    KdfIterations: 600000,
    KdfMemory: null,
    KdfParallelism: null,
    ResetMasterPassword: false,
    ForcePasswordReset: false,
    UserDecryptionOptions: {
      HasMasterPassword: true,
      MasterPasswordUnlock: {
        kdf: { kdfType: 0, iterations: 600000, memory: null, parallelism: null },
        masterKeyEncryptedUserKey: '2.encryptedSymmetricKey',
        salt: 'shape@example.com',
      },
      Object: 'userDecryptionOptions',
    },
    MasterPasswordPolicy: { Object: 'masterPasswordPolicy' },
  })
  expect(typeof body.refresh_token).toBe('string')
})

it('issues JWTs with the documented claims', async () => {
  const s = await createSession('claims@example.com')
  const claims = await verifyJwt<any>(s.access_token, [env.JWT_SECRET as string])
  expect(claims).toMatchObject({
    iss: 'https://vault.example.com',
    email: 'claims@example.com',
    name: 'Test User',
    premium: true,
    email_verified: true,
    device: 'device-1',
    scope: ['api', 'offline_access'],
    amr: ['Application'],
  })
  expect(claims.exp - claims.nbf).toBe(3600)
  expect(typeof claims.sstamp).toBe('string')
})

it('rejects a wrong password and an unknown user identically', async () => {
  await registerUser('wrong@example.com')
  const bad = await login('wrong@example.com', 'nope')
  const unknown = await login('ghost@example.com')
  expect(bad.status).toBe(400)
  expect(unknown.status).toBe(400)
  const a = (await bad.json()) as any
  expect(a).toMatchObject({ error: 'invalid_grant', ErrorModel: { Object: 'error' } })
  expect(a.ErrorModel.Message).toBeTruthy()
  expect(await unknown.json()).toEqual(a)
})

it('rejects disabled accounts', async () => {
  await registerUser('off@example.com')
  await env.DB.prepare('update users set enabled = 0 where email = ?').bind('off@example.com').run()
  const res = await login('off@example.com')
  expect(res.status).toBe(400)
  expect(((await res.json()) as any).error).toBe('invalid_grant')
})

it('requires device information and a known grant type', async () => {
  await registerUser('dev@example.com')
  const noDevice = await form('/identity/connect/token', {
    grant_type: 'password',
    username: 'dev@example.com',
    password: 'client-derived-hash',
  })
  expect(noDevice.status).toBe(400)
  const unknown = await form('/identity/connect/token', { grant_type: 'magic' })
  expect(unknown.status).toBe(400)
  expect(((await unknown.json()) as any).error).toBe('unsupported_grant_type')
})

it('refresh grant rotates the refresh token, allows one grace retry, and rejects replays', async () => {
  const s = await createSession('refresh@example.com')
  const res = await form('/identity/connect/token', {
    grant_type: 'refresh_token',
    refresh_token: s.refresh_token,
    client_id: 'web',
  })
  expect(res.status).toBe(200)
  const next = (await res.json()) as any
  expect(next.refresh_token).not.toBe(s.refresh_token)
  expect(next.Key).toBe('2.encryptedSymmetricKey')
  expect((await authed('/api/accounts/profile', next.access_token)).status).toBe(200)

  // One retry of the previous token within the grace window recovers from a dropped response.
  const grace = await form('/identity/connect/token', {
    grant_type: 'refresh_token',
    refresh_token: s.refresh_token,
  })
  expect(grace.status).toBe(200)
  const afterGrace = (await grace.json()) as any
  expect(afterGrace.refresh_token).not.toBe(next.refresh_token)

  // Any further replay of the old token (or the superseded one) is rejected.
  const replay = await form('/identity/connect/token', {
    grant_type: 'refresh_token',
    refresh_token: s.refresh_token,
  })
  expect(replay.status).toBe(400)
  expect(((await replay.json()) as any).error).toBe('invalid_grant')
  const stale = await form('/identity/connect/token', {
    grant_type: 'refresh_token',
    refresh_token: next.refresh_token,
  })
  expect(stale.status).toBe(400)
  const garbage = await form('/identity/connect/token', {
    grant_type: 'refresh_token',
    refresh_token: 'nonsense',
  })
  expect(garbage.status).toBe(400)
})

it('refresh grant refuses a token issued before a stamp rotation, even one written after the revocation', async () => {
  const s = await createSession('stamped@example.com')
  // A redemption that raced the revocation batch: the token is live (not blanked) but was issued
  // under the old stamp.
  await env.DB.prepare('update users set security_stamp = ? where email = ?')
    .bind(crypto.randomUUID(), 'stamped@example.com')
    .run()
  const res = await form('/identity/connect/token', {
    grant_type: 'refresh_token',
    refresh_token: s.refresh_token,
  })
  expect(res.status).toBe(400)
  expect(((await res.json()) as any).error).toBe('invalid_grant')
})

it('refresh grant keeps tokens issued before the stamp binding valid and binds them on use', async () => {
  const s = await createSession('legacy-stamp@example.com')
  await env.DB.prepare('update devices set refresh_stamp = null').run()
  const res = await form('/identity/connect/token', {
    grant_type: 'refresh_token',
    refresh_token: s.refresh_token,
  })
  expect(res.status).toBe(200)
  const row = await env.DB.prepare(
    'select d.refresh_stamp s, u.security_stamp u from devices d join users u on u.uuid = d.user_uuid where u.email = ?',
  )
    .bind('legacy-stamp@example.com')
    .first<{ s: string; u: string }>()
  expect(row?.s).toBe(row?.u)
})

it('refresh grant rejects expired refresh tokens', async () => {
  const s = await createSession('stale@example.com')
  await env.DB.prepare('update devices set updated_at = ?')
    .bind(Date.now() - 31 * 24 * 3600 * 1000)
    .run()
  const res = await form('/identity/connect/token', {
    grant_type: 'refresh_token',
    refresh_token: s.refresh_token,
  })
  expect(res.status).toBe(400)
})

it('client_credentials logs in with the user API key', async () => {
  const s = await createSession('apikey@example.com')
  const key = (await (
    await authed('/api/accounts/api-key', s.access_token, 'POST', {
      masterPasswordHash: 'client-derived-hash',
    })
  ).json()) as any
  const row = await env.DB.prepare('select uuid, api_key k from users where email = ?')
    .bind('apikey@example.com')
    .first<{ uuid: string; k: string }>()
  expect(row?.k).toMatch(/^v1\./)
  expect(row?.k).not.toContain(key.apiKey)
  const res = await form('/identity/connect/token', {
    grant_type: 'client_credentials',
    client_id: `user.${row?.uuid}`,
    client_secret: key.apiKey,
    scope: 'api',
    deviceIdentifier: 'cli-1',
    deviceType: '25',
    deviceName: 'cli',
  })
  expect(res.status).toBe(200)
  const body = (await res.json()) as any
  expect(body.scope).toBe('api')
  expect(body.refresh_token).toBeUndefined()
  expect(body.Key).toBe('2.encryptedSymmetricKey')
  expect((await authed('/api/accounts/profile', body.access_token)).status).toBe(200)

  const bad = await form('/identity/connect/token', {
    grant_type: 'client_credentials',
    client_id: `user.${row?.uuid}`,
    client_secret: 'wrong',
    scope: 'api',
  })
  expect(bad.status).toBe(400)
  expect(((await bad.json()) as any).error).toBe('invalid_client')
})

it('client_credentials accepts a legacy plain API key and encrypts it', async () => {
  await createSession('apikey-legacy@example.com')
  const row = await env.DB.prepare('select uuid from users where email = ?')
    .bind('apikey-legacy@example.com')
    .first<{ uuid: string }>()
  const plain = `legacy${crypto.randomUUID().replaceAll('-', '')}`
  await env.DB.prepare('update users set api_key = ? where uuid = ?').bind(plain, row?.uuid).run()
  const res = await form('/identity/connect/token', {
    grant_type: 'client_credentials',
    client_id: `user.${row?.uuid}`,
    client_secret: plain,
    scope: 'api',
    deviceIdentifier: 'cli-2',
    deviceType: '25',
    deviceName: 'cli',
  })
  expect(res.status).toBe(200)
  const after = await env.DB.prepare('select api_key k from users where uuid = ?')
    .bind(row?.uuid)
    .first<{ k: string }>()
  expect(after?.k).toMatch(/^v1\./)
})

it('refresh grant loses to a concurrent change of the device refresh stamp', async () => {
  const s = await createSession('stamp-race@example.com')
  const DB = dbWithRace(env.DB, /^update "devices"/i, async () => {
    await env.DB.prepare("update devices set refresh_stamp = 'enrolled-stamp'").run()
  })
  const res = await withEnv({ DB }, '/identity/connect/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: s.refresh_token,
    }).toString(),
  })
  expect(res.status).toBe(400)
  expect(((await res.json()) as any).error).toBe('invalid_grant')
  const row = await env.DB.prepare('select refresh_stamp s from devices').first<{ s: string }>()
  expect(row?.s).toBe('enrolled-stamp')
})
