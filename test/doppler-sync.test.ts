// Doppler inbound sync tests for Secrets Manager (mo-fd4hu9):
// encryption compatibility, config CRUD, RBAC, initial pull, idempotency, conflict/divergence
// protection, explicit force-overwrite, upstream removal, error handling, cron sweep and OpenAPI.

import { env } from 'cloudflare:workers'
import { createCipheriv, createDecipheriv, createHmac } from 'node:crypto'
import { and, eq } from 'drizzle-orm'
import { beforeAll, describe, expect, it } from 'vitest'
import { sha256B64u } from '../src/auth/crypto'
import { createDb, schema } from '../src/db'
import { DopplerSyncEventType, EventSystemUser, EventType } from '../src/orgs/constants'
import { MissingDataEncryptionKeyError, seal } from '../src/orgs/sealed'
import { scheduled } from '../src/scheduled'
import {
  DopplerSyncSkippedError,
  deriveDopplerValueHashKey,
  dopplerSecretsPurpose,
  dopplerValueHash,
  openDopplerSecrets,
  sealDopplerSecrets,
  sweepDopplerSyncs,
  syncDopplerConfig,
} from '../src/sm/doppler'
import { decryptType2, encryptType2, parseOrgKey } from '../src/sm/encstring'
import { authed, form, withEnv } from './helpers'
import { type Actor, actor, addMember, createOrg } from './org-helpers'
import { findOperation, responseErrors } from './spec'

const NIL = '00000000-0000-4000-8000-000000000000'
const FAKE_TOKEN = 'dp.st.prd.example_readonly_token_0001'
const FAKE_TOKEN_2 = 'dp.st.stg.example_readonly_token_0002'
const TEST_DEK = 'example-data-encryption-key-0123456789abcdef'

/** Deterministic 64-byte base64 organisation key for tests. */
function makeOrgKey(seedByte = 0x42): { b64: string; bytes: Uint8Array } {
  const bytes = new Uint8Array(64)
  for (let i = 0; i < 64; i++) bytes[i] = (seedByte + i * 7) & 0xff
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return { b64: btoa(s), bytes }
}

const ORG_KEY = makeOrgKey(0x21)
const OTHER_KEY = makeOrgKey(0x77)
const enc = (text: string, key = ORG_KEY.bytes) => encryptType2(text, key)
const dec = (cipher: string, key = ORG_KEY.bytes) => decryptType2(cipher, key)

interface DopplerMockCall {
  url: string
  authorization: string | null
  method: string
}

interface DopplerMock {
  calls: DopplerMockCall[]
  setResponse(fn: (req: Request) => Response | Promise<Response>): void
  setSecrets(secrets: Record<string, string>): void
  transport: { fetch(request: Request): Promise<Response> }
}

function createDopplerMock(initial: Record<string, string> = {}): DopplerMock {
  const calls: DopplerMockCall[] = []
  let handler: (req: Request) => Response | Promise<Response> = () =>
    new Response(JSON.stringify(initial), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })
  return {
    calls,
    setResponse(fn) {
      handler = fn
    },
    setSecrets(secrets) {
      handler = () =>
        new Response(JSON.stringify(secrets), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
    },
    transport: {
      async fetch(request: Request) {
        calls.push({
          url: request.url,
          authorization: request.headers.get('Authorization'),
          method: request.method,
        })
        return handler(request)
      },
    },
  }
}

function expectValidSpec(method: string, path: string, status: number, body: unknown) {
  const op = findOperation(method, path)
  expect(op, `OpenAPI operation missing for ${method} ${path}`).toBeDefined()
  if (!op) return
  expect(responseErrors(op.operation, status, body)).toEqual([])
}

const dopplerMock = createDopplerMock()

let owner: Actor
let smAdmin: Actor
let nonSmAdmin: Actor
let smMember: Actor
let outsider: Actor
let orgId: string
let otherOrgId: string
let otherOrgProjectId: string
let projectAId: string
let projectBId: string

beforeAll(async () => {
  const over = { DOPPLER_TRANSPORT: dopplerMock.transport, DATA_ENCRYPTION_KEY: TEST_DEK }
  owner = await actor('doppler-owner@example.com', undefined, over)
  smAdmin = await actor('doppler-sm-admin@example.com', undefined, over)
  nonSmAdmin = await actor('doppler-nonsm-admin@example.com', undefined, over)
  smMember = await actor('doppler-sm-member@example.com', undefined, over)
  outsider = await actor('doppler-outsider@example.com', undefined, over)

  orgId = (await createOrg(owner, 'Doppler Test Org')).id
  otherOrgId = (await createOrg(outsider, 'Other Org')).id

  const smAdminMemberId = await addMember(owner, orgId, smAdmin, { type: 1 })
  const nonSmAdminMemberId = await addMember(owner, orgId, nonSmAdmin, { type: 1 })
  const smMemberId = await addMember(owner, orgId, smMember, { type: 2 })

  // Grant Secrets Manager access to smAdmin and smMember, but not nonSmAdmin.
  const grant = await owner.call(
    `/api/organizations/${orgId}/users/enable-secrets-manager`,
    'PUT',
    { ids: [smAdminMemberId, smMemberId] },
  )
  expect(grant.status).toBe(200)
  // Keep nonSmAdmin explicitly without SM access.
  const nonSmCheck = await owner.json(`/api/organizations/${orgId}/users/${nonSmAdminMemberId}`)
  expect(nonSmCheck.accessSecretsManager).toBe(false)

  const pA = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
    name: await enc('Production'),
  })
  const pB = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
    name: await enc('Staging'),
  })
  const pOther = await outsider.json(`/api/organizations/${otherOrgId}/projects`, 'POST', {
    name: await enc('Other', OTHER_KEY.bytes),
  })
  projectAId = pA.id
  projectBId = pB.id
  otherOrgProjectId = pOther.id
})

describe('Type 2 EncString crypto helper', () => {
  it('validates 64-byte base64 org keys and rejects invalid sizes', () => {
    expect(parseOrgKey(ORG_KEY.b64)?.length).toBe(64)
    expect(parseOrgKey(btoa('short'))).toBeNull()
    expect(parseOrgKey('not-valid-base64!!!')).toBeNull()
  })

  it('encrypts and decrypts ASCII, empty, unicode and multi-line strings', async () => {
    for (const plaintext of ['', 'simple', 'line1\nline2\nline3', 'unicode: café 🔐 日本語']) {
      const cipher = await encryptType2(plaintext, ORG_KEY.bytes)
      expect(cipher.startsWith('2.')).toBe(true)
      expect(cipher.split('|')).toHaveLength(3)
      expect(await decryptType2(cipher, ORG_KEY.bytes)).toBe(plaintext)
    }
  })

  it('rejects tampered MAC, tampered ciphertext, wrong key and wrong type', async () => {
    const cipher = await encryptType2('secret-value', ORG_KEY.bytes)
    const [ivPart = '', ctPart = '', macPart = ''] = cipher.slice(2).split('|')

    await expect(decryptType2(cipher, OTHER_KEY.bytes)).rejects.toThrow(/MAC/)
    const badMac = `${macPart.slice(0, -4)}AAAA`
    await expect(decryptType2(`2.${ivPart}|${ctPart}|${badMac}`, ORG_KEY.bytes)).rejects.toThrow()
    const badCt = `${ctPart.slice(0, -4)}AAAA`
    await expect(decryptType2(`2.${ivPart}|${badCt}|${macPart}`, ORG_KEY.bytes)).rejects.toThrow()
    await expect(decryptType2(`0.${ivPart}|${ctPart}`, ORG_KEY.bytes)).rejects.toThrow(
      /Unsupported EncString type/,
    )
  })

  it('matches an independent fixed Bitwarden Type 2 EncString vector verified with node:crypto (L5)', async () => {
    const fixedKey = Uint8Array.from({ length: 64 }, (_, i) => i)
    const fixedIv = Uint8Array.from({ length: 16 }, (_, i) => 0xa0 + i)
    const expectedPlaintext = 'bitwarden-type2-fixed-vector-example'
    const goldenEncString =
      '2.oKGio6SlpqeoqaqrrK2urw==|SME7DOsI19Uy7q+4Of6Xeu6K9l5/vRGntpnEgkBTit1NTyMzNH6LK5gw8uw8NRV9|g1liiUqr4x5K0Cql1NBP0upQMzqzQkjikFrRSzsstKQ='

    // Verify golden vector independently with node:crypto.
    const cipher = createCipheriv('aes-256-cbc', fixedKey.subarray(0, 32), fixedIv)
    const ct = Buffer.concat([cipher.update(expectedPlaintext, 'utf8'), cipher.final()])
    const mac = createHmac('sha256', fixedKey.subarray(32, 64)).update(fixedIv).update(ct).digest()
    const rebuilt = `2.${Buffer.from(fixedIv).toString('base64')}|${ct.toString('base64')}|${mac.toString('base64')}`
    expect(rebuilt).toBe(goldenEncString)

    // Verify decryptType2 matches the golden vector.
    expect(await decryptType2(goldenEncString, fixedKey)).toBe(expectedPlaintext)

    // Verify encryptType2 output decrypts and authenticates cleanly with node:crypto.
    const produced = await encryptType2(expectedPlaintext, fixedKey)
    expect(produced.startsWith('2.')).toBe(true)
    const [ivB64 = '', ctB64 = '', macB64 = ''] = produced.slice(2).split('|')
    const ivBuf = Buffer.from(ivB64, 'base64')
    const ctBuf = Buffer.from(ctB64, 'base64')
    const macBuf = Buffer.from(macB64, 'base64')
    const expectedMac = createHmac('sha256', fixedKey.subarray(32, 64))
      .update(ivBuf)
      .update(ctBuf)
      .digest()
    expect(macBuf.equals(expectedMac)).toBe(true)
    const decipher = createDecipheriv('aes-256-cbc', fixedKey.subarray(0, 32), ivBuf)
    const decrypted = Buffer.concat([decipher.update(ctBuf), decipher.final()]).toString('utf8')
    expect(decrypted).toBe(expectedPlaintext)
  })
})

describe('Doppler sync config CRUD, validation and RBAC', () => {
  it('enforces RBAC: outsider 404, non-admin 403, admin without SM 403, machine token 401', async () => {
    const basePath = `/api/organizations/${orgId}/sm/doppler-syncs`
    expect((await outsider.call(basePath)).status).toBe(404)
    expect((await smMember.call(basePath)).status).toBe(403)
    expect((await nonSmAdmin.call(basePath)).status).toBe(403)
    expect((await smAdmin.call(basePath)).status).toBe(200)

    // Machine account token must not access Doppler sync admin endpoints.
    const sa = await owner.json(`/api/organizations/${orgId}/service-accounts`, 'POST', {
      name: await enc('ci-bot'),
    })
    const tok = await owner.json(`/api/service-accounts/${sa.id}/access-tokens`, 'POST', {
      name: await enc('ci-tok'),
      encryptedPayload: await enc('payload'),
      key: await enc('key'),
      expireAt: null,
    })
    const loginRes = await form('/identity/connect/token', {
      grant_type: 'client_credentials',
      scope: 'api.secrets',
      client_id: tok.id,
      client_secret: tok.clientSecret,
    })
    expect(loginRes.status).toBe(200)
    const { access_token: machineJwt } = (await loginRes.json()) as { access_token: string }
    expect((await authed(basePath, machineJwt)).status).toBe(401)
  })

  it('creates, lists, reads, updates and deletes configs while sealing credentials at rest', async () => {
    const basePath = `/api/organizations/${orgId}/sm/doppler-syncs`

    // Validation failures
    expect(
      (
        await owner.call(basePath, 'POST', {
          name: 'Bad token',
          projectId: projectAId,
          dopplerProject: 'app',
          dopplerConfig: 'prd',
          serviceToken: 'not-a-doppler-token',
          organizationKey: ORG_KEY.b64,
        })
      ).status,
    ).toBe(400)

    expect(
      (
        await owner.call(basePath, 'POST', {
          name: 'Bad org key',
          projectId: projectAId,
          dopplerProject: 'app',
          dopplerConfig: 'prd',
          serviceToken: FAKE_TOKEN,
          organizationKey: btoa('too-short'),
        })
      ).status,
    ).toBe(400)

    expect(
      (
        await owner.call(basePath, 'POST', {
          name: 'Bad cron',
          projectId: projectAId,
          dopplerProject: 'app',
          dopplerConfig: 'prd',
          serviceToken: FAKE_TOKEN,
          organizationKey: ORG_KEY.b64,
          scheduleCron: 'not a cron',
        })
      ).status,
    ).toBe(400)

    // Cross-org project rejected with 404
    expect(
      (
        await owner.call(basePath, 'POST', {
          name: 'Cross org',
          projectId: otherOrgProjectId,
          dopplerProject: 'app',
          dopplerConfig: 'prd',
          serviceToken: FAKE_TOKEN,
          organizationKey: ORG_KEY.b64,
        })
      ).status,
    ).toBe(404)

    // Create valid config
    const createRes = await owner.call(basePath, 'POST', {
      name: 'App Production',
      projectId: projectAId,
      dopplerProject: 'example-app',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
      keyPrefix: 'APP_',
      keyAllowlist: ['APP_DB_URL', 'APP_API_KEY'],
      scheduleCron: '*/15 * * * *',
    })
    expect(createRes.status).toBe(200)
    const created = (await createRes.json()) as any
    expectValidSpec('POST', basePath, 200, created)
    expect(created).toMatchObject({
      object: 'dopplerSyncConfig',
      organizationId: orgId,
      projectId: projectAId,
      name: 'App Production',
      dopplerProject: 'example-app',
      dopplerConfig: 'prd',
      keyPrefix: 'APP_',
      keyAllowlist: ['APP_API_KEY', 'APP_DB_URL'],
      includeDopplerMeta: false,
      enabled: true,
      scheduleCron: '*/15 * * * *',
      lastSyncStatus: 'never',
      lastConflictCount: 0,
      failureCount: 0,
    })
    expect(created.nextSyncDate).toBeTruthy()
    // Sealed credentials must never leak in API responses.
    expect(JSON.stringify(created)).not.toContain(FAKE_TOKEN)
    expect(JSON.stringify(created)).not.toContain(ORG_KEY.b64)
    expect(created.serviceToken).toBeUndefined()
    expect(created.organizationKey).toBeUndefined()

    // Verify encrypted at rest in D1 (no plaintext token or orgKey).
    const db = createDb(env.DB)
    const [dbRow] = await db
      .select()
      .from(schema.smDopplerSyncConfigs)
      .where(eq(schema.smDopplerSyncConfigs.uuid, created.id))
    expect(dbRow).toBeDefined()
    expect(dbRow?.sealedSecrets).not.toContain(FAKE_TOKEN)
    expect(dbRow?.sealedSecrets).not.toContain(ORG_KEY.b64)

    // Duplicate (org, project, dopplerProject, dopplerConfig) rejected with 409.
    const dupRes = await owner.call(basePath, 'POST', {
      name: 'Duplicate',
      projectId: projectAId,
      dopplerProject: 'example-app',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
    })
    expect(dupRes.status).toBe(409)

    // List and get (as SM admin)
    const listRes = await smAdmin.call(basePath)
    expect(listRes.status).toBe(200)
    const listed = (await listRes.json()) as any
    expectValidSpec('GET', basePath, 200, listed)
    expect(listed.data.some((c: any) => c.id === created.id)).toBe(true)

    const getRes = await smAdmin.call(`${basePath}/${created.id}`)
    expect(getRes.status).toBe(200)
    const got = (await getRes.json()) as any
    expectValidSpec('GET', `${basePath}/${created.id}`, 200, got)
    expect(got.id).toBe(created.id)

    // Retargeting dopplerConfig without re-entering serviceToken fails with 400.
    const retargetFail = await owner.call(`${basePath}/${created.id}`, 'PUT', {
      name: 'App Staging',
      dopplerProject: 'example-app',
      dopplerConfig: 'stg',
    })
    expect(retargetFail.status).toBe(400)

    // Updating metadata without changing target keeps stored credentials intact.
    const updRes = await owner.call(`${basePath}/${created.id}`, 'PUT', {
      name: 'App Production Updated',
      projectId: projectBId,
      dopplerProject: 'example-app',
      dopplerConfig: 'prd',
      serviceToken: '',
      organizationKey: '',
      enabled: false,
      scheduleCron: null,
    })
    expect(updRes.status).toBe(200)
    const updated = (await updRes.json()) as any
    expectValidSpec('PUT', `${basePath}/${created.id}`, 200, updated)
    expect(updated).toMatchObject({
      name: 'App Production Updated',
      projectId: projectBId,
      enabled: false,
      scheduleCron: null,
      nextSyncDate: null,
    })

    // Delete config
    const delRes = await owner.call(`${basePath}/${created.id}`, 'DELETE')
    expect(delRes.status).toBe(200)
    expect((await owner.call(`${basePath}/${created.id}`)).status).toBe(404)
    expect((await owner.call(`${basePath}/${NIL}`, 'DELETE')).status).toBe(404)
  })
})

describe('Doppler sync engine: pull, idempotency, conflict protection and force-overwrite', () => {
  let configId: string
  const basePath = () => `/api/organizations/${orgId}/sm/doppler-syncs`

  beforeAll(async () => {
    const res = await owner.call(basePath(), 'POST', {
      name: 'R8ER Prod Example',
      projectId: projectAId,
      dopplerProject: 'example-r8er',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
      keyPrefix: 'APP_',
    })
    expect(res.status).toBe(200)
    configId = ((await res.json()) as any).id
  })

  it('pulls secrets, skips Doppler metadata and non-matching prefixes, encrypts Type 2 and exposes them to SM machine accounts', async () => {
    dopplerMock.calls.length = 0
    dopplerMock.setSecrets({
      DOPPLER_PROJECT: 'example-r8er',
      DOPPLER_ENVIRONMENT: 'prd',
      DOPPLER_CONFIG: 'prd',
      OTHER_KEY: 'ignored-by-prefix',
      APP_DB_URL: 'postgres://user:pass@127.0.0.1:5432/app',
      APP_API_KEY: 'initial-api-key-v1',
      APP_FEATURE_FLAG: 'enabled',
    })

    const syncRes = await owner.call(`${basePath()}/${configId}/sync`, 'POST')
    expect(syncRes.status).toBe(200)
    const run = await syncRes.json()
    expectValidSpec('POST', `${basePath()}/${configId}/sync`, 200, run)
    expect(run).toMatchObject({
      object: 'dopplerSyncRun',
      syncConfigId: configId,
      trigger: 'manual',
      triggeredByUserId: owner.uuid,
      status: 'succeeded',
      createdCount: 3,
      updatedCount: 0,
      unchangedCount: 0,
      overwrittenCount: 0,
      conflictCount: 0,
      removedUpstreamCount: 0,
      conflicts: [],
      removedUpstream: [],
      error: null,
    })

    // Verify outbound Doppler request format and auth header.
    expect(dopplerMock.calls).toHaveLength(1)
    const call = dopplerMock.calls[0]
    expect(call).toBeDefined()
    expect(call?.method).toBe('GET')
    expect(call?.authorization).toBe(`Bearer ${FAKE_TOKEN}`)
    const parsedUrl = new URL(call?.url ?? '')
    expect(parsedUrl.origin + parsedUrl.pathname).toBe(
      'https://api.doppler.com/v3/configs/config/secrets/download',
    )
    expect(parsedUrl.searchParams.get('project')).toBe('example-r8er')
    expect(parsedUrl.searchParams.get('config')).toBe('prd')
    expect(parsedUrl.searchParams.get('format')).toBe('json')

    // Verify secrets are readable by a machine account and decrypt to the exact plaintext.
    const sa = await owner.json(`/api/organizations/${orgId}/service-accounts`, 'POST', {
      name: await enc('prod-reader'),
    })
    const grantRes = await owner.call(
      `/api/projects/${projectAId}/access-policies/service-accounts`,
      'PUT',
      { serviceAccountAccessPolicyRequests: [{ granteeId: sa.id, read: true, write: false }] },
    )
    expect(grantRes.status).toBe(200)
    const tok = await owner.json(`/api/service-accounts/${sa.id}/access-tokens`, 'POST', {
      name: await enc('prod-reader-tok'),
      encryptedPayload: await enc('payload'),
      key: await enc('key'),
      expireAt: null,
    })
    const loginRes = await form('/identity/connect/token', {
      grant_type: 'client_credentials',
      scope: 'api.secrets',
      client_id: tok.id,
      client_secret: tok.clientSecret,
    })
    const { access_token: mJwt } = (await loginRes.json()) as { access_token: string }
    const smSync = (await (
      await authed(`/api/organizations/${orgId}/secrets/sync`, mJwt)
    ).json()) as any
    expect(smSync.hasChanges).toBe(true)
    const decrypted = new Map<string, string>()
    for (const s of smSync.secrets.data) {
      const k = await dec(s.key)
      const v = await dec(s.value)
      decrypted.set(k, v)
    }
    expect(Object.fromEntries(decrypted)).toEqual({
      APP_DB_URL: 'postgres://user:pass@127.0.0.1:5432/app',
      APP_API_KEY: 'initial-api-key-v1',
      APP_FEATURE_FLAG: 'enabled',
    })

    // Verify audit events were recorded with EventSystemUser.DopplerSync.
    const db = createDb(env.DB)
    const events = await db
      .select()
      .from(schema.events)
      .where(
        and(
          eq(schema.events.organizationUuid, orgId),
          eq(schema.events.eventType, EventType.SecretCreated),
          eq(schema.events.systemUser, EventSystemUser.DopplerSync),
        ),
      )
    expect(events.length).toBeGreaterThanOrEqual(3)

    // Changing projectId after secrets have been synced is rejected with 409.
    const moveProj = await owner.call(`${basePath()}/${configId}`, 'PUT', {
      name: 'R8ER Prod Example',
      projectId: projectBId,
      dopplerProject: 'example-r8er',
      dopplerConfig: 'prd',
      keyPrefix: 'APP_',
    })
    expect(moveProj.status).toBe(409)
  })

  it('is idempotent on unchanged re-sync and updates unedited keys with version history', async () => {
    const itemsBefore = await owner.json(`${basePath()}/${configId}/items`)
    expectValidSpec('GET', `${basePath()}/${configId}/items`, 200, itemsBefore)
    const apiKeyItem = itemsBefore.data.find((i: any) => i.dopplerKey === 'APP_API_KEY')
    const secretBefore = await owner.json(`/api/secrets/${apiKeyItem.secretId}`)

    // Re-sync with identical values: 0 creates, 0 updates, 3 unchanged, ciphertext untouched.
    const run2 = await owner.json(`${basePath()}/${configId}/sync`, 'POST')
    expect(run2).toMatchObject({
      status: 'succeeded',
      createdCount: 0,
      updatedCount: 0,
      unchangedCount: 3,
      conflictCount: 0,
    })
    const secretAfterNoop = await owner.json(`/api/secrets/${apiKeyItem.secretId}`)
    expect(secretAfterNoop.value).toBe(secretBefore.value)

    // Now Doppler updates APP_API_KEY; because it was not locally edited, Cloudwarden updates it
    // and archives the previous value in sm_secret_versions.
    dopplerMock.setSecrets({
      APP_DB_URL: 'postgres://user:pass@127.0.0.1:5432/app',
      APP_API_KEY: 'example-value-v2',
      APP_FEATURE_FLAG: 'enabled',
    })
    const run3 = await owner.json(`${basePath()}/${configId}/sync`, 'POST')
    expect(run3).toMatchObject({
      status: 'succeeded',
      createdCount: 0,
      updatedCount: 1,
      unchangedCount: 2,
      conflictCount: 0,
    })
    const secretUpdated = await owner.json(`/api/secrets/${apiKeyItem.secretId}`)
    expect(await dec(secretUpdated.value)).toBe('example-value-v2')

    const db = createDb(env.DB)
    const versions = await db
      .select()
      .from(schema.smSecretVersions)
      .where(eq(schema.smSecretVersions.secretUuid, apiKeyItem.secretId))
    expect(versions).toHaveLength(1)
    expect(await dec(versions[0]?.value ?? '')).toBe('initial-api-key-v1')

    const editEvents = await db
      .select()
      .from(schema.events)
      .where(
        and(
          eq(schema.events.organizationUuid, orgId),
          eq(schema.events.eventType, EventType.SecretEdited),
          eq(schema.events.systemUser, EventSystemUser.DopplerSync),
        ),
      )
    expect(editEvents.length).toBeGreaterThanOrEqual(1)
  })

  it('never overwrites locally edited, deleted, moved or pre-existing keys and produces a clear conflict report', async () => {
    const items = (await owner.json(`${basePath()}/${configId}/items`)).data
    const apiKeyItem = items.find((i: any) => i.dopplerKey === 'APP_API_KEY')
    const dbUrlItem = items.find((i: any) => i.dopplerKey === 'APP_DB_URL')
    const flagItem = items.find((i: any) => i.dopplerKey === 'APP_FEATURE_FLAG')

    // 1. Locally edit APP_API_KEY in Cloudwarden.
    const editRes = await owner.call(`/api/secrets/${apiKeyItem.secretId}`, 'PUT', {
      key: await enc('APP_API_KEY'),
      value: await enc('local-override-value'),
      note: await enc('edited in Cloudwarden'),
      projectIds: [projectAId],
    })
    expect(editRes.status).toBe(200)

    // 2. Locally soft-delete (trash) APP_DB_URL in Cloudwarden.
    const delRes = await owner.call('/api/secrets/delete', 'POST', [dbUrlItem.secretId])
    expect(delRes.status).toBe(200)

    // 3. Locally move APP_FEATURE_FLAG to another project.
    const moveRes = await owner.call(`/api/secrets/${flagItem.secretId}`, 'PUT', {
      key: await enc('APP_FEATURE_FLAG'),
      value: await enc('enabled'),
      note: await enc('moved to staging'),
      projectIds: [projectBId],
    })
    expect(moveRes.status).toBe(200)

    // 4. Create a pre-existing local secret APP_LOCAL_ONLY in projectA before Doppler introduces it.
    const preExisting = await owner.json(`/api/organizations/${orgId}/secrets`, 'POST', {
      key: await enc('APP_LOCAL_ONLY'),
      value: await enc('handcrafted-secret'),
      note: await enc(''),
      projectIds: [projectAId],
    })

    // Doppler now has changes for APP_API_KEY, same value for APP_DB_URL and APP_FEATURE_FLAG,
    // and introduces APP_LOCAL_ONLY.
    dopplerMock.setSecrets({
      APP_API_KEY: 'doppler-v3-must-not-clobber',
      APP_DB_URL: 'postgres://user:pass@127.0.0.1:5432/app',
      APP_FEATURE_FLAG: 'enabled',
      APP_LOCAL_ONLY: 'doppler-collision-value',
    })

    const conflictRun = await owner.json(`${basePath()}/${configId}/sync`, 'POST')
    expectValidSpec('POST', `${basePath()}/${configId}/sync`, 200, conflictRun)
    expect(conflictRun).toMatchObject({
      status: 'succeeded_with_conflicts',
      createdCount: 0,
      updatedCount: 0,
      overwrittenCount: 0,
      conflictCount: 4,
    })

    const byKey = new Map(conflictRun.conflicts.map((c: any) => [c.dopplerKey, c]))
    expect(byKey.get('APP_API_KEY')).toMatchObject({
      secretId: apiKeyItem.secretId,
      reason: 'locally_edited',
      upstreamChanged: true,
    })
    expect(byKey.get('APP_DB_URL')).toMatchObject({
      secretId: dbUrlItem.secretId,
      reason: 'locally_deleted',
      upstreamChanged: false,
    })
    expect(byKey.get('APP_FEATURE_FLAG')).toMatchObject({
      secretId: flagItem.secretId,
      reason: 'locally_moved',
      upstreamChanged: false,
    })
    expect(byKey.get('APP_LOCAL_ONLY')).toMatchObject({
      secretId: preExisting.id,
      reason: 'existing_local_secret',
      upstreamChanged: true,
    })

    // Confirm NONE of the four local secrets were overwritten, un-trashed or duplicated.
    const apiSecret = await owner.json(`/api/secrets/${apiKeyItem.secretId}`)
    expect(await dec(apiSecret.value)).toBe('local-override-value')
    const preSecret = await owner.json(`/api/secrets/${preExisting.id}`)
    expect(await dec(preSecret.value)).toBe('handcrafted-secret')
    const db = createDb(env.DB)
    const [trashedRow] = await db
      .select()
      .from(schema.smSecrets)
      .where(eq(schema.smSecrets.uuid, dbUrlItem.secretId))
    expect(trashedRow?.deletedAt).not.toBeNull()

    // Config, runs and items endpoints all surface the conflicts.
    const cfg = await owner.json(`${basePath()}/${configId}`)
    expect(cfg.lastSyncStatus).toBe('succeeded_with_conflicts')
    expect(cfg.lastConflictCount).toBe(4)

    const runsRes = await owner.call(`${basePath()}/${configId}/runs?limit=5`)
    expect(runsRes.status).toBe(200)
    const runsBody = (await runsRes.json()) as any
    expectValidSpec('GET', `${basePath()}/${configId}/runs`, 200, runsBody)
    expect(runsBody.data[0].id).toBe(conflictRun.id)
    expect(runsBody.data[0].conflicts).toHaveLength(4)

    const itemsAfter = await owner.json(`${basePath()}/${configId}/items`)
    expectValidSpec('GET', `${basePath()}/${configId}/items`, 200, itemsAfter)
    const apiItemAfter = itemsAfter.data.find((i: any) => i.dopplerKey === 'APP_API_KEY')
    expect(apiItemAfter).toMatchObject({
      status: 'conflict',
      conflictReason: 'locally_edited',
      hasPendingUpstreamChange: true,
    })

    // Explicit forceOverwriteKeys resolves ONLY APP_API_KEY while leaving the other 3 in conflict.
    const partialForce = await owner.json(`${basePath()}/${configId}/sync`, 'POST', {
      forceOverwriteKeys: ['APP_API_KEY'],
    })
    expect(partialForce).toMatchObject({
      status: 'succeeded_with_conflicts',
      overwrittenCount: 1,
      conflictCount: 3,
    })
    const apiAfterForce = await owner.json(`/api/secrets/${apiKeyItem.secretId}`)
    expect(await dec(apiAfterForce.value)).toBe('doppler-v3-must-not-clobber')
    // Local override value was preserved in sm_secret_versions before overwriting.
    const apiVersions = await db
      .select()
      .from(schema.smSecretVersions)
      .where(eq(schema.smSecretVersions.secretUuid, apiKeyItem.secretId))
    const decryptedVersions = await Promise.all(apiVersions.map((v) => dec(v.value)))
    expect(decryptedVersions).toContain('local-override-value')

    // Explicit forceOverwriteAll resolves the remaining 3 conflicts (restoring trashed APP_DB_URL,
    // attaching APP_FEATURE_FLAG back to projectA, and adopting APP_LOCAL_ONLY).
    const fullForce = await owner.json(`${basePath()}/${configId}/sync`, 'POST', {
      forceOverwriteAll: true,
    })
    expect(fullForce).toMatchObject({
      status: 'succeeded',
      overwrittenCount: 3,
      unchangedCount: 1,
      conflictCount: 0,
    })
    const [restoredRow] = await db
      .select()
      .from(schema.smSecrets)
      .where(eq(schema.smSecrets.uuid, dbUrlItem.secretId))
    expect(restoredRow?.deletedAt).toBeNull()
    const preAfterForce = await owner.json(`/api/secrets/${preExisting.id}`)
    expect(await dec(preAfterForce.value)).toBe('doppler-collision-value')
  })

  it('tracks keys removed upstream without deleting them from Cloudwarden', async () => {
    dopplerMock.setSecrets({
      APP_API_KEY: 'doppler-v3-must-not-clobber',
      APP_DB_URL: 'postgres://user:pass@127.0.0.1:5432/app',
    })
    const run = await owner.json(`${basePath()}/${configId}/sync`, 'POST')
    expect(run).toMatchObject({
      status: 'succeeded',
      unchangedCount: 2,
      removedUpstreamCount: 2,
      removedUpstream: ['APP_FEATURE_FLAG', 'APP_LOCAL_ONLY'],
    })

    const items = (await owner.json(`${basePath()}/${configId}/items`)).data
    const removedItem = items.find((i: any) => i.dopplerKey === 'APP_LOCAL_ONLY')
    expect(removedItem.status).toBe('removed_upstream')
    // Secret still exists intact in Cloudwarden Secrets Manager.
    const stillThere = await owner.call(`/api/secrets/${removedItem.secretId}`)
    expect(stillThere.status).toBe(200)
  })

  it('detects local edits even when Doppler has not changed, and handles hard-deleted secrets safely', async () => {
    const items = (await owner.json(`${basePath()}/${configId}/items`)).data
    const apiItem = items.find((i: any) => i.dopplerKey === 'APP_API_KEY')
    const dbItem = items.find((i: any) => i.dopplerKey === 'APP_DB_URL')

    // Locally edit APP_API_KEY while Doppler keeps the same value.
    await owner.call(`/api/secrets/${apiItem.secretId}`, 'PUT', {
      key: await enc('APP_API_KEY'),
      value: await enc('local-no-upstream-change'),
      note: await enc('edited locally'),
      projectIds: [projectAId],
    })

    // Hard-delete APP_DB_URL directly in D1 (simulating permanent purge).
    const db = createDb(env.DB)
    await db.delete(schema.smSecrets).where(eq(schema.smSecrets.uuid, dbItem.secretId))

    dopplerMock.setSecrets({
      APP_API_KEY: 'doppler-v3-must-not-clobber',
      APP_DB_URL: 'postgres://user:pass@127.0.0.1:5432/app',
    })
    const run = await owner.json(`${basePath()}/${configId}/sync`, 'POST')
    expect(run).toMatchObject({
      status: 'succeeded_with_conflicts',
      conflictCount: 2,
      createdCount: 0,
      updatedCount: 0,
    })
    const byKey = new Map(run.conflicts.map((c: any) => [c.dopplerKey, c]))
    expect(byKey.get('APP_API_KEY')).toMatchObject({
      reason: 'locally_edited',
      upstreamChanged: false,
    })
    expect(byKey.get('APP_DB_URL')).toMatchObject({
      secretId: null,
      reason: 'locally_deleted',
      upstreamChanged: false,
    })

    // Local edit was preserved and hard-deleted secret was NOT recreated.
    const apiSecret = await owner.json(`/api/secrets/${apiItem.secretId}`)
    expect(await dec(apiSecret.value)).toBe('local-no-upstream-change')
    const [recreatedCheck] = await db
      .select()
      .from(schema.smDopplerSyncItems)
      .where(eq(schema.smDopplerSyncItems.uuid, dbItem.id))
    expect(recreatedCheck?.secretUuid).toBeNull()

    // Explicitly forcing APP_DB_URL recreates it in the target project.
    const forceRecreated = await owner.json(`${basePath()}/${configId}/sync`, 'POST', {
      forceOverwriteKeys: ['APP_DB_URL'],
    })
    expect(forceRecreated).toMatchObject({
      status: 'succeeded_with_conflicts',
      overwrittenCount: 1,
      conflictCount: 1,
    })
    const [relinked] = await db
      .select()
      .from(schema.smDopplerSyncItems)
      .where(eq(schema.smDopplerSyncItems.uuid, dbItem.id))
    expect(relinked?.secretUuid).toBeTruthy()
    const newDbSecret = await owner.json(`/api/secrets/${relinked?.secretUuid}`)
    expect(await dec(newDbSecret.value)).toBe('postgres://user:pass@127.0.0.1:5432/app')
  })
})

describe('Doppler sync error handling, concurrency lease and scheduled cron sweep', () => {
  it('sanitizes Doppler API errors, increments failureCount, and respects active leases', async () => {
    const basePath = `/api/organizations/${orgId}/sm/doppler-syncs`
    const cfg = await owner.json(basePath, 'POST', {
      name: 'Error Test Pair',
      projectId: projectBId,
      dopplerProject: 'example-err',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN_2,
      organizationKey: ORG_KEY.b64,
      includeDopplerMeta: true,
      keyAllowlist: ['DOPPLER_CONFIG', 'SERVICE_SECRET'],
    })

    // 401 from Doppler (include token + body text in upstream response to ensure neither leaks).
    dopplerMock.setResponse(
      () =>
        new Response(JSON.stringify({ messages: [`Invalid token ${FAKE_TOKEN_2}`] }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        }),
    )
    const failRun = await owner.json(`${basePath}/${cfg.id}/sync`, 'POST')
    expect(failRun).toMatchObject({
      status: 'failed',
      createdCount: 0,
      conflictCount: 0,
    })
    expect(failRun.error).toContain('401')
    expect(failRun.error).not.toContain(FAKE_TOKEN_2)

    const afterFail = await owner.json(`${basePath}/${cfg.id}`)
    expect(afterFail.lastSyncStatus).toBe('failed')
    expect(afterFail.failureCount).toBe(1)

    // Malformed JSON from Doppler
    dopplerMock.setResponse(() => new Response('not-json', { status: 200 }))
    const badJsonRun = await owner.json(`${basePath}/${cfg.id}/sync`, 'POST')
    expect(badJsonRun.status).toBe('failed')
    expect(badJsonRun.error).toContain('unexpected payload')

    // Active lease causes manual sync to return 409.
    const db = createDb(env.DB)
    await db
      .update(schema.smDopplerSyncConfigs)
      .set({ leaseUntil: Date.now() + 60_000 })
      .where(eq(schema.smDopplerSyncConfigs.uuid, cfg.id))
    const busyRes = await owner.call(`${basePath}/${cfg.id}/sync`, 'POST')
    expect(busyRes.status).toBe(409)
    await db
      .update(schema.smDopplerSyncConfigs)
      .set({ leaseUntil: 0 })
      .where(eq(schema.smDopplerSyncConfigs.uuid, cfg.id))

    // Recovery succeeds and honours includeDopplerMeta + keyAllowlist.
    dopplerMock.setSecrets({
      DOPPLER_PROJECT: 'example-err',
      DOPPLER_CONFIG: 'prd',
      SERVICE_SECRET: 'recovered-val',
      UNLISTED: 'skip-me',
    })
    const okRun = await owner.json(`${basePath}/${cfg.id}/sync`, 'POST')
    expect(okRun).toMatchObject({ status: 'succeeded', createdCount: 2 })
    const afterOk = await owner.json(`${basePath}/${cfg.id}`)
    expect(afterOk.failureCount).toBe(0)
    expect(afterOk.lastSyncError).toBeNull()

    await owner.call(`${basePath}/${cfg.id}`, 'DELETE')
  })

  it('runs only due enabled configs on scheduled sweep and never force-overwrites conflicts', async () => {
    const basePath = `/api/organizations/${orgId}/sm/doppler-syncs`
    const dueCfg = await owner.json(basePath, 'POST', {
      name: 'Scheduled Due',
      projectId: projectBId,
      dopplerProject: 'example-sched',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
      scheduleCron: '*/5 * * * *',
      enabled: true,
    })
    const disabledCfg = await owner.json(basePath, 'POST', {
      name: 'Scheduled Disabled',
      projectId: projectBId,
      dopplerProject: 'example-sched-off',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
      scheduleCron: '*/5 * * * *',
      enabled: false,
    })

    const now = Date.now()
    const db = createDb(env.DB)
    await db
      .update(schema.smDopplerSyncConfigs)
      .set({ nextSyncAt: now - 1000 })
      .where(eq(schema.smDopplerSyncConfigs.uuid, dueCfg.id))

    const mock = createDopplerMock({ SCHED_KEY: 'v1' })
    const ran = await sweepDopplerSyncs(
      { ...env, DATA_ENCRYPTION_KEY: TEST_DEK, DOPPLER_TRANSPORT: mock.transport },
      { now },
    )
    expect(ran).toBe(1)

    const afterDue = await owner.json(`${basePath}/${dueCfg.id}`)
    expect(afterDue.lastSyncStatus).toBe('succeeded')
    expect(new Date(afterDue.nextSyncDate).getTime()).toBeGreaterThan(now)

    const afterDisabled = await owner.json(`${basePath}/${disabledCfg.id}`)
    expect(afterDisabled.lastSyncStatus).toBe('never')

    // Locally edit SCHED_KEY, make dueCfg due again, and invoke the Worker `scheduled` handler.
    const schedItems = (await owner.json(`${basePath}/${dueCfg.id}/items`)).data
    const schedItem = schedItems.find((i: any) => i.dopplerKey === 'SCHED_KEY')
    await owner.call(`/api/secrets/${schedItem.secretId}`, 'PUT', {
      key: await enc('SCHED_KEY'),
      value: await enc('local-edit-kept'),
      note: await enc(''),
      projectIds: [projectBId],
    })
    await db
      .update(schema.smDopplerSyncConfigs)
      .set({ nextSyncAt: Date.now() - 1000 })
      .where(eq(schema.smDopplerSyncConfigs.uuid, dueCfg.id))

    mock.setSecrets({ SCHED_KEY: 'upstream-v2' })
    await scheduled(
      { cron: '* * * * *', scheduledTime: Date.now(), noRetry() {} } as ScheduledController,
      { ...env, DATA_ENCRYPTION_KEY: TEST_DEK, DOPPLER_TRANSPORT: mock.transport },
      { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext,
    )

    const afterCron = await owner.json(`${basePath}/${dueCfg.id}`)
    expect(afterCron.lastSyncStatus).toBe('succeeded_with_conflicts')
    expect(afterCron.lastConflictCount).toBe(1)
    const secretAfterCron = await owner.json(`/api/secrets/${schedItem.secretId}`)
    expect(await dec(secretAfterCron.value)).toBe('local-edit-kept')

    await owner.call(`${basePath}/${dueCfg.id}`, 'DELETE')
    await owner.call(`${basePath}/${disabledCfg.id}`, 'DELETE')
  })
})

describe('Doppler sync security hardening regressions (H1, H2, M1-M6, L2, L6)', () => {
  const basePath = () => `/api/organizations/${orgId}/sm/doppler-syncs`
  const db = createDb(env.DB)

  const envWithDek = (extra: Record<string, unknown> = {}) =>
    ({
      ...env,
      DATA_ENCRYPTION_KEY: TEST_DEK,
      DOPPLER_TRANSPORT: dopplerMock.transport,
      ...extra,
    }) as typeof env

  const loadConfigRow = async (id: string) => {
    const [row] = await db
      .select()
      .from(schema.smDopplerSyncConfigs)
      .where(eq(schema.smDopplerSyncConfigs.uuid, id))
    if (!row) throw new Error(`Missing Doppler sync config ${id}`)
    return row
  }

  /** Wraps `env.DB` so `hook` runs immediately before the `nth` call to `DB.batch()`. */
  const hookBatch = (nth: number, hook: () => Promise<void>) => {
    let count = 0
    return new Proxy(env.DB, {
      get(target, prop) {
        if (prop === 'batch') {
          return async (stmts: D1PreparedStatement[]) => {
            if (++count === nth) await hook()
            return target.batch(stmts)
          }
        }
        const value = (target as unknown as Record<PropertyKey, unknown>)[prop]
        return typeof value === 'function' ? value.bind(target) : value
      },
    })
  }

  it('H2: restricts create and credential replacement to confirmed Owners and requires DATA_ENCRYPTION_KEY', async () => {
    // Plain SM Admin cannot create a Doppler sync config (403).
    const adminCreate = await smAdmin.call(basePath(), 'POST', {
      name: 'Admin Blocked',
      projectId: projectBId,
      dopplerProject: 'example-h2',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
    })
    expect(adminCreate.status).toBe(403)

    // Confirmed Owner creates the config.
    const created = await owner.json(basePath(), 'POST', {
      name: 'Owner Created',
      projectId: projectBId,
      dopplerProject: 'example-h2',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
    })
    expect(created.id).toBeTruthy()

    // Plain SM Admin CAN edit non-credential metadata.
    const adminMetaUpdate = await smAdmin.call(`${basePath()}/${created.id}`, 'PUT', {
      name: 'Admin Renamed',
      dopplerProject: 'example-h2',
      dopplerConfig: 'prd',
      keyPrefix: 'ADM_',
    })
    expect(adminMetaUpdate.status).toBe(200)

    // Plain SM Admin CANNOT replace serviceToken, organizationKey or Doppler target (403).
    expect(
      (
        await smAdmin.call(`${basePath()}/${created.id}`, 'PUT', {
          name: 'Admin Token Swap',
          dopplerProject: 'example-h2',
          dopplerConfig: 'prd',
          serviceToken: FAKE_TOKEN_2,
        })
      ).status,
    ).toBe(403)
    expect(
      (
        await smAdmin.call(`${basePath()}/${created.id}`, 'PUT', {
          name: 'Admin Key Swap',
          dopplerProject: 'example-h2',
          dopplerConfig: 'prd',
          organizationKey: ORG_KEY.b64,
        })
      ).status,
    ).toBe(403)
    expect(
      (
        await smAdmin.call(`${basePath()}/${created.id}`, 'PUT', {
          name: 'Admin Retarget',
          dopplerProject: 'example-h2',
          dopplerConfig: 'stg',
        })
      ).status,
    ).toBe(403)

    // Without DATA_ENCRYPTION_KEY (or < 32 chars): POST and PUT return 503.
    const noDekHeaders = {
      Authorization: `Bearer ${owner.token}`,
      'Content-Type': 'application/json',
    }
    expect(
      (
        await withEnv(
          { DOPPLER_TRANSPORT: dopplerMock.transport, DATA_ENCRYPTION_KEY: '' },
          basePath(),
          {
            method: 'POST',
            headers: noDekHeaders,
            body: JSON.stringify({
              name: 'No DEK',
              projectId: projectBId,
              dopplerProject: 'example-nodek',
              dopplerConfig: 'prd',
              serviceToken: FAKE_TOKEN,
              organizationKey: ORG_KEY.b64,
            }),
          },
        )
      ).status,
    ).toBe(503)
    expect(
      (
        await withEnv(
          { DOPPLER_TRANSPORT: dopplerMock.transport, DATA_ENCRYPTION_KEY: 'too-short' },
          `${basePath()}/${created.id}`,
          {
            method: 'PUT',
            headers: noDekHeaders,
            body: JSON.stringify({
              name: 'No DEK Update',
              dopplerProject: 'example-h2',
              dopplerConfig: 'prd',
            }),
          },
        )
      ).status,
    ).toBe(503)

    // Direct seal/open refuse missing DEK and refuse JWT_SECRET-sealed `v1.j.*` blobs.
    const envNoDek = { ...env, DATA_ENCRYPTION_KEY: undefined } as typeof env
    await expect(
      sealDopplerSecrets(envNoDek, created.id, {
        serviceToken: FAKE_TOKEN,
        organizationKey: ORG_KEY.b64,
      }),
    ).rejects.toBeInstanceOf(MissingDataEncryptionKeyError)

    const jwtSealed = await seal(
      envNoDek,
      dopplerSecretsPurpose(created.id),
      JSON.stringify({ serviceToken: FAKE_TOKEN, organizationKey: ORG_KEY.b64 }),
    )
    expect(jwtSealed.startsWith('v1.j.')).toBe(true)
    await expect(openDopplerSecrets(envWithDek(), created.id, jwtSealed)).rejects.toThrow(
      /DATA_ENCRYPTION_KEY/,
    )

    // Running sync without DATA_ENCRYPTION_KEY fails cleanly without touching secrets.
    const noDekRun = await syncDopplerConfig(envNoDek, await loadConfigRow(created.id), {
      trigger: 'manual',
    })
    expect(noDekRun.status).toBe('failed')
    expect(noDekRun.error).toContain('DATA_ENCRYPTION_KEY')

    await owner.call(`${basePath()}/${created.id}`, 'DELETE')
  })

  it('M1: stores per-config keyed HMAC-SHA256 value digests instead of unkeyed SHA-256', async () => {
    const cfg1 = await owner.json(basePath(), 'POST', {
      name: 'M1 Pair A',
      projectId: projectAId,
      dopplerProject: 'example-m1-a',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
      keyAllowlist: ['M1_FLAG'],
    })
    const cfg2 = await owner.json(basePath(), 'POST', {
      name: 'M1 Pair B',
      projectId: projectBId,
      dopplerProject: 'example-m1-b',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
      keyAllowlist: ['M1_FLAG'],
    })

    dopplerMock.setSecrets({ M1_FLAG: 'true' })
    expect((await owner.json(`${basePath()}/${cfg1.id}/sync`, 'POST')).status).toBe('succeeded')
    expect((await owner.json(`${basePath()}/${cfg2.id}/sync`, 'POST')).status).toBe('succeeded')

    const [item1] = await db
      .select()
      .from(schema.smDopplerSyncItems)
      .where(eq(schema.smDopplerSyncItems.syncConfigUuid, cfg1.id))
    const [item2] = await db
      .select()
      .from(schema.smDopplerSyncItems)
      .where(eq(schema.smDopplerSyncItems.syncConfigUuid, cfg2.id))
    const unkeyed = await sha256B64u('M1_FLAG\0true')

    expect(item1?.lastDopplerValueHash).toBeTruthy()
    expect(item2?.lastDopplerValueHash).toBeTruthy()
    expect(item1?.lastDopplerValueHash).not.toBe(unkeyed)
    expect(item2?.lastDopplerValueHash).not.toBe(unkeyed)
    // Different configs produce distinct HMAC digests for the identical key and value.
    expect(item1?.lastDopplerValueHash).not.toBe(item2?.lastDopplerValueHash)

    const expected1 = await dopplerValueHash(
      await deriveDopplerValueHashKey(envWithDek(), cfg1.id),
      'M1_FLAG',
      'true',
    )
    expect(item1?.lastDopplerValueHash).toBe(expected1)

    await owner.call(`${basePath()}/${cfg1.id}`, 'DELETE')
    await owner.call(`${basePath()}/${cfg2.id}`, 'DELETE')
  })

  it('M2: rejects wrong organisation key on create, update and before each sync run', async () => {
    // Create with wrong 64-byte key rejected with 400.
    const badCreate = await owner.call(basePath(), 'POST', {
      name: 'Wrong Key Create',
      projectId: projectBId,
      dopplerProject: 'example-m2',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: OTHER_KEY.b64,
    })
    expect(badCreate.status).toBe(400)

    const cfg = await owner.json(basePath(), 'POST', {
      name: 'M2 Valid Key',
      projectId: projectBId,
      dopplerProject: 'example-m2',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
    })

    // PUT replacing with wrong key rejected with 400.
    const badUpdate = await owner.call(`${basePath()}/${cfg.id}`, 'PUT', {
      name: 'M2 Valid Key',
      dopplerProject: 'example-m2',
      dopplerConfig: 'prd',
      organizationKey: OTHER_KEY.b64,
    })
    expect(badUpdate.status).toBe(400)

    // Corrupt stored org key directly in D1: sync fails before fetching or writing secrets.
    const wrongSealed = await sealDopplerSecrets(envWithDek(), cfg.id, {
      serviceToken: FAKE_TOKEN,
      organizationKey: OTHER_KEY.b64,
    })
    await db
      .update(schema.smDopplerSyncConfigs)
      .set({ sealedSecrets: wrongSealed })
      .where(eq(schema.smDopplerSyncConfigs.uuid, cfg.id))

    dopplerMock.calls.length = 0
    dopplerMock.setSecrets({ M2_MUST_NOT_WRITE: 'secret' })
    const failRun = await owner.json(`${basePath()}/${cfg.id}/sync`, 'POST')
    expect(failRun).toMatchObject({ status: 'failed', createdCount: 0, updatedCount: 0 })
    expect(failRun.error).toContain('target project')
    expect(dopplerMock.calls).toHaveLength(0)

    await owner.call(`${basePath()}/${cfg.id}`, 'DELETE')
  })

  it('M5: audits config create, update and delete in organisation events without secret data', async () => {
    const cfg = await owner.json(basePath(), 'POST', {
      name: 'M5 Audited',
      projectId: projectBId,
      dopplerProject: 'example-m5',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
    })
    expect(
      (
        await owner.call(`${basePath()}/${cfg.id}`, 'PUT', {
          name: 'M5 Audited Updated',
          dopplerProject: 'example-m5',
          dopplerConfig: 'prd',
        })
      ).status,
    ).toBe(200)
    expect((await owner.call(`${basePath()}/${cfg.id}`, 'DELETE')).status).toBe(200)

    const orgEventsRes = await owner.call(`/api/organizations/${orgId}/events`)
    expect(orgEventsRes.status).toBe(200)
    const orgEventsBody = (await orgEventsRes.json()) as { data: Array<Record<string, unknown>> }
    const types = orgEventsBody.data.map((e) => e.type)
    expect(types).toContain(DopplerSyncEventType.ConfigCreated)
    expect(types).toContain(DopplerSyncEventType.ConfigUpdated)
    expect(types).toContain(DopplerSyncEventType.ConfigDeleted)
    expect(JSON.stringify(orgEventsBody)).not.toContain(FAKE_TOKEN)
    expect(JSON.stringify(orgEventsBody)).not.toContain(ORG_KEY.b64)
  })

  it('M6: preserves omitted fields on partial PUT and clears nullable fields only on explicit null', async () => {
    const cfg = await owner.json(basePath(), 'POST', {
      name: 'M6 Partial PUT',
      projectId: projectBId,
      dopplerProject: 'example-m6',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
      enabled: false,
      includeDopplerMeta: true,
      keyPrefix: 'SVC_',
      keyAllowlist: ['SVC_A', 'SVC_B'],
      scheduleCron: '*/10 * * * *',
    })

    // Partial PUT omitting optional fields must preserve all stored values.
    const partial = await owner.json(`${basePath()}/${cfg.id}`, 'PUT', {
      name: 'M6 Renamed Only',
      dopplerProject: 'example-m6',
      dopplerConfig: 'prd',
    })
    expect(partial).toMatchObject({
      name: 'M6 Renamed Only',
      enabled: false,
      includeDopplerMeta: true,
      keyPrefix: 'SVC_',
      keyAllowlist: ['SVC_A', 'SVC_B'],
      scheduleCron: '*/10 * * * *',
      nextSyncDate: null,
    })

    // Explicit null clears nullable fields; explicit enabled: true enables sync.
    const cleared = await owner.json(`${basePath()}/${cfg.id}`, 'PUT', {
      name: 'M6 Cleared',
      dopplerProject: 'example-m6',
      dopplerConfig: 'prd',
      enabled: true,
      includeDopplerMeta: false,
      keyPrefix: null,
      keyAllowlist: null,
      scheduleCron: null,
    })
    expect(cleared).toMatchObject({
      name: 'M6 Cleared',
      enabled: true,
      includeDopplerMeta: false,
      keyPrefix: null,
      keyAllowlist: null,
      scheduleCron: null,
      nextSyncDate: null,
    })

    await owner.call(`${basePath()}/${cfg.id}`, 'DELETE')
  })

  it('H1: preserves concurrent local edits, trashes and moves racing between snapshot and batch, and archives live prior value on force', async () => {
    const raceProject = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await enc('Race Project'),
    })
    const cfg = await owner.json(basePath(), 'POST', {
      name: 'H1 Race Pair',
      projectId: raceProject.id,
      dopplerProject: 'example-h1',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
    })

    // Initial sync establishes 4 tracked secrets.
    dopplerMock.setSecrets({
      RACE_EDIT: 'v1',
      RACE_TRASH: 'v1',
      RACE_MOVE: 'v1',
      RACE_FORCE: 'v1',
    })
    expect((await owner.json(`${basePath()}/${cfg.id}/sync`, 'POST')).status).toBe('succeeded')
    const items = (await owner.json(`${basePath()}/${cfg.id}/items`)).data as Array<{
      dopplerKey: string
      secretId: string
    }>
    const idOf = (k: string) => {
      const found = items.find((i) => i.dopplerKey === k)
      if (!found) throw new Error(`Missing Doppler sync item ${k}`)
      return found.secretId
    }

    // Put RACE_FORCE into conflict beforehand with 'local-before-race'.
    expect(
      (
        await owner.call(`/api/secrets/${idOf('RACE_FORCE')}`, 'PUT', {
          key: await enc('RACE_FORCE'),
          value: await enc('local-before-race'),
          note: await enc(''),
          projectIds: [raceProject.id],
        })
      ).status,
    ).toBe(200)

    // Doppler updates all 4 keys; right before batch 1 commits, interleave concurrent local edits:
    // - RACE_EDIT is edited locally to 'local-race-winner'
    // - RACE_TRASH is soft-deleted locally
    // - RACE_MOVE is moved to projectBId
    // - RACE_FORCE (being forced) is edited right before overwrite to 'local-last-second'
    dopplerMock.setSecrets({
      RACE_EDIT: 'doppler-v2-must-not-win',
      RACE_TRASH: 'doppler-v2-must-not-restore',
      RACE_MOVE: 'doppler-v2-must-not-pull-back',
      RACE_FORCE: 'doppler-v2-forced',
    })

    const hookedDb = hookBatch(1, async () => {
      expect(
        (
          await owner.call(`/api/secrets/${idOf('RACE_EDIT')}`, 'PUT', {
            key: await enc('RACE_EDIT'),
            value: await enc('local-race-winner'),
            note: await enc('concurrent local edit'),
            projectIds: [raceProject.id],
          })
        ).status,
      ).toBe(200)
      expect((await owner.call('/api/secrets/delete', 'POST', [idOf('RACE_TRASH')])).status).toBe(
        200,
      )
      expect(
        (
          await owner.call(`/api/secrets/${idOf('RACE_MOVE')}`, 'PUT', {
            key: await enc('RACE_MOVE'),
            value: await enc('v1'),
            note: await enc('moved concurrently'),
            projectIds: [projectBId],
          })
        ).status,
      ).toBe(200)
      expect(
        (
          await owner.call(`/api/secrets/${idOf('RACE_FORCE')}`, 'PUT', {
            key: await enc('RACE_FORCE'),
            value: await enc('local-last-second'),
            note: await enc('last second edit'),
            projectIds: [raceProject.id],
          })
        ).status,
      ).toBe(200)
    })

    const run = await syncDopplerConfig(envWithDek({ DB: hookedDb }), await loadConfigRow(cfg.id), {
      trigger: 'manual',
      triggeredByUserUuid: owner.uuid,
      forceOverwriteKeys: ['RACE_FORCE'],
    })

    expect(run).toMatchObject({
      status: 'succeeded_with_conflicts',
      updatedCount: 0,
      overwrittenCount: 1,
      conflictCount: 3,
    })
    const conflictsByKey = new Map(run.conflicts.map((c) => [c.dopplerKey, c]))
    expect(conflictsByKey.get('RACE_EDIT')?.reason).toBe('locally_edited')
    expect(conflictsByKey.get('RACE_TRASH')?.reason).toBe('locally_deleted')
    expect(conflictsByKey.get('RACE_MOVE')?.reason).toBe('locally_moved')

    // 1. Concurrent edit preserved, no Doppler SecretEdited event emitted for RACE_EDIT.
    const editSecret = await owner.json(`/api/secrets/${idOf('RACE_EDIT')}`)
    expect(await dec(editSecret.value)).toBe('local-race-winner')
    const editDopplerEvents = await db
      .select()
      .from(schema.events)
      .where(
        and(
          eq(schema.events.secretUuid, idOf('RACE_EDIT')),
          eq(schema.events.eventType, EventType.SecretEdited),
          eq(schema.events.systemUser, EventSystemUser.DopplerSync),
        ),
      )
    expect(editDopplerEvents).toHaveLength(0)

    // 2. Concurrent trash preserved.
    const [trashRow] = await db
      .select()
      .from(schema.smSecrets)
      .where(eq(schema.smSecrets.uuid, idOf('RACE_TRASH')))
    expect(trashRow?.deletedAt).not.toBeNull()
    expect(await dec(trashRow?.value ?? '')).toBe('v1')

    // 3. Concurrent move preserved.
    const moveLinks = await db
      .select()
      .from(schema.smSecretsProjects)
      .where(eq(schema.smSecretsProjects.secretUuid, idOf('RACE_MOVE')))
    expect(moveLinks.map((l) => l.projectUuid)).toEqual([projectBId])

    // 4. Forced write applied Doppler value AND archived the true live value ('local-last-second').
    const forcedSecret = await owner.json(`/api/secrets/${idOf('RACE_FORCE')}`)
    expect(await dec(forcedSecret.value)).toBe('doppler-v2-forced')
    const forcedVersions = await db
      .select()
      .from(schema.smSecretVersions)
      .where(eq(schema.smSecretVersions.secretUuid, idOf('RACE_FORCE')))
    const forcedVersionValues = await Promise.all(forcedVersions.map((v) => dec(v.value)))
    expect(forcedVersionValues).toContain('local-last-second')

    await owner.call(`${basePath()}/${cfg.id}`, 'DELETE')
  })

  it('M3: never regresses secrets_revision_date during sweep and bumps + reports true partial counts on batch failure', async () => {
    const m3Project = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await enc('M3 Revision Project'),
    })
    const cfg = await owner.json(basePath(), 'POST', {
      name: 'M3 Sweep Pair',
      projectId: m3Project.id,
      dopplerProject: 'example-m3',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
      scheduleCron: '* * * * *',
      enabled: true,
    })

    // Seed initial secret and make config due.
    const mock = createDopplerMock({ M3_KEY: 'v1' })
    await syncDopplerConfig(
      envWithDek({ DOPPLER_TRANSPORT: mock.transport }),
      await loadConfigRow(cfg.id),
      { trigger: 'manual' },
    )
    const otherSecret = await owner.json(`/api/organizations/${orgId}/secrets`, 'POST', {
      key: await enc('M3_CONCURRENT_OTHER'),
      value: await enc('b1'),
      note: await enc(''),
      projectIds: [m3Project.id],
    })
    await db
      .update(schema.smDopplerSyncConfigs)
      .set({ nextSyncAt: 1 })
      .where(eq(schema.smDopplerSyncConfigs.uuid, cfg.id))

    // During Doppler fetch, advance time, record client sync timestamp, and write another secret.
    let clientSyncIso = ''
    mock.setResponse(async () => {
      await new Promise((r) => setTimeout(r, 30))
      clientSyncIso = new Date().toISOString()
      await new Promise((r) => setTimeout(r, 30))
      await owner.call(`/api/secrets/${otherSecret.id}`, 'PUT', {
        key: await enc('M3_CONCURRENT_OTHER'),
        value: await enc('b2'),
        note: await enc(''),
        projectIds: [m3Project.id],
      })
      return Response.json({ M3_KEY: 'v2-rotated' })
    })

    const ran = await sweepDopplerSyncs(envWithDek({ DOPPLER_TRANSPORT: mock.transport }))
    expect(ran).toBe(1)
    const smSync = await owner.json(
      `/api/organizations/${orgId}/secrets/sync?lastSyncedDate=${encodeURIComponent(clientSyncIso)}`,
    )
    expect(smSync.hasChanges).toBe(true)

    // Partial batch failure with 30 new secrets (splits across 2 D1 batches): batch 1 commits and
    // bumps secrets_revision_date; batch 2 throws; failed run records true committed createdCount.
    const partialProject = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await enc('M3 Partial Project'),
    })
    const partialCfg = await owner.json(basePath(), 'POST', {
      name: 'M3 Partial Pair',
      projectId: partialProject.id,
      dopplerProject: 'example-m3-partial',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
    })
    const beforeRev =
      (
        await db
          .select({ rev: schema.organizations.secretsRevisionDate })
          .from(schema.organizations)
          .where(eq(schema.organizations.uuid, orgId))
      )[0]?.rev ?? 0

    // Ensure commit timestamp is strictly greater than beforeRev.
    await new Promise((r) => setTimeout(r, 5))
    const thirtySecrets = Object.fromEntries(Array.from({ length: 30 }, (_, i) => [`P_${i}`, 'v']))
    dopplerMock.setSecrets(thirtySecrets)
    const failSecondBatch = hookBatch(2, async () => {
      throw new Error('simulated transient D1 batch failure')
    })
    const failRun = await syncDopplerConfig(
      envWithDek({ DB: failSecondBatch }),
      await loadConfigRow(partialCfg.id),
      { trigger: 'manual' },
    )
    const afterRev =
      (
        await db
          .select({ rev: schema.organizations.secretsRevisionDate })
          .from(schema.organizations)
          .where(eq(schema.organizations.uuid, orgId))
      )[0]?.rev ?? 0
    const writtenLinks = await db
      .select()
      .from(schema.smSecretsProjects)
      .where(eq(schema.smSecretsProjects.projectUuid, partialProject.id))

    expect(failRun.status).toBe('failed')
    expect(writtenLinks.length).toBeGreaterThan(0)
    expect(writtenLinks.length).toBeLessThan(30)
    expect(failRun.createdCount).toBe(writtenLinks.length)
    expect(afterRev).toBeGreaterThan(beforeRev)

    await owner.call(`${basePath()}/${cfg.id}`, 'DELETE')
    await owner.call(`${basePath()}/${partialCfg.id}`, 'DELETE')
  })

  it('M4: reloads config after acquiring lease, guards reseal against concurrent rotation, and releases lease by owner token', async () => {
    const m4Project = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await enc('M4 Lease Project'),
    })
    const cfg = await owner.json(basePath(), 'POST', {
      name: 'M4 Pair',
      projectId: m4Project.id,
      dopplerProject: 'example-m4',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
      scheduleCron: '* * * * *',
      enabled: true,
    })

    // 1. Stale row says enabled + due, but live DB was disabled before lease acquisition.
    await db
      .update(schema.smDopplerSyncConfigs)
      .set({ nextSyncAt: Date.now() - 1000 })
      .where(eq(schema.smDopplerSyncConfigs.uuid, cfg.id))
    const staleEnabledRow = await loadConfigRow(cfg.id)
    await owner.call(`${basePath()}/${cfg.id}`, 'PUT', {
      name: 'M4 Pair',
      dopplerProject: 'example-m4',
      dopplerConfig: 'prd',
      enabled: false,
    })
    dopplerMock.calls.length = 0
    await expect(
      syncDopplerConfig(envWithDek(), staleEnabledRow, { trigger: 'scheduled' }),
    ).rejects.toBeInstanceOf(DopplerSyncSkippedError)
    expect(dopplerMock.calls).toHaveLength(0)
    expect((await loadConfigRow(cfg.id)).leaseOwner).toBeNull()

    // 2. Stale row had no allowlist, but live DB was updated with allowlist before lease.
    await owner.call(`${basePath()}/${cfg.id}`, 'PUT', {
      name: 'M4 Pair',
      dopplerProject: 'example-m4',
      dopplerConfig: 'prd',
      enabled: true,
      keyAllowlist: ['ALLOWED_ONLY'],
    })
    dopplerMock.setSecrets({ ALLOWED_ONLY: 'yes', BLOCKED_KEY: 'no' })
    const reloadRun = await syncDopplerConfig(envWithDek(), staleEnabledRow, { trigger: 'manual' })
    expect(reloadRun).toMatchObject({ status: 'succeeded', createdCount: 1 })

    // 3. Concurrent credential rotation and schedule edit during Doppler fetch are preserved.
    const rotatedMock = createDopplerMock()
    rotatedMock.setResponse(async () => {
      // Owner rotates token to FAKE_TOKEN_2 and disables scheduled sync while the run is in flight.
      const rot = await owner.call(`${basePath()}/${cfg.id}`, 'PUT', {
        name: 'M4 Pair',
        dopplerProject: 'example-m4',
        dopplerConfig: 'prd',
        serviceToken: FAKE_TOKEN_2,
        enabled: false,
      })
      expect(rot.status).toBe(200)
      return Response.json({ ALLOWED_ONLY: 'yes' })
    })
    const rotatedEnv = envWithDek({ DOPPLER_TRANSPORT: rotatedMock.transport })
    await db
      .update(schema.smDopplerSyncConfigs)
      .set({ nextSyncAt: Date.now() - 1000 })
      .where(eq(schema.smDopplerSyncConfigs.uuid, cfg.id))
    await syncDopplerConfig(rotatedEnv, await loadConfigRow(cfg.id), { trigger: 'scheduled' })
    const afterRotateRow = await loadConfigRow(cfg.id)
    const afterReseal = await openDopplerSecrets(rotatedEnv, cfg.id, afterRotateRow.sealedSecrets)
    expect(afterReseal.serviceToken).toBe(FAKE_TOKEN_2)
    // Concurrent disable during scheduled run must keep nextSyncAt null (not overwrite it).
    expect(afterRotateRow.enabled).toBe(false)
    expect(afterRotateRow.nextSyncAt).toBeNull()

    // 4. Stale worker must NOT clear a lease that another owner took over.
    const stolenLeaseUntil = Date.now() + 300_000
    const hijackMock = createDopplerMock()
    hijackMock.setResponse(async () => {
      await db
        .update(schema.smDopplerSyncConfigs)
        .set({ leaseOwner: 'other-worker-token', leaseUntil: stolenLeaseUntil })
        .where(eq(schema.smDopplerSyncConfigs.uuid, cfg.id))
      return Response.json({ ALLOWED_ONLY: 'yes' })
    })
    await expect(
      syncDopplerConfig(
        envWithDek({ DOPPLER_TRANSPORT: hijackMock.transport }),
        await loadConfigRow(cfg.id),
        { trigger: 'manual' },
      ),
    ).rejects.toThrow(/lease expired/)
    const afterHijack = await loadConfigRow(cfg.id)
    expect(afterHijack.leaseOwner).toBe('other-worker-token')
    expect(afterHijack.leaseUntil).toBe(stolenLeaseUntil)

    await owner.call(`${basePath()}/${cfg.id}`, 'DELETE')
  })

  it('L2: enforces fetch timeout through full body read and caps oversized Doppler responses', async () => {
    const cfg = await owner.json(basePath(), 'POST', {
      name: 'L2 Limits Pair',
      projectId: projectBId,
      dopplerProject: 'example-l2',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
    })

    // 1. Streaming body that stalls past timeout fails cleanly with timeout error.
    const slowMock = createDopplerMock()
    slowMock.setResponse(
      () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode('{"SLOW":'))
              // Never close; reader must abort when timeout fires.
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    )
    const timeoutRun = await syncDopplerConfig(
      envWithDek({ DOPPLER_TRANSPORT: slowMock.transport }),
      await loadConfigRow(cfg.id),
      { trigger: 'manual', timeoutMs: 80 },
    )
    expect(timeoutRun.status).toBe('failed')
    expect(timeoutRun.error).toContain('10 seconds')

    // 2. Oversized chunked response without Content-Length fails cleanly with size cap error.
    const bigMock = createDopplerMock()
    bigMock.setResponse(
      () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode(JSON.stringify({ BIG: 'x'.repeat(256) })))
              controller.close()
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    )
    const bigRun = await syncDopplerConfig(
      envWithDek({ DOPPLER_TRANSPORT: bigMock.transport }),
      await loadConfigRow(cfg.id),
      { trigger: 'manual', maxResponseBytes: 128 },
    )
    expect(bigRun.status).toBe('failed')
    expect(bigRun.error).toContain('maximum allowed size')

    await owner.call(`${basePath()}/${cfg.id}`, 'DELETE')
  })

  it('L6: handles config deletion during an active run gracefully without a 500 FK error', async () => {
    const cfg = await owner.json(basePath(), 'POST', {
      name: 'L6 Deleted Mid-Run',
      projectId: projectBId,
      dopplerProject: 'example-l6',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
    })

    dopplerMock.setResponse(async () => {
      expect((await owner.call(`${basePath()}/${cfg.id}`, 'DELETE')).status).toBe(200)
      return Response.json({ ORPHAN_KEY: 'must-not-write' })
    })

    const res = await owner.call(`${basePath()}/${cfg.id}/sync`, 'POST')
    expect(res.status).toBe(404)

    const runs = await db
      .select()
      .from(schema.smDopplerSyncRuns)
      .where(eq(schema.smDopplerSyncRuns.syncConfigUuid, cfg.id))
    expect(runs).toHaveLength(0)
  })

  it('F-12: allows an Owner to replace Doppler credentials after a DATA_ENCRYPTION_KEY change', async () => {
    const cfg = await owner.json(basePath(), 'POST', {
      name: 'F-12 Key Rotation Repair',
      projectId: projectBId,
      dopplerProject: 'example-f12',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
    })

    // Sync once so item links and run history exist and must survive credential repair.
    dopplerMock.setSecrets({ F12_SECRET: 'initial-value' })
    const initialRun = await owner.json(`${basePath()}/${cfg.id}/sync`, 'POST')
    expect(initialRun.status).toBe('succeeded')
    expect(initialRun.createdCount).toBe(1)

    // Simulate a DATA_ENCRYPTION_KEY rotation without DATA_ENCRYPTION_KEY_PREVIOUS.
    const oldKeyEnv = {
      ...env,
      DATA_ENCRYPTION_KEY: 'rotated-out-data-encryption-key-0123456789abcdef',
    } as typeof env
    const unreadable = await sealDopplerSecrets(oldKeyEnv, cfg.id, {
      serviceToken: FAKE_TOKEN,
      organizationKey: ORG_KEY.b64,
    })
    await db
      .update(schema.smDopplerSyncConfigs)
      .set({ sealedSecrets: unreadable })
      .where(eq(schema.smDopplerSyncConfigs.uuid, cfg.id))

    // PUT omitting both credentials returns 400 (not 500) naming both missing fields.
    const noCredsRes = await owner.call(`${basePath()}/${cfg.id}`, 'PUT', {
      name: 'F-12 Key Rotation Repair',
      dopplerProject: 'example-f12',
      dopplerConfig: 'prd',
    })
    expect(noCredsRes.status).toBe(400)
    const noCredsBody = (await noCredsRes.json()) as {
      validationErrors: Record<string, string[]>
    }
    expect(noCredsBody.validationErrors).toHaveProperty('serviceToken')
    expect(noCredsBody.validationErrors).toHaveProperty('organizationKey')

    // PUT supplying only one credential returns 400 naming the still-missing field.
    const partialRes = await owner.call(`${basePath()}/${cfg.id}`, 'PUT', {
      name: 'F-12 Key Rotation Repair',
      dopplerProject: 'example-f12',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN_2,
    })
    expect(partialRes.status).toBe(400)
    const partialBody = (await partialRes.json()) as {
      validationErrors: Record<string, string[]>
    }
    expect(partialBody.validationErrors).not.toHaveProperty('serviceToken')
    expect(partialBody.validationErrors).toHaveProperty('organizationKey')

    // Non-owner admin still cannot replace credentials (403).
    const adminRepair = await smAdmin.call(`${basePath()}/${cfg.id}`, 'PUT', {
      name: 'F-12 Key Rotation Repair',
      dopplerProject: 'example-f12',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN_2,
      organizationKey: ORG_KEY.b64,
    })
    expect(adminRepair.status).toBe(403)

    // Owner supplying replacement credentials repairs the config under the new key without
    // opening the unreadable blob, preserving item links and run history.
    const repairRes = await owner.call(`${basePath()}/${cfg.id}`, 'PUT', {
      name: 'F-12 Key Rotation Repaired',
      dopplerProject: 'example-f12',
      dopplerConfig: 'prd',
      serviceToken: FAKE_TOKEN_2,
      organizationKey: ORG_KEY.b64,
    })
    expect(repairRes.status).toBe(200)

    const itemsAfterRepair = await owner.json(`${basePath()}/${cfg.id}/items`)
    expect(itemsAfterRepair.data).toHaveLength(1)
    expect(itemsAfterRepair.data[0].dopplerKey).toBe('F12_SECRET')

    // Subsequent sync succeeds using the replacement service token.
    dopplerMock.calls.length = 0
    dopplerMock.setSecrets({ F12_SECRET: 'updated-after-repair' })
    const afterRun = await owner.json(`${basePath()}/${cfg.id}/sync`, 'POST')
    expect(afterRun.status).toBe('succeeded')
    expect(afterRun.updatedCount).toBe(1)
    expect(dopplerMock.calls.at(-1)?.authorization).toBe(`Bearer ${FAKE_TOKEN_2}`)

    await owner.call(`${basePath()}/${cfg.id}`, 'DELETE')
  })
})
