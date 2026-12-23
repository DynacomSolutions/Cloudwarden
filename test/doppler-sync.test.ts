// Doppler inbound sync tests for Secrets Manager (mo-fd4hu9):
// encryption compatibility, config CRUD, RBAC, initial pull, idempotency, conflict/divergence
// protection, explicit force-overwrite, upstream removal, error handling, cron sweep and OpenAPI.
import { env } from 'cloudflare:workers'
import { and, eq } from 'drizzle-orm'
import { beforeAll, describe, expect, it } from 'vitest'
import { createDb, schema } from '../src/db'
import { EventSystemUser, EventType } from '../src/orgs/constants'
import { scheduled } from '../src/scheduled'
import { sweepDopplerSyncs } from '../src/sm/doppler'
import { decryptType2, encryptType2, parseOrgKey } from '../src/sm/encstring'
import { authed, form } from './helpers'
import { type Actor, actor, addMember, createOrg } from './org-helpers'
import { findOperation, responseErrors } from './spec'

const NIL = '00000000-0000-4000-8000-000000000000'
const FAKE_TOKEN = 'dp.st.prd.example_readonly_token_0001'
const FAKE_TOKEN_2 = 'dp.st.stg.example_readonly_token_0002'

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
  const over = { DOPPLER_TRANSPORT: dopplerMock.transport }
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
    const ran = await sweepDopplerSyncs({ ...env, DOPPLER_TRANSPORT: mock.transport }, { now })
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
      { ...env, DOPPLER_TRANSPORT: mock.transport },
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
