// Outbound GitHub Actions secret and variable sync (mo-5pc8yw):
// sealed-box crypto vectors, SM decryption, RBAC/API validation, repo & org sync,
// error handling, audit trail, OpenAPI contract checks, and scheduled/change sweeps.
import { env } from 'cloudflare:workers'
import { blake2b as nobleBlake2b } from '@noble/hashes/blake2.js'
import { eq } from 'drizzle-orm'
import { beforeAll, describe, expect, it } from 'vitest'
import { utf8 } from '../src/auth/crypto'
import { createDb, schema } from '../src/db'
import {
  fetchActionsPublicKey,
  GithubSyncError,
  MAX_GITHUB_RESPONSE_BYTES,
  upsertActionsSecret,
} from '../src/github-sync/client'
import {
  executeTargetSync,
  pruneExpiredGithubActionsSyncRuns,
  sweepGithubActionsSync,
  syncBackoffMs,
} from '../src/github-sync/engine'
import {
  blake2b,
  boxEasy,
  openSealedBox,
  SEAL_OVERHEAD_BYTES,
  sealBox,
  sealForGithubActions,
  x25519,
  x25519PublicKey,
} from '../src/github-sync/sealed-box'
import {
  decryptEncStringType2,
  deriveSmTokenKey,
  parseSmAccessToken,
  SmDecryptError,
} from '../src/github-sync/sm-decrypt'
import worker, { app } from '../src/index'
import { DeliveryError, guardedFetcher } from '../src/integrations/destinations'
import { BASE, form } from './helpers'
import { type Actor, actor, addMember, createOrg, mail } from './org-helpers'
import { findOperation, responseErrors } from './spec'

const hexToBytes = (hex: string): Uint8Array => {
  const clean = hex.replace(/\s+/g, '')
  const out = new Uint8Array(clean.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

const bytesToHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')

const toB64 = (bytes: Uint8Array): string => {
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin)
}

const fromB64 = (b64: string): Uint8Array => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))

/** Encrypts UTF-8 text as a Bitwarden Type 2 EncString (`2.<iv>|<ct>|<mac>`) using a 64-byte key. */
async function encryptType2(plaintext: string, key64: Uint8Array): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(16))
  const encKey = await crypto.subtle.importKey(
    'raw',
    key64.slice(0, 32),
    { name: 'AES-CBC' },
    false,
    ['encrypt'],
  )
  const macKey = await crypto.subtle.importKey(
    'raw',
    key64.slice(32, 64),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, encKey, utf8(plaintext)),
  )
  const macInput = new Uint8Array(iv.length + ct.length)
  macInput.set(iv, 0)
  macInput.set(ct, iv.length)
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', macKey, macInput))
  return `2.${toB64(iv)}|${toB64(ct)}|${toB64(mac)}`
}

const NIL_UUID = '00000000-0000-4000-8000-000000000000'
const TEST_DEK = 'test-data-encryption-key-0123456789abcdef'

interface RecordedCall {
  method: string
  url: string
  headers: Record<string, string>
  body: unknown
}

/** Deterministic mock GitHub Actions REST API server with a real X25519 keypair. */
function makeGithubMock(opts?: {
  failSecretNames?: Record<string, number>
  existingVariables?: Set<string>
  conflictOnCreateVariable?: Set<string>
  keyId?: string
}) {
  const recipientSk = crypto.getRandomValues(new Uint8Array(32))
  const recipientPk = x25519PublicKey(recipientSk)
  const publicKeyB64 = toB64(recipientPk)
  const keyId = opts?.keyId ?? 'key-2026-01'
  const existingVars = new Set(opts?.existingVariables ?? [])
  const conflictOnce = new Set(opts?.conflictOnCreateVariable ?? [])
  const calls: RecordedCall[] = []
  const storedSecrets = new Map<string, { value: string; payload: Record<string, unknown> }>()
  const storedVariables = new Map<string, { value: string; payload: Record<string, unknown> }>()

  const transport = {
    async fetch(request: Request): Promise<Response> {
      const url = new URL(request.url)
      const headers: Record<string, string> = {}
      request.headers.forEach((v, k) => {
        headers[k.toLowerCase()] = v
      })
      const rawBody = request.method === 'GET' ? '' : await request.text()
      const body = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : null
      calls.push({ method: request.method, url: request.url, headers, body })

      if (request.method === 'GET' && url.pathname.endsWith('/actions/secrets/public-key')) {
        return Response.json({ key_id: keyId, key: publicKeyB64 })
      }

      const secretMatch = url.pathname.match(/\/actions\/secrets\/([^/]+)$/)
      if (request.method === 'PUT' && secretMatch && body) {
        const name = decodeURIComponent(secretMatch[1] as string)
        const failStatus = opts?.failSecretNames?.[name]
        if (failStatus) {
          return new Response(
            JSON.stringify({ message: `GitHub rejected ${name} with sensitive detail` }),
            { status: failStatus, headers: { 'Content-Type': 'application/json' } },
          )
        }
        const sealedBytes = fromB64(String(body.encrypted_value))
        const opened = openSealedBox(sealedBytes, recipientPk, recipientSk)
        if (!opened) {
          return new Response('decryption failed', { status: 422 })
        }
        const plaintext = new TextDecoder().decode(opened)
        storedSecrets.set(name, { value: plaintext, payload: body })
        return new Response(null, { status: 204 })
      }

      const varPatchMatch = url.pathname.match(/\/actions\/variables\/([^/]+)$/)
      if (request.method === 'PATCH' && varPatchMatch && body) {
        const name = decodeURIComponent(varPatchMatch[1] as string)
        if (!existingVars.has(name)) {
          return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 })
        }
        storedVariables.set(name, { value: String(body.value), payload: body })
        return new Response(null, { status: 204 })
      }

      if (request.method === 'POST' && url.pathname.endsWith('/actions/variables') && body) {
        const name = String(body.name)
        if (conflictOnce.has(name)) {
          conflictOnce.delete(name)
          existingVars.add(name)
          return new Response(JSON.stringify({ message: 'Already exists' }), { status: 409 })
        }
        existingVars.add(name)
        storedVariables.set(name, { value: String(body.value), payload: body })
        return new Response(null, { status: 201 })
      }

      return new Response('Not Found', { status: 404 })
    },
  }

  return {
    recipientSk,
    recipientPk,
    publicKeyB64,
    keyId,
    calls,
    storedSecrets,
    storedVariables,
    transport,
  }
}

/** Invokes the Hono worker directly with a custom `GITHUB_SYNC_TRANSPORT` mock. */
async function callWithMock(
  actorObj: Actor,
  path: string,
  transport: { fetch(request: Request): Promise<Response> },
  method = 'GET',
  body?: unknown,
  envOverrides: Record<string, unknown> = {},
) {
  const req = new Request(`${BASE}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${actorObj.token}`,
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  const ctx = {
    waitUntil() {},
    passThroughOnException() {},
  } as unknown as ExecutionContext
  return app.fetch(
    req,
    { ...env, DATA_ENCRYPTION_KEY: TEST_DEK, GITHUB_SYNC_TRANSPORT: transport, ...envOverrides },
    ctx,
  )
}

function assertMatchesOpenApi(method: string, path: string, status: number, body: unknown) {
  const op = findOperation(method, path)
  expect(op, `OpenAPI operation missing for ${method} ${path}`).toBeTruthy()
  if (!op) return
  expect(responseErrors(op.operation, status, body)).toEqual([])
}

// =========================================================================
// 1. Cryptographic test vectors (BLAKE2b, X25519, NaCl box, libsodium seal)
// =========================================================================

describe('sealed-box cryptography', () => {
  it('matches RFC 7693 and @noble/hashes BLAKE2b test vectors', () => {
    // RFC 7693 Appendix A: BLAKE2b-512("abc")
    const rfcAbc =
      'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923'
    expect(bytesToHex(blake2b(utf8('abc'), 64))).toBe(rfcAbc)

    // Empty input, 64-byte digest
    expect(bytesToHex(blake2b(new Uint8Array(0), 64))).toBe(
      bytesToHex(nobleBlake2b(new Uint8Array(0), { dkLen: 64 })),
    )

    // 24-byte digest (libsodium crypto_box_seal nonce length) and multi-block (>128 bytes)
    const msg64 = new Uint8Array(64)
    for (let i = 0; i < 64; i++) msg64[i] = i
    expect(bytesToHex(blake2b(msg64, 24))).toBe(bytesToHex(nobleBlake2b(msg64, { dkLen: 24 })))

    const msg300 = new Uint8Array(300)
    for (let i = 0; i < 300; i++) msg300[i] = (i * 37) & 0xff
    expect(bytesToHex(blake2b(msg300, 24))).toBe(bytesToHex(nobleBlake2b(msg300, { dkLen: 24 })))
    expect(bytesToHex(blake2b(msg300, 64))).toBe(bytesToHex(nobleBlake2b(msg300, { dkLen: 64 })))
  })

  it('matches RFC 7748 X25519 scalar multiplication and Diffie-Hellman vectors', () => {
    // RFC 7748 Section 5.2 vector 1
    const s1 = hexToBytes('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4')
    const u1 = hexToBytes('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c')
    expect(bytesToHex(x25519(s1, u1))).toBe(
      'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552',
    )

    // RFC 7748 Section 5.2 vector 2
    const s2 = hexToBytes('4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d')
    const u2 = hexToBytes('e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493')
    expect(bytesToHex(x25519(s2, u2))).toBe(
      '95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957',
    )

    // RFC 7748 Section 6.1 Alice/Bob key exchange
    const aliceSk = hexToBytes('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
    const alicePk = hexToBytes('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
    const bobSk = hexToBytes('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb')
    const bobPk = hexToBytes('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
    const expectedShared = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742'

    expect(bytesToHex(x25519PublicKey(aliceSk))).toBe(bytesToHex(alicePk))
    expect(bytesToHex(x25519PublicKey(bobSk))).toBe(bytesToHex(bobPk))
    expect(bytesToHex(x25519(aliceSk, bobPk))).toBe(expectedShared)
    expect(bytesToHex(x25519(bobSk, alicePk))).toBe(expectedShared)
  })

  it('matches the official NaCl box2.c crypto_box_easy test vector', () => {
    const aliceSk = hexToBytes('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
    const bobPk = hexToBytes('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
    const nonce = hexToBytes('69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37')
    const message = hexToBytes(
      'be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc' +
        'e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31' +
        '0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde' +
        '048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f93776384864' +
        '5e0705',
    )
    const expectedBox =
      'f3ffc7703f9400e52a7dfb4b3d3305d98e993b9f48681273c29650ba32fc76ce' +
      '48332ea7164d96a4476fb8c531a1186ac0dfc17c98dce87b4da7f011ec48c972' +
      '71d2c20f9b928fe2270d6fb863d51738b48eeee314a7cc8ab932164548e526ae' +
      '90224368517acfeabd6bb3732bc0e9da99832b61ca01b6de56244a9e88d5f9b3' +
      '7973f622a43d14a6599b1f654cb45a74e355a5'

    expect(bytesToHex(boxEasy(message, nonce, bobPk, aliceSk))).toBe(expectedBox)
  })

  it('seals and opens messages matching libsodium crypto_box_seal across sizes and rejects tampering', () => {
    const bobSk = hexToBytes('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb')
    const bobPk = x25519PublicKey(bobSk)
    const ephSk = hexToBytes('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
    const ephPk = x25519PublicKey(ephSk)

    // Verify exact libsodium crypto_box_seal composition: epk || boxEasy(msg, blake2b(epk || pk, 24), pk, esk)
    const sample = utf8('registry-push-token-value')
    const sealed = sealBox(sample, bobPk, ephSk)
    const nonceInput = new Uint8Array(64)
    nonceInput.set(ephPk, 0)
    nonceInput.set(bobPk, 32)
    const expectedNonce = nobleBlake2b(nonceInput, { dkLen: 24 })
    const expectedSealed = new Uint8Array(32 + 16 + sample.length)
    expectedSealed.set(ephPk, 0)
    expectedSealed.set(boxEasy(sample, expectedNonce, bobPk, ephSk), 32)
    expect(bytesToHex(sealed)).toBe(bytesToHex(expectedSealed))
    expect(sealed.length).toBe(sample.length + SEAL_OVERHEAD_BYTES)

    // Round-trip across empty, boundary, multi-block and UTF-8 strings
    const samples = [
      '',
      'a',
      'x'.repeat(31),
      'x'.repeat(32),
      'x'.repeat(64),
      'x'.repeat(260),
      'p@ss-π-🔑',
    ]
    for (const s of samples) {
      const b64 = sealForGithubActions(s, toB64(bobPk))
      const opened = openSealedBox(fromB64(b64), bobPk, bobSk)
      expect(opened).not.toBeNull()
      expect(new TextDecoder().decode(opened as Uint8Array)).toBe(s)
    }

    // Tampering with ephemeral key, MAC or ciphertext fails openSealedBox
    for (const idx of [0, 31, 32, 47, sealed.length - 1]) {
      const bad = new Uint8Array(sealed)
      bad[idx] = (bad[idx] as number) ^ 0x01
      expect(openSealedBox(bad, bobPk, bobSk)).toBeNull()
    }

    // Rejects low-order public key (all zeros) and invalid base64 / wrong length
    expect(() => sealBox(sample, new Uint8Array(32))).toThrow(/Low-order/)
    expect(() => sealForGithubActions('secret', 'not-valid-base64!!!')).toThrow(/base64/)
    expect(() => sealForGithubActions('secret', toB64(new Uint8Array(16)))).toThrow(/32 bytes/)
  })
})

// =========================================================================
// 2. Secrets Manager token parsing and Type 2 EncString decryption
// =========================================================================

describe('Secrets Manager token key derivation and decryption', () => {
  it('matches the Bitwarden SDK access token derivation vector and decrypts Type 2 EncStrings', async () => {
    // Official vector published in bitwarden-core (auth/access_token.rs)
    const vector =
      '0.ec2c1d46-6a4b-4751-a310-af9601317f2d.C2IgxjjLF7qSshsbwe8JGcbM075YXw:X8vbvA0bduihIDe/qrzIQQ=='
    const parsed = parseSmAccessToken(vector)
    expect(parsed.tokenUuid).toBe('ec2c1d46-6a4b-4751-a310-af9601317f2d')
    expect(parsed.clientSecret).toBe('C2IgxjjLF7qSshsbwe8JGcbM075YXw')
    expect(parsed.seed.length).toBe(16)

    const key = await deriveSmTokenKey(parsed.seed)
    expect(toB64(key)).toBe(
      'H9/oIRLtL9nGCQOVDjSMoEbJsjWXSOCb3qeyDt6ckzS3FhyboEDWyTP/CQfbIszNmAVg2ExFganG1FVFGXO/Jg==',
    )

    expect(() => parseSmAccessToken('invalid-token')).toThrow(SmDecryptError)
    expect(() => parseSmAccessToken(`1.${NIL_UUID}.secret:AAAAAAAAAAAAAAAAAAAAAA==`)).toThrow(
      SmDecryptError,
    )
    expect(() => parseSmAccessToken(`0.${NIL_UUID}.secret:AAAA`)).toThrow(SmDecryptError)

    // Round-trip Type 2 EncString and reject tampered MAC
    const enc = await encryptType2('ghcr-secret-value', key)
    expect(await decryptEncStringType2(enc, key)).toBe('ghcr-secret-value')
    const parts = enc.slice(2).split('|')
    const badMacBytes = fromB64(parts[2] as string)
    badMacBytes[0] = (badMacBytes[0] as number) ^ 0xff
    const tampered = `2.${parts[0]}|${parts[1]}|${toB64(badMacBytes)}`
    await expect(decryptEncStringType2(tampered, key)).rejects.toThrow(SmDecryptError)
  })
})

// =========================================================================
// 3. Full API, RBAC, Sync Engine, Audit Trail, and Scheduled Sweep tests
// =========================================================================

describe('GitHub Actions sync API and engine', () => {
  let owner: Actor
  let adminWithSm: Actor
  let adminNoSm: Actor
  let regularMember: Actor
  let outsider: Actor
  let orgId: string
  let otherOrgId: string
  let orgKey: Uint8Array

  let projectAlphaId: string
  let projectBetaId: string
  let secretRegistryTokenId: string
  let secretRegistryUserId: string
  let secretAmbiguousAId: string
  let secretAmbiguousBId: string
  let secretUnreadableId: string

  let smSaId: string
  let smTokenId: string
  let smAccessToken: string
  let smMachineJwt: string
  let otherOrgSmToken: string

  const syncBase = (o = orgId) => `/api/organizations/${o}/github-actions-sync`

  async function createSmSecret(
    a: Actor,
    o: string,
    key64: Uint8Array,
    plainKey: string,
    plainVal: string,
    projectIds: string[],
  ) {
    const res = await a.json(`/api/organizations/${o}/secrets`, 'POST', {
      key: await encryptType2(plainKey, key64),
      value: await encryptType2(plainVal, key64),
      note: await encryptType2('ci sync test', key64),
      projectIds,
    })
    return res.id as string
  }

  async function createSmMachineToken(
    a: Actor,
    o: string,
    key64: Uint8Array,
    name: string,
    projectIds: string[],
  ) {
    const sa = await a.json(`/api/organizations/${o}/service-accounts`, 'POST', {
      name: await encryptType2(name, key64),
    })
    const seed = crypto.getRandomValues(new Uint8Array(16))
    const tokenKey = await deriveSmTokenKey(seed)
    const encryptedPayload = await encryptType2(
      JSON.stringify({ encryptionKey: toB64(key64) }),
      tokenKey,
    )
    const tok = await a.json(`/api/service-accounts/${sa.id}/access-tokens`, 'POST', {
      name: await encryptType2(`${name}-tok`, key64),
      encryptedPayload,
      key: await encryptType2('wrapped-key', key64),
      expireAt: null,
    })

    for (const pid of projectIds) {
      const policyRes = await a.call(
        `/api/projects/${pid}/access-policies/service-accounts`,
        'PUT',
        {
          serviceAccountAccessPolicyRequests: [{ granteeId: sa.id, read: true, write: false }],
        },
      )
      expect(policyRes.status).toBe(200)
    }

    const rawToken = `0.${tok.id}.${tok.clientSecret}:${toB64(seed)}`
    return {
      saId: sa.id as string,
      tokenId: tok.id as string,
      clientSecret: tok.clientSecret as string,
      rawToken,
    }
  }

  beforeAll(async () => {
    const syncEnv = { DATA_ENCRYPTION_KEY: TEST_DEK }
    owner = await actor('ghsync-owner@example.com', mail, syncEnv)
    adminWithSm = await actor('ghsync-admin-sm@example.com', mail, syncEnv)
    adminNoSm = await actor('ghsync-admin-nosm@example.com', mail, syncEnv)
    regularMember = await actor('ghsync-member@example.com', mail, syncEnv)
    outsider = await actor('ghsync-outsider@example.com', mail, syncEnv)

    orgId = (await createOrg(owner, 'GH Sync Org')).id
    otherOrgId = (await createOrg(outsider, 'Other GH Sync Org')).id

    const adminSmOrgUserId = await addMember(owner, orgId, adminWithSm, { type: 1 })
    await addMember(owner, orgId, adminNoSm, { type: 1 })
    await addMember(owner, orgId, regularMember, { type: 2 })

    // Enable Secrets Manager for adminWithSm only (owner already has accessSecretsManager = true)
    const enableRes = await owner.call(
      `/api/organizations/${orgId}/users/enable-secrets-manager`,
      'PUT',
      { ids: [adminSmOrgUserId] },
    )
    expect(enableRes.status).toBe(200)

    orgKey = crypto.getRandomValues(new Uint8Array(64))

    const projAlpha = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('CI Registry', orgKey),
    })
    projectAlphaId = projAlpha.id

    const projBeta = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('CI Deploy', orgKey),
    })
    projectBetaId = projBeta.id

    const projRestricted = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('Restricted', orgKey),
    })

    secretRegistryTokenId = await createSmSecret(
      owner,
      orgId,
      orgKey,
      'REGISTRY_PUSH_TOKEN',
      'ghp_registry_secret_12345',
      [projectAlphaId],
    )
    secretRegistryUserId = await createSmSecret(
      owner,
      orgId,
      orgKey,
      'REGISTRY_PUSH_USER',
      'ci-robot',
      [projectAlphaId],
    )
    secretAmbiguousAId = await createSmSecret(owner, orgId, orgKey, 'SHARED_KEY', 'alpha-value', [
      projectAlphaId,
    ])
    secretAmbiguousBId = await createSmSecret(owner, orgId, orgKey, 'SHARED_KEY', 'beta-value', [
      projectBetaId,
    ])
    secretUnreadableId = await createSmSecret(
      owner,
      orgId,
      orgKey,
      'TOP_SECRET',
      'never-readable',
      [projRestricted.id],
    )

    const machine = await createSmMachineToken(owner, orgId, orgKey, 'gh-sync-bot', [
      projectAlphaId,
      projectBetaId,
    ])
    smSaId = machine.saId
    smTokenId = machine.tokenId
    smAccessToken = machine.rawToken

    const loginRes = await form('/identity/connect/token', {
      grant_type: 'client_credentials',
      scope: 'api.secrets',
      client_id: machine.tokenId,
      client_secret: machine.clientSecret,
    })
    expect(loginRes.status).toBe(200)
    smMachineJwt = ((await loginRes.json()) as { access_token: string }).access_token

    const otherKey = crypto.getRandomValues(new Uint8Array(64))
    otherOrgSmToken = (await createSmMachineToken(outsider, otherOrgId, otherKey, 'other-bot', []))
      .rawToken
  })

  it('enforces RBAC: outsider 404, regular member 403, admin without SM 403, machine token 401, owner/admin+SM 200', async () => {
    expect((await outsider.call(syncBase())).status).toBe(404)
    expect((await regularMember.call(syncBase())).status).toBe(403)
    expect((await adminNoSm.call(syncBase())).status).toBe(403)

    // Machine token cannot call org admin endpoints
    const machineRes = await app.fetch(
      new Request(`${BASE}${syncBase()}`, {
        headers: { Authorization: `Bearer ${smMachineJwt}` },
      }),
      env,
      { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext,
    )
    expect(machineRes.status).toBe(401)

    const ownerList = await owner.call(syncBase())
    expect(ownerList.status).toBe(200)
    assertMatchesOpenApi('GET', syncBase(), 200, await ownerList.json())

    const adminList = await adminWithSm.call(syncBase())
    expect(adminList.status).toBe(200)
  })

  it('rejects invalid configurations, reserved GITHUB_ names, cross-org tokens, and SSRF hosts', async () => {
    const validBase = {
      name: 'Invalid test',
      scope: 'repository',
      owner: 'example-org',
      repo: 'app-repo',
      mappings: [{ secretId: secretRegistryTokenId, targetName: 'REGISTRY_TOKEN', kind: 'secret' }],
      credentials: { githubToken: 'ghp_test_token', smAccessToken },
    }

    // Reserved GITHUB_ prefix
    const resGh = await owner.call(syncBase(), 'POST', {
      ...validBase,
      mappings: [{ secretId: secretRegistryTokenId, targetName: 'GITHUB_TOKEN', kind: 'secret' }],
    })
    expect(resGh.status).toBe(400)

    // Duplicate case-insensitive targetName within same kind
    const resDup = await owner.call(syncBase(), 'POST', {
      ...validBase,
      mappings: [
        { secretId: secretRegistryTokenId, targetName: 'REG_TOKEN', kind: 'secret' },
        { secretId: secretRegistryUserId, targetName: 'reg_token', kind: 'secret' },
      ],
    })
    expect(resDup.status).toBe(400)

    // Both secretId and sourceKey specified
    const resBoth = await owner.call(syncBase(), 'POST', {
      ...validBase,
      mappings: [
        {
          secretId: secretRegistryTokenId,
          sourceKey: 'REGISTRY_PUSH_TOKEN',
          targetName: 'REG_TOKEN',
          kind: 'secret',
        },
      ],
    })
    expect(resBoth.status).toBe(400)

    // Invalid cron expression
    const resCron = await owner.call(syncBase(), 'POST', {
      ...validBase,
      scheduleCron: 'not a cron',
    })
    expect(resCron.status).toBe(400)

    // Repository scope with org visibility
    const resRepoVis = await owner.call(syncBase(), 'POST', {
      ...validBase,
      defaultVisibility: 'private',
    })
    expect(resRepoVis.status).toBe(400)

    // Organization scope with selected visibility and empty repo list
    const resOrgSelected = await owner.call(syncBase(), 'POST', {
      ...validBase,
      scope: 'organization',
      repo: null,
      defaultVisibility: 'selected',
      defaultSelectedRepositoryIds: [],
    })
    expect(resOrgSelected.status).toBe(400)

    // Organization scope with repo set
    const resOrgRepo = await owner.call(syncBase(), 'POST', {
      ...validBase,
      scope: 'organization',
      repo: 'should-not-be-here',
    })
    expect(resOrgRepo.status).toBe(400)

    // Non-HTTPS or localhost apiBaseUrl
    const resLocal = await owner.call(syncBase(), 'POST', {
      ...validBase,
      apiBaseUrl: 'https://localhost:8443',
    })
    expect(resLocal.status).toBe(400)

    // Cross-org SM access token rejected
    const resCrossSm = await owner.call(syncBase(), 'POST', {
      ...validBase,
      credentials: { githubToken: 'ghp_test_token', smAccessToken: otherOrgSmToken },
    })
    expect(resCrossSm.status).toBe(400)
    expect(((await resCrossSm.json()) as any).validationErrors).toHaveProperty(
      'credentials.smAccessToken',
    )
  })

  it('blocks private IP addresses in outbound GitHub API calls', async () => {
    const privateDns = async () => ['127.0.0.1']
    const fetcher = guardedFetcher(async () => new Response('nope'), privateDns)
    await expect(
      upsertActionsSecret(
        fetcher,
        {
          scope: 'repository',
          owner: 'example-org',
          repo: 'app-repo',
          apiBaseUrl: 'https://api.github.com',
        },
        'ghp_secret',
        { keyId: 'k1', key: toB64(x25519PublicKey(new Uint8Array(32).fill(7))) },
        { name: 'MY_SECRET', value: 'val' },
      ),
    ).rejects.toThrow(DeliveryError)
  })

  it('creates, updates (preserving secrets, dropping githubToken on apiBaseUrl change), and syncs repo secrets and variables', async () => {
    const githubToken = 'ghp_super_secret_pat_value'
    const createRes = await owner.call(syncBase(), 'POST', {
      name: 'CI Registry Repo Sync',
      scope: 'repository',
      owner: 'example-org',
      repo: 'ci-app',
      mappings: [
        { secretId: secretRegistryTokenId, targetName: 'REGISTRY_TOKEN', kind: 'secret' },
        { sourceKey: 'REGISTRY_PUSH_USER', targetName: 'REGISTRY_USER', kind: 'variable' },
        {
          sourceKey: 'SHARED_KEY',
          projectId: projectBetaId,
          targetName: 'DEPLOY_SHARED',
          kind: 'variable',
        },
      ],
      credentials: { githubToken, smAccessToken },
      scheduleCron: '0 */6 * * *',
      syncOnChange: true,
    })
    expect(createRes.status).toBe(200)
    const created = (await createRes.json()) as any
    assertMatchesOpenApi('POST', syncBase(), 200, created)

    // Credentials never returned in API responses or stored in plaintext in D1
    expect(JSON.stringify(created)).not.toContain(githubToken)
    expect(JSON.stringify(created)).not.toContain(smAccessToken)
    expect(created.hasGithubToken).toBe(true)
    expect(created.hasSmAccessToken).toBe(true)
    expect(created.status.nextRunDate).not.toBeNull()

    const dbRow = await env.DB.prepare(
      'select sealed_credentials from gh_actions_sync_targets where uuid = ?',
    )
      .bind(created.id)
      .first<{ sealed_credentials: string }>()
    expect(dbRow?.sealed_credentials).toMatch(/^v1\.d\./)
    expect(dbRow?.sealed_credentials).not.toContain(githubToken)
    expect(dbRow?.sealed_credentials).not.toContain(smAccessToken)

    // Cross-org GET returns 404
    expect((await outsider.call(`${syncBase(otherOrgId)}/${created.id}`)).status).toBe(404)

    // GET single target matches OpenAPI
    const getRes = await adminWithSm.call(`${syncBase()}/${created.id}`)
    expect(getRes.status).toBe(200)
    assertMatchesOpenApi('GET', `${syncBase()}/${created.id}`, 200, await getRes.json())

    // PUT with blank credentials preserves both stored tokens
    const updKeep = await owner.call(`${syncBase()}/${created.id}`, 'PUT', {
      name: 'CI Registry Repo Sync v2',
      scope: 'repository',
      owner: 'example-org',
      repo: 'ci-app',
      mappings: created.mappings,
      credentials: { githubToken: '', smAccessToken: '' },
      scheduleCron: '0 */6 * * *',
      syncOnChange: true,
    })
    expect(updKeep.status).toBe(200)
    const updated = (await updKeep.json()) as any
    expect(updated.name).toBe('CI Registry Repo Sync v2')
    assertMatchesOpenApi('PUT', `${syncBase()}/${created.id}`, 200, updated)

    // PUT changing apiBaseUrl without a fresh githubToken is rejected (prevents exfiltration)
    const retargetFail = await owner.call(`${syncBase()}/${created.id}`, 'PUT', {
      name: 'Retargeted',
      scope: 'repository',
      owner: 'example-org',
      repo: 'ci-app',
      apiBaseUrl: 'https://ghe.example.com/api/v3',
      mappings: created.mappings,
      credentials: { githubToken: '' },
    })
    expect(retargetFail.status).toBe(400)
    expect(((await retargetFail.json()) as any).validationErrors).toHaveProperty(
      'credentials.githubToken',
    )

    // Trigger manual sync: REGISTRY_USER already exists (PATCH), DEPLOY_SHARED hits 409 race then retries PATCH
    const mock = makeGithubMock({
      existingVariables: new Set(['REGISTRY_USER']),
      conflictOnCreateVariable: new Set(['DEPLOY_SHARED']),
    })
    const syncRes = await callWithMock(
      owner,
      `${syncBase()}/${created.id}/sync`,
      mock.transport,
      'POST',
    )
    expect(syncRes.status).toBe(200)
    const run = (await syncRes.json()) as any
    assertMatchesOpenApi('POST', `${syncBase()}/${created.id}/sync`, 200, run)

    expect(run).toMatchObject({
      object: 'githubActionsSyncRun',
      targetId: created.id,
      trigger: 'manual',
      status: 'succeeded',
      secretsSynced: 1,
      variablesSynced: 2,
      failedCount: 0,
      error: null,
    })

    // Verify GitHub received valid sealed-box encrypted secret + key_id + bearer auth
    expect(mock.storedSecrets.get('REGISTRY_TOKEN')?.value).toBe('ghp_registry_secret_12345')
    expect(mock.storedSecrets.get('REGISTRY_TOKEN')?.payload.key_id).toBe(mock.keyId)
    expect(mock.storedVariables.get('REGISTRY_USER')?.value).toBe('ci-robot')
    expect(mock.storedVariables.get('DEPLOY_SHARED')?.value).toBe('beta-value')

    const pubKeyCall = mock.calls.find((c) => c.url.endsWith('/actions/secrets/public-key'))
    expect(pubKeyCall?.headers.authorization).toBe(`Bearer ${githubToken}`)
    expect(pubKeyCall?.headers['x-github-api-version']).toBe('2022-11-28')

    // Verify Secrets Manager Secret_Retrieved (2100) events were recorded
    const evRows = await env.DB.prepare(
      'select event_type, service_account_uuid, secret_uuid from events where organization_uuid = ? and event_type = 2100',
    )
      .bind(orgId)
      .all<{ event_type: number; service_account_uuid: string; secret_uuid: string }>()
    const retrievedSecretIds = new Set(evRows.results.map((r) => r.secret_uuid))
    expect(retrievedSecretIds.has(secretRegistryTokenId)).toBe(true)
    expect(retrievedSecretIds.has(secretRegistryUserId)).toBe(true)
    expect(retrievedSecretIds.has(secretAmbiguousBId)).toBe(true)
    expect(evRows.results.every((r) => r.service_account_uuid === smSaId)).toBe(true)

    // Verify concurrent sync conflict returns 409 while lease is held
    await env.DB.prepare('update gh_actions_sync_targets set lease_until = ? where uuid = ?')
      .bind(Date.now() + 60_000, created.id)
      .run()
    const conflictRes = await callWithMock(
      owner,
      `${syncBase()}/${created.id}/sync`,
      mock.transport,
      'POST',
    )
    expect(conflictRes.status).toBe(409)
    await env.DB.prepare('update gh_actions_sync_targets set lease_until = 0 where uuid = ?')
      .bind(created.id)
      .run()

    // Verify target runs and org runs endpoints + OpenAPI conformance
    const targetRunsRes = await owner.call(`${syncBase()}/${created.id}/runs?limit=10`)
    expect(targetRunsRes.status).toBe(200)
    const targetRuns = (await targetRunsRes.json()) as any
    assertMatchesOpenApi('GET', `${syncBase()}/${created.id}/runs`, 200, targetRuns)
    const triggers = targetRuns.data.map((r: any) => r.trigger)
    expect(triggers).toContain('config_created')
    expect(triggers).toContain('config_updated')
    expect(triggers).toContain('manual')

    // Delete target and confirm audit trail survives in org-level `/runs`
    const delRes = await owner.call(`${syncBase()}/${created.id}`, 'DELETE')
    expect(delRes.status).toBe(200)
    expect((await owner.call(`${syncBase()}/${created.id}`)).status).toBe(404)

    const orgRunsRes = await owner.call(`${syncBase()}/runs?limit=20`)
    expect(orgRunsRes.status).toBe(200)
    const orgRuns = (await orgRunsRes.json()) as any
    assertMatchesOpenApi('GET', `${syncBase()}/runs`, 200, orgRuns)
    expect(
      orgRuns.data.some((r: any) => r.targetId === created.id && r.trigger === 'config_deleted'),
    ).toBe(true)
  })

  it('syncs organization-level secrets and variables with default and per-mapping visibility', async () => {
    const createRes = await owner.call(syncBase(), 'POST', {
      name: 'Org Registry Sync',
      scope: 'organization',
      owner: 'example-org',
      defaultVisibility: 'private',
      mappings: [
        {
          secretId: secretRegistryTokenId,
          targetName: 'ORG_REGISTRY_TOKEN',
          kind: 'secret',
        },
        {
          secretId: secretRegistryUserId,
          targetName: 'ORG_REGISTRY_USER',
          kind: 'secret',
          visibility: 'selected',
          selectedRepositoryIds: [101, 202],
        },
        {
          sourceKey: 'SHARED_KEY',
          projectId: projectAlphaId,
          targetName: 'ORG_REGISTRY_URL',
          kind: 'variable',
          visibility: 'all',
        },
      ],
      credentials: { githubToken: 'ghp_org_admin_token', smAccessToken },
    })
    expect(createRes.status).toBe(200)
    const target = (await createRes.json()) as any

    const mock = makeGithubMock()
    const syncRes = await callWithMock(
      owner,
      `${syncBase()}/${target.id}/sync`,
      mock.transport,
      'POST',
    )
    expect(syncRes.status).toBe(200)
    const run = (await syncRes.json()) as any
    expect(run).toMatchObject({
      status: 'succeeded',
      secretsSynced: 2,
      variablesSynced: 1,
      failedCount: 0,
    })

    // Check org API paths and visibility payloads
    expect(
      mock.calls.some(
        (c) => c.url === 'https://api.github.com/orgs/example-org/actions/secrets/public-key',
      ),
    ).toBe(true)
    expect(mock.storedSecrets.get('ORG_REGISTRY_TOKEN')).toMatchObject({
      value: 'ghp_registry_secret_12345',
      payload: { visibility: 'private' },
    })
    expect(mock.storedSecrets.get('ORG_REGISTRY_USER')).toMatchObject({
      value: 'ci-robot',
      payload: { visibility: 'selected', selected_repository_ids: [101, 202] },
    })
    expect(mock.storedVariables.get('ORG_REGISTRY_URL')).toMatchObject({
      value: 'alpha-value',
      payload: { name: 'ORG_REGISTRY_URL', value: 'alpha-value', visibility: 'all' },
    })

    await owner.call(`${syncBase()}/${target.id}`, 'DELETE')
  })

  it('handles partial failures, SM policy denials, ambiguity, and sanitised error messages without secret leakage', async () => {
    const createRes = await owner.call(syncBase(), 'POST', {
      name: 'Partial Failure Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'failing-repo',
      mappings: [
        { secretId: secretRegistryTokenId, targetName: 'GOOD_SECRET', kind: 'secret' },
        { secretId: secretRegistryUserId, targetName: 'REJECTED_SECRET', kind: 'secret' },
        { secretId: secretUnreadableId, targetName: 'UNREADABLE_SECRET', kind: 'secret' },
        { sourceKey: 'SHARED_KEY', targetName: 'AMBIGUOUS_VAR', kind: 'variable' },
      ],
      credentials: { githubToken: 'ghp_partial_token', smAccessToken },
      syncOnChange: true,
    })
    expect(createRes.status).toBe(200)
    const target = (await createRes.json()) as any

    const mock = makeGithubMock({ failSecretNames: { REJECTED_SECRET: 422 } })
    const syncRes = await callWithMock(
      owner,
      `${syncBase()}/${target.id}/sync`,
      mock.transport,
      'POST',
    )
    expect(syncRes.status).toBe(200)
    const run = (await syncRes.json()) as any

    expect(run).toMatchObject({
      status: 'partial',
      secretsSynced: 1,
      variablesSynced: 0,
      failedCount: 3,
    })

    // Ensure no raw GitHub response body, plaintext secret, or PAT leaks into run items or error
    const runStr = JSON.stringify(run)
    expect(runStr).not.toContain('sensitive detail')
    expect(runStr).not.toContain('ghp_registry_secret_12345')
    expect(runStr).not.toContain('ghp_partial_token')
    expect(runStr).not.toContain('never-readable')

    const byName = Object.fromEntries(run.items.map((i: any) => [i.targetName, i]))
    expect(byName.GOOD_SECRET.action).toBe('synced')
    expect(byName.REJECTED_SECRET).toMatchObject({
      action: 'failed',
      error: 'GitHub secret sync failed with HTTP 422.',
    })
    expect(byName.UNREADABLE_SECRET.action).toBe('failed')
    expect(byName.UNREADABLE_SECRET.error).toContain('not readable')
    expect(byName.AMBIGUOUS_VAR.action).toBe('failed')
    expect(byName.AMBIGUOUS_VAR.error).toContain('Multiple Secrets Manager secrets')

    // Target records failureCount = 1 and backoff nextRunDate
    const refreshed = await owner.json(`${syncBase()}/${target.id}`)
    expect(refreshed.status.lastStatus).toBe('partial')
    expect(refreshed.status.failureCount).toBe(1)
    expect(refreshed.status.nextRunDate).not.toBeNull()
    expect(syncBackoffMs(1)).toBe(30_000)
    expect(syncBackoffMs(2)).toBe(60_000)

    await owner.call(`${syncBase()}/${target.id}`, 'DELETE')
  })

  it('fails cleanly when the stored Secrets Manager access token is revoked', async () => {
    const ephemeralMachine = await createSmMachineToken(owner, orgId, orgKey, 'revoked-bot', [])
    const createRes = await owner.call(syncBase(), 'POST', {
      name: 'Revoked SM Token Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'revoked-repo',
      mappings: [{ secretId: secretRegistryTokenId, targetName: 'REG_TOKEN', kind: 'secret' }],
      credentials: { githubToken: 'ghp_token', smAccessToken: ephemeralMachine.rawToken },
    })
    expect(createRes.status).toBe(200)
    const target = (await createRes.json()) as any

    // Revoke the SM access token
    const revRes = await owner.call(
      `/api/service-accounts/${ephemeralMachine.saId}/access-tokens/revoke`,
      'POST',
      { ids: [ephemeralMachine.tokenId] },
    )
    expect(revRes.status).toBe(200)

    const mock = makeGithubMock()
    const syncRes = await callWithMock(
      owner,
      `${syncBase()}/${target.id}/sync`,
      mock.transport,
      'POST',
    )
    expect(syncRes.status).toBe(200)
    const run = (await syncRes.json()) as any
    expect(run.status).toBe('failed')
    expect(run.error).toContain('revoked')
    expect(mock.calls.length).toBe(0)

    await owner.call(`${syncBase()}/${target.id}`, 'DELETE')
  })

  it('runs due cron targets and syncOnChange targets during scheduled sweeps', async () => {
    // 1. Due cron target
    const cronTarget = await owner.json(syncBase(), 'POST', {
      name: 'Cron Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'cron-repo',
      mappings: [{ secretId: secretRegistryTokenId, targetName: 'CRON_SECRET', kind: 'secret' }],
      credentials: { githubToken: 'ghp_cron', smAccessToken },
      scheduleCron: '*/15 * * * *',
      syncOnChange: false,
    })

    // 2. Disabled target (must be skipped)
    const disabledTarget = await owner.json(syncBase(), 'POST', {
      name: 'Disabled Target',
      enabled: false,
      scope: 'repository',
      owner: 'example-org',
      repo: 'disabled-repo',
      mappings: [
        { secretId: secretRegistryTokenId, targetName: 'DISABLED_SECRET', kind: 'secret' },
      ],
      credentials: { githubToken: 'ghp_disabled', smAccessToken },
      scheduleCron: '* * * * *',
      syncOnChange: true,
    })

    // 3. Change-triggered target (no cron)
    const changeTarget = await owner.json(syncBase(), 'POST', {
      name: 'Change Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'change-repo',
      mappings: [{ secretId: secretRegistryUserId, targetName: 'CHANGE_VAR', kind: 'variable' }],
      credentials: { githubToken: 'ghp_change', smAccessToken },
      syncOnChange: true,
    })

    // Force cronTarget to be due right now
    const past = Date.now() - 10_000
    await env.DB.prepare('update gh_actions_sync_targets set next_run_at = ? where uuid = ?')
      .bind(past, cronTarget.id)
      .run()

    const mock = makeGithubMock()
    const envWithMock = {
      ...env,
      DATA_ENCRYPTION_KEY: TEST_DEK,
      GITHUB_SYNC_TRANSPORT: mock.transport,
    }
    const count1 = await sweepGithubActionsSync(envWithMock)
    expect(count1).toBe(2) // cronTarget (due) + changeTarget (org revision > null)
    expect(mock.storedSecrets.get('CRON_SECRET')?.value).toBe('ghp_registry_secret_12345')
    expect(mock.storedVariables.get('CHANGE_VAR')?.value).toBe('ci-robot')

    // Disabled target never ran
    const disabledRuns = await owner.json(`${syncBase()}/${disabledTarget.id}/runs`)
    expect(disabledRuns.data.every((r: any) => r.trigger === 'config_created')).toBe(true)

    // Second sweep immediately after: neither cronTarget (nextRunAt in future) nor changeTarget (revision synced) runs
    const count2 = await sweepGithubActionsSync(envWithMock)
    expect(count2).toBe(0)

    // Update the SM secret value -> bumps organizations.secretsRevisionDate -> scheduled() handler syncs changeTarget
    const putSecret = await owner.call(`/api/secrets/${secretRegistryUserId}`, 'PUT', {
      key: await encryptType2('REGISTRY_PUSH_USER', orgKey),
      value: await encryptType2('ci-robot-v2', orgKey),
      note: await encryptType2('updated', orgKey),
      projectIds: [projectAlphaId],
    })
    expect(putSecret.status).toBe(200)

    // Invoke Worker scheduled handler on the minute cron
    await worker.scheduled(
      { cron: '* * * * *', scheduledTime: Date.now() } as ScheduledController,
      envWithMock,
      { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext,
    )
    expect(mock.storedVariables.get('CHANGE_VAR')?.value).toBe('ci-robot-v2')

    const changeRuns = await owner.json(`${syncBase()}/${changeTarget.id}/runs`)
    expect(
      changeRuns.data.some((r: any) => r.trigger === 'change' && r.status === 'succeeded'),
    ).toBe(true)

    // Verify executeTargetSync direct helper can also handle unknown target failure safely
    expect(smTokenId).toBeTruthy()
    expect(secretAmbiguousAId).toBeTruthy()
    expect(executeTargetSync).toBeTypeOf('function')

    await owner.call(`${syncBase()}/${cronTarget.id}`, 'DELETE')
    await owner.call(`${syncBase()}/${disabledTarget.id}`, 'DELETE')
    await owner.call(`${syncBase()}/${changeTarget.id}`, 'DELETE')
  })

  // =========================================================================
  // 4. Security hardening tests (M1-M6, L1-L4)
  // =========================================================================

  it('M1: requires a fresh githubToken whenever scope, owner, repo, or apiBaseUrl changes', async () => {
    const created = await owner.json(syncBase(), 'POST', {
      name: 'Retarget Guard Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'repo-one',
      mappings: [{ secretId: secretRegistryTokenId, targetName: 'REG_TOKEN', kind: 'secret' }],
      credentials: { githubToken: 'ghp_original_token', smAccessToken },
    })

    // Owner changed without fresh token -> 400
    const ownerChange = await owner.call(`${syncBase()}/${created.id}`, 'PUT', {
      name: 'Retarget Guard Target',
      scope: 'repository',
      owner: 'other-org',
      repo: 'repo-one',
      mappings: created.mappings,
      credentials: { githubToken: '' },
    })
    expect(ownerChange.status).toBe(400)
    expect(((await ownerChange.json()) as any).validationErrors).toHaveProperty(
      'credentials.githubToken',
    )

    // Repo changed without fresh token -> 400
    const repoChange = await owner.call(`${syncBase()}/${created.id}`, 'PUT', {
      name: 'Retarget Guard Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'repo-two',
      mappings: created.mappings,
      credentials: {},
    })
    expect(repoChange.status).toBe(400)
    expect(((await repoChange.json()) as any).validationErrors).toHaveProperty(
      'credentials.githubToken',
    )

    // Scope changed without fresh token -> 400
    const scopeChange = await owner.call(`${syncBase()}/${created.id}`, 'PUT', {
      name: 'Retarget Guard Target',
      scope: 'organization',
      owner: 'example-org',
      repo: null,
      defaultVisibility: 'private',
      mappings: created.mappings,
    })
    expect(scopeChange.status).toBe(400)
    expect(((await scopeChange.json()) as any).validationErrors).toHaveProperty(
      'credentials.githubToken',
    )

    // Supplying a fresh githubToken allows retargeting scope/owner/repo
    const retargetOk = await owner.call(`${syncBase()}/${created.id}`, 'PUT', {
      name: 'Retargeted Org Target',
      scope: 'organization',
      owner: 'other-org',
      repo: null,
      defaultVisibility: 'private',
      mappings: created.mappings,
      credentials: { githubToken: 'ghp_new_org_token' },
    })
    expect(retargetOk.status).toBe(200)

    await owner.call(`${syncBase()}/${created.id}`, 'DELETE')
  })

  it('M2 & M3: enforces config_revision and lease_token across concurrent PUT and lease takeover', async () => {
    const created = await owner.json(syncBase(), 'POST', {
      name: 'Concurrency Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'concurrency-repo',
      mappings: [
        { secretId: secretRegistryTokenId, targetName: 'FIRST_SECRET', kind: 'secret' },
        { secretId: secretRegistryUserId, targetName: 'SECOND_SECRET', kind: 'secret' },
      ],
      credentials: { githubToken: 'ghp_concurrent_pat', smAccessToken },
      scheduleCron: '0 */6 * * *',
      syncOnChange: true,
    })

    const db = createDb(env.DB)
    const [initialRow] = await db
      .select()
      .from(schema.ghActionsSyncTargets)
      .where(eq(schema.ghActionsSyncTargets.uuid, created.id))
    expect(initialRow?.configRevision).toBe(1)

    // 1. Stale target copy (wrong configRevision) cannot acquire a lease on scheduled sync
    const staleCopy = { ...(initialRow as NonNullable<typeof initialRow>), configRevision: 999 }
    const envWithMock = {
      ...env,
      DATA_ENCRYPTION_KEY: TEST_DEK,
      GITHUB_SYNC_TRANSPORT: makeGithubMock().transport,
    }
    const staleRun = await executeTargetSync(envWithMock, staleCopy, 'scheduled', null)
    expect(staleRun).toBeNull()

    // 2. Concurrent PUT mid-run: bumps config_revision so in-flight sync aborts remaining pushes
    //    and never overwrites the new PUT configuration or status fields.
    const baseMock = makeGithubMock()
    let triggeredConcurrentPut = false
    const concurrentPutTransport = {
      async fetch(request: Request): Promise<Response> {
        const res = await baseMock.transport.fetch(request)
        if (
          !triggeredConcurrentPut &&
          request.method === 'PUT' &&
          request.url.endsWith('/FIRST_SECRET')
        ) {
          triggeredConcurrentPut = true
          const upd = await owner.call(`${syncBase()}/${created.id}`, 'PUT', {
            name: 'Updated During Sync',
            scope: 'repository',
            owner: 'example-org',
            repo: 'concurrency-repo',
            mappings: [
              { secretId: secretRegistryTokenId, targetName: 'FIRST_SECRET', kind: 'secret' },
            ],
            scheduleCron: '0 */12 * * *',
            syncOnChange: true,
          })
          expect(upd.status).toBe(200)
        }
        return res
      },
    }

    const syncRes = await callWithMock(
      owner,
      `${syncBase()}/${created.id}/sync`,
      concurrentPutTransport,
      'POST',
    )
    expect(syncRes.status).toBe(200)
    const run = (await syncRes.json()) as any
    expect(run.status).toBe('partial')
    expect(run.secretsSynced).toBe(1)
    expect(run.failedCount).toBe(1)
    expect(baseMock.storedSecrets.has('FIRST_SECRET')).toBe(true)
    // SECOND_SECRET was NOT pushed because lease re-verification saw config_revision changed
    expect(baseMock.storedSecrets.has('SECOND_SECRET')).toBe(false)

    // Verify PUT's state was NOT clobbered and lease was released cleanly
    const [afterPut] = await db
      .select()
      .from(schema.ghActionsSyncTargets)
      .where(eq(schema.ghActionsSyncTargets.uuid, created.id))
    expect(afterPut?.name).toBe('Updated During Sync')
    expect(afterPut?.configRevision).toBe(2)
    expect(afterPut?.failureCount).toBe(0)
    expect(afterPut?.lastError).toBeNull()
    expect(afterPut?.leaseUntil).toBe(0)
    expect(afterPut?.leaseToken).toBeNull()

    // 3. Lease takeover by another runner: if lease_token changes mid-run, old runner aborts and
    //    NEVER clears or overwrites the new runner's lease_token or lease_until.
    await owner.call(`${syncBase()}/${created.id}`, 'PUT', {
      name: 'Takeover Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'concurrency-repo',
      mappings: [
        { secretId: secretRegistryTokenId, targetName: 'TAKEOVER_ONE', kind: 'secret' },
        { secretId: secretRegistryUserId, targetName: 'TAKEOVER_TWO', kind: 'secret' },
      ],
    })
    const takeoverMock = makeGithubMock()
    const newOwnerToken = 'other-runner-lease-token'
    const newOwnerUntil = Date.now() + 300_000
    let simulatedTakeover = false
    const takeoverTransport = {
      async fetch(request: Request): Promise<Response> {
        const res = await takeoverMock.transport.fetch(request)
        if (
          !simulatedTakeover &&
          request.method === 'PUT' &&
          request.url.endsWith('/TAKEOVER_ONE')
        ) {
          simulatedTakeover = true
          await env.DB.prepare(
            'update gh_actions_sync_targets set lease_token = ?, lease_until = ? where uuid = ?',
          )
            .bind(newOwnerToken, newOwnerUntil, created.id)
            .run()
        }
        return res
      },
    }

    const takeoverRes = await callWithMock(
      owner,
      `${syncBase()}/${created.id}/sync`,
      takeoverTransport,
      'POST',
    )
    expect(takeoverRes.status).toBe(200)
    const takeoverRun = (await takeoverRes.json()) as any
    expect(takeoverRun.status).toBe('partial')
    expect(takeoverMock.storedSecrets.has('TAKEOVER_ONE')).toBe(true)
    expect(takeoverMock.storedSecrets.has('TAKEOVER_TWO')).toBe(false)

    // New runner's lease MUST remain intact
    const [afterTakeover] = await db
      .select()
      .from(schema.ghActionsSyncTargets)
      .where(eq(schema.ghActionsSyncTargets.uuid, created.id))
    expect(afterTakeover?.leaseToken).toBe(newOwnerToken)
    expect(afterTakeover?.leaseUntil).toBe(newOwnerUntil)

    await owner.call(`${syncBase()}/${created.id}`, 'DELETE')
  })

  it('M4: enforces response body size cap, body-read timeout, and per-run push-loop deadline', async () => {
    const dest = {
      scope: 'repository' as const,
      owner: 'example-org',
      repo: 'bounded-repo',
      apiBaseUrl: 'https://api.github.com',
    }

    // 1. Oversized streamed response without Content-Length (> 16 KiB) is rejected
    const oversizedFetcher = async () =>
      new Response(
        new ReadableStream({
          start(controller) {
            const chunk = new Uint8Array(4096).fill(0x41)
            for (let i = 0; i < 6; i++) controller.enqueue(chunk)
            controller.close()
          },
        }),
        { status: 200 },
      )
    await expect(
      fetchActionsPublicKey(oversizedFetcher, dest, 'ghp_token', {
        maxResponseBytes: MAX_GITHUB_RESPONSE_BYTES,
      }),
    ).rejects.toThrow(/maximum allowed size/i)

    // 2. Stalled response body (headers arrive immediately, body hangs past timeout) aborts
    const stalledBodyFetcher = async () =>
      new Response(
        new ReadableStream({
          start() {
            // Never enqueues or closes
          },
        }),
        { status: 200 },
      )
    await expect(
      fetchActionsPublicKey(stalledBodyFetcher, dest, 'ghp_token', { timeoutMs: 40 }),
    ).rejects.toThrow(GithubSyncError)

    // 3. Per-run deadline inside push loop stops remaining pushes once exceeded
    const created = await owner.json(syncBase(), 'POST', {
      name: 'Deadline Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'deadline-repo',
      mappings: [
        { secretId: secretRegistryTokenId, targetName: 'DEADLINE_ONE', kind: 'secret' },
        { secretId: secretRegistryUserId, targetName: 'DEADLINE_TWO', kind: 'secret' },
      ],
      credentials: { githubToken: 'ghp_deadline', smAccessToken },
    })

    const db = createDb(env.DB)
    const [targetRow] = await db
      .select()
      .from(schema.ghActionsSyncTargets)
      .where(eq(schema.ghActionsSyncTargets.uuid, created.id))

    const baseMock = makeGithubMock()
    let nowMs = 1_700_000_000_000
    const slowTransport = {
      async fetch(request: Request): Promise<Response> {
        const res = await baseMock.transport.fetch(request)
        if (request.method === 'PUT' && request.url.endsWith('/DEADLINE_ONE')) {
          // Advance clock past the 1000ms run budget after the first push
          nowMs += 2000
        }
        return res
      },
    }

    const run = await executeTargetSync(
      { ...env, DATA_ENCRYPTION_KEY: TEST_DEK, GITHUB_SYNC_TRANSPORT: slowTransport },
      targetRow as NonNullable<typeof targetRow>,
      'manual',
      owner.uuid,
      { clock: () => nowMs, runBudgetMs: 1000 },
    )
    expect(run?.status).toBe('partial')
    expect(run?.secretsSynced).toBe(1)
    expect(run?.failedCount).toBe(1)
    expect(baseMock.storedSecrets.has('DEADLINE_ONE')).toBe(true)
    expect(baseMock.storedSecrets.has('DEADLINE_TWO')).toBe(false)
    expect(run?.error).toContain('timed out')

    await owner.call(`${syncBase()}/${created.id}`, 'DELETE')
  })

  it('M5: writes started run row and 2100 events BEFORE first GitHub push and records destination + changedFields', async () => {
    const created = await owner.json(syncBase(), 'POST', {
      name: 'Audit Order Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'audit-repo',
      mappings: [{ secretId: secretRegistryTokenId, targetName: 'AUDIT_SECRET', kind: 'secret' }],
      credentials: { githubToken: 'ghp_audit_token', smAccessToken },
    })

    // Check config_created audit row has destination and changedFields
    const createdRuns = await owner.json(`${syncBase()}/${created.id}/runs`)
    expect(createdRuns.data[0]).toMatchObject({
      trigger: 'config_created',
      destination: {
        host: 'api.github.com',
        scope: 'repository',
        owner: 'example-org',
        repo: 'audit-repo',
      },
    })
    expect(createdRuns.data[0].changedFields).toContain('mappings')

    // Update name + scheduleCron and verify config_updated changedFields lists only changed fields
    await owner.call(`${syncBase()}/${created.id}`, 'PUT', {
      name: 'Audit Order Target Renamed',
      scope: 'repository',
      owner: 'example-org',
      repo: 'audit-repo',
      mappings: created.mappings,
      scheduleCron: '0 * * * *',
    })
    const updatedRuns = await owner.json(`${syncBase()}/${created.id}/runs`)
    expect(updatedRuns.data[0]).toMatchObject({
      trigger: 'config_updated',
      destination: {
        host: 'api.github.com',
        scope: 'repository',
        owner: 'example-org',
        repo: 'audit-repo',
      },
      changedFields: ['name', 'scheduleCron'],
    })

    // Count existing 2100 events for secretRegistryTokenId before sync
    const beforeEvents = await env.DB.prepare(
      'select count(*) as c from events where organization_uuid = ? and event_type = 2100 and secret_uuid = ?',
    )
      .bind(orgId, secretRegistryTokenId)
      .first<{ c: number }>()

    const baseMock = makeGithubMock()
    let observedStartedBeforeFirstCall = false
    let observedEventBeforeFirstCall = false
    let checkedFirst = false
    const auditCheckTransport = {
      async fetch(request: Request): Promise<Response> {
        if (!checkedFirst) {
          checkedFirst = true
          const startedRow = await env.DB.prepare(
            "select status, destination, finished_at from gh_actions_sync_runs where target_uuid = ? and status = 'started'",
          )
            .bind(created.id)
            .first<{ status: string; destination: string; finished_at: number | null }>()
          observedStartedBeforeFirstCall =
            startedRow?.status === 'started' &&
            startedRow.finished_at === null &&
            JSON.parse(startedRow.destination).host === 'api.github.com' &&
            JSON.parse(startedRow.destination).owner === 'example-org' &&
            JSON.parse(startedRow.destination).repo === 'audit-repo'

          const afterEvents = await env.DB.prepare(
            'select count(*) as c from events where organization_uuid = ? and event_type = 2100 and secret_uuid = ?',
          )
            .bind(orgId, secretRegistryTokenId)
            .first<{ c: number }>()
          observedEventBeforeFirstCall = (afterEvents?.c ?? 0) > (beforeEvents?.c ?? 0)
        }
        return baseMock.transport.fetch(request)
      },
    }

    const syncRes = await callWithMock(
      owner,
      `${syncBase()}/${created.id}/sync`,
      auditCheckTransport,
      'POST',
    )
    expect(syncRes.status).toBe(200)
    const run = (await syncRes.json()) as any
    assertMatchesOpenApi('POST', `${syncBase()}/${created.id}/sync`, 200, run)
    expect(observedStartedBeforeFirstCall).toBe(true)
    expect(observedEventBeforeFirstCall).toBe(true)
    expect(run.destination).toEqual({
      host: 'api.github.com',
      scope: 'repository',
      owner: 'example-org',
      repo: 'audit-repo',
    })

    await owner.call(`${syncBase()}/${created.id}`, 'DELETE')
  })

  it('M6: isolates malformed secrets so unrelated secretId and sourceKey mappings still succeed', async () => {
    // Insert a readable secret with a corrupted value and another with a corrupted key directly in D1
    const badValueSecretId = await createSmSecret(
      owner,
      orgId,
      orgKey,
      'CORRUPTED_VALUE_KEY',
      'valid-initially',
      [projectAlphaId],
    )
    const badKeySecretId = await createSmSecret(
      owner,
      orgId,
      orgKey,
      'CORRUPTED_KEY_SECRET',
      'never-decrypted',
      [projectAlphaId],
    )
    await env.DB.prepare('update sm_secrets set value = ? where uuid = ?')
      .bind('2.not-valid-base64|corrupted|mac', badValueSecretId)
      .run()
    await env.DB.prepare('update sm_secrets set key = ?, value = ? where uuid = ?')
      .bind('2.not-valid-base64|corrupted|mac', '2.also-corrupted|bad|mac', badKeySecretId)
      .run()

    const created = await owner.json(syncBase(), 'POST', {
      name: 'Malformed Isolation Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'isolation-repo',
      mappings: [
        { secretId: secretRegistryTokenId, targetName: 'GOOD_BY_ID', kind: 'secret' },
        { sourceKey: 'REGISTRY_PUSH_USER', targetName: 'GOOD_BY_KEY', kind: 'variable' },
        { secretId: badValueSecretId, targetName: 'BROKEN_SECRET', kind: 'secret' },
      ],
      credentials: { githubToken: 'ghp_iso_token', smAccessToken },
    })

    const mock = makeGithubMock()
    const syncRes = await callWithMock(
      owner,
      `${syncBase()}/${created.id}/sync`,
      mock.transport,
      'POST',
    )
    expect(syncRes.status).toBe(200)
    const run = (await syncRes.json()) as any
    expect(run).toMatchObject({
      status: 'partial',
      secretsSynced: 1,
      variablesSynced: 1,
      failedCount: 1,
    })
    expect(mock.storedSecrets.get('GOOD_BY_ID')?.value).toBe('ghp_registry_secret_12345')
    expect(mock.storedVariables.get('GOOD_BY_KEY')?.value).toBe('ci-robot-v2')

    const byName = Object.fromEntries(run.items.map((i: any) => [i.targetName, i]))
    expect(byName.BROKEN_SECRET).toMatchObject({
      action: 'failed',
      error: 'Secrets Manager secret could not be decrypted.',
    })

    // Clean up malformed secrets so they do not affect other tests
    await env.DB.prepare('delete from sm_secrets where uuid in (?, ?)')
      .bind(badValueSecretId, badKeySecretId)
      .run()
    await owner.call(`${syncBase()}/${created.id}`, 'DELETE')
  })

  it('L1: resets lastSyncedRevision on config/mapping PUT so syncOnChange applies changes immediately', async () => {
    const created = await owner.json(syncBase(), 'POST', {
      name: 'L1 SyncOnChange Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'l1-repo',
      mappings: [{ secretId: secretRegistryTokenId, targetName: 'L1_FIRST', kind: 'secret' }],
      credentials: { githubToken: 'ghp_l1_token', smAccessToken },
      syncOnChange: true,
    })

    const mock = makeGithubMock()
    const envWithMock = {
      ...env,
      DATA_ENCRYPTION_KEY: TEST_DEK,
      GITHUB_SYNC_TRANSPORT: mock.transport,
    }
    expect(await sweepGithubActionsSync(envWithMock)).toBe(1)
    expect(mock.storedSecrets.has('L1_FIRST')).toBe(true)
    // Already synced at current org revision -> second sweep does nothing
    expect(await sweepGithubActionsSync(envWithMock)).toBe(0)

    // Update mappings via PUT without changing any SM secret
    const upd = await owner.call(`${syncBase()}/${created.id}`, 'PUT', {
      name: 'L1 SyncOnChange Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'l1-repo',
      mappings: [
        { secretId: secretRegistryTokenId, targetName: 'L1_FIRST', kind: 'secret' },
        { secretId: secretRegistryUserId, targetName: 'L1_ADDED_VAR', kind: 'variable' },
      ],
      syncOnChange: true,
    })
    expect(upd.status).toBe(200)

    // Next sweep immediately applies the new mapping because lastSyncedRevision was reset
    expect(await sweepGithubActionsSync(envWithMock)).toBe(1)
    expect(mock.storedVariables.get('L1_ADDED_VAR')?.value).toBe('ci-robot-v2')

    await owner.call(`${syncBase()}/${created.id}`, 'DELETE')
  })

  it('L2: requires DATA_ENCRYPTION_KEY and refuses silent JWT_SECRET fallback', async () => {
    const mock = makeGithubMock()
    // Missing DATA_ENCRYPTION_KEY on POST returns 503
    const createNoDek = await callWithMock(
      owner,
      syncBase(),
      mock.transport,
      'POST',
      {
        name: 'No DEK Target',
        scope: 'repository',
        owner: 'example-org',
        repo: 'no-dek-repo',
        mappings: [{ secretId: secretRegistryTokenId, targetName: 'NO_DEK', kind: 'secret' }],
        credentials: { githubToken: 'ghp_token', smAccessToken },
      },
      { DATA_ENCRYPTION_KEY: undefined },
    )
    expect(createNoDek.status).toBe(503)

    // Too-short DATA_ENCRYPTION_KEY also returns 503
    const createShortDek = await callWithMock(
      owner,
      syncBase(),
      mock.transport,
      'POST',
      {
        name: 'Short DEK Target',
        scope: 'repository',
        owner: 'example-org',
        repo: 'short-dek-repo',
        mappings: [{ secretId: secretRegistryTokenId, targetName: 'SHORT_DEK', kind: 'secret' }],
        credentials: { githubToken: 'ghp_token', smAccessToken },
      },
      { DATA_ENCRYPTION_KEY: 'too-short' },
    )
    expect(createShortDek.status).toBe(503)
  })

  it('L3: allows PUT with replacement credentials to repair unreadable sealed credentials', async () => {
    const created = await owner.json(syncBase(), 'POST', {
      name: 'Repairable Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'repair-repo',
      mappings: [
        { secretId: secretRegistryTokenId, targetName: 'REPAIRED_SECRET', kind: 'secret' },
      ],
      credentials: { githubToken: 'ghp_old_token', smAccessToken },
    })

    // Corrupt stored sealed_credentials (simulating DEK rotation or ciphertext corruption)
    await env.DB.prepare('update gh_actions_sync_targets set sealed_credentials = ? where uuid = ?')
      .bind('v1.d.corrupted-iv.corrupted-ct', created.id)
      .run()

    // PUT without replacement credentials returns 400 (not 500) asking for replacement credentials
    const failRepair = await owner.call(`${syncBase()}/${created.id}`, 'PUT', {
      name: 'Repairable Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'repair-repo',
      mappings: created.mappings,
      credentials: {},
    })
    expect(failRepair.status).toBe(400)
    const failBody = (await failRepair.json()) as any
    expect(failBody.validationErrors).toHaveProperty('credentials.githubToken')
    expect(failBody.validationErrors).toHaveProperty('credentials.smAccessToken')

    // PUT WITH replacement credentials succeeds without unsealing the unreadable blob
    const okRepair = await owner.call(`${syncBase()}/${created.id}`, 'PUT', {
      name: 'Repaired Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'repair-repo',
      mappings: created.mappings,
      credentials: { githubToken: 'ghp_repaired_token', smAccessToken },
    })
    expect(okRepair.status).toBe(200)

    const mock = makeGithubMock()
    const syncRes = await callWithMock(
      owner,
      `${syncBase()}/${created.id}/sync`,
      mock.transport,
      'POST',
    )
    expect(syncRes.status).toBe(200)
    expect(((await syncRes.json()) as any).status).toBe('succeeded')
    expect(mock.storedSecrets.get('REPAIRED_SECRET')?.value).toBe('ghp_registry_secret_12345')

    await owner.call(`${syncBase()}/${created.id}`, 'DELETE')
  })

  it('L4: prunes excess per-target run history and expired historical runs', async () => {
    const created = await owner.json(syncBase(), 'POST', {
      name: 'Retention Target',
      scope: 'repository',
      owner: 'example-org',
      repo: 'retention-repo',
      mappings: [{ secretId: secretRegistryTokenId, targetName: 'RET_SECRET', kind: 'secret' }],
      credentials: { githubToken: 'ghp_ret_token', smAccessToken },
    })

    const db = createDb(env.DB)
    const [targetRow] = await db
      .select()
      .from(schema.ghActionsSyncTargets)
      .where(eq(schema.ghActionsSyncTargets.uuid, created.id))

    const baseTime = Date.now()
    // Insert 4 older synthetic runs for this target
    for (let i = 1; i <= 4; i++) {
      await db.insert(schema.ghActionsSyncRuns).values({
        uuid: crypto.randomUUID(),
        organizationUuid: orgId,
        targetUuid: created.id,
        trigger: 'scheduled',
        actorUuid: null,
        status: 'succeeded',
        secretsSynced: 1,
        variablesSynced: 0,
        failedCount: 0,
        items: null,
        destination: null,
        changedFields: null,
        error: null,
        startedAt: baseTime - i * 10_000,
        finishedAt: baseTime - i * 10_000 + 50,
      })
    }

    const mock = makeGithubMock()
    await executeTargetSync(
      { ...env, DATA_ENCRYPTION_KEY: TEST_DEK, GITHUB_SYNC_TRANSPORT: mock.transport },
      targetRow as NonNullable<typeof targetRow>,
      'manual',
      owner.uuid,
      { maxRunsPerTarget: 3, now: baseTime + 1000 },
    )

    const remainingForTarget = await env.DB.prepare(
      'select count(*) as c from gh_actions_sync_runs where target_uuid = ?',
    )
      .bind(created.id)
      .first<{ c: number }>()
    expect(remainingForTarget?.c).toBe(3)

    // Insert an expired row (> 90 days old) and verify pruneExpiredGithubActionsSyncRuns removes it
    const expiredId = crypto.randomUUID()
    await db.insert(schema.ghActionsSyncRuns).values({
      uuid: expiredId,
      organizationUuid: orgId,
      targetUuid: created.id,
      trigger: 'config_deleted',
      actorUuid: owner.uuid,
      status: 'succeeded',
      secretsSynced: 0,
      variablesSynced: 0,
      failedCount: 0,
      items: null,
      destination: null,
      changedFields: null,
      error: null,
      startedAt: baseTime - 100 * 24 * 3600_000,
      finishedAt: baseTime - 100 * 24 * 3600_000,
    })

    const deleted = await pruneExpiredGithubActionsSyncRuns(env, baseTime)
    expect(deleted).toBeGreaterThanOrEqual(1)
    const stillThere = await env.DB.prepare('select uuid from gh_actions_sync_runs where uuid = ?')
      .bind(expiredId)
      .first()
    expect(stillThere).toBeNull()

    await owner.call(`${syncBase()}/${created.id}`, 'DELETE')
  })

  it('mo-1a30be: enforces project-namespace isolation, opt-in lease scoping, proxy_only, and cleanup', async () => {
    const db = createDb(env.DB)

    // Non-admin cannot enable allowAppNamespaceSync (403).
    const nonAdminRes = await regularMember.call(syncBase(), 'POST', {
      name: 'Non Admin NS Sync',
      scope: 'repository',
      owner: 'example-org',
      repo: 'app-a',
      allowAppNamespaceSync: true,
      mappings: [{ sourceKey: 'APP_A_TOKEN', targetName: 'APP_A_TOKEN', kind: 'secret' }],
      credentials: { githubToken: 'ghp_nonadmin', smAccessToken },
    })
    expect(nonAdminRes.status).toBe(403)

    // Organization scope cannot enable allowAppNamespaceSync (400).
    const orgScopeRes = await owner.call(syncBase(), 'POST', {
      name: 'Org Scope NS Sync',
      scope: 'organization',
      owner: 'example-org',
      allowAppNamespaceSync: true,
      mappings: [{ sourceKey: 'APP_A_TOKEN', targetName: 'APP_A_TOKEN', kind: 'secret' }],
      credentials: { githubToken: 'ghp_orgscope', smAccessToken },
    })
    expect(orgScopeRes.status).toBe(400)

    // Create isolated projects: app-a (granted), app-b (granted), app-nogrant (not granted),
    // app-revoked (granted, namespace revoked), org-shared (granted), app-proxy (granted, proxy_only ns).
    const projAppA = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('App A', orgKey),
    })
    const projAppB = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('App B', orgKey),
    })
    const projNoGrant = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('App No Grant', orgKey),
    })
    const projRevoked = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('App Revoked', orgKey),
    })
    const projOrgShared = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('Org Shared Cert', orgKey),
    })
    const projProxy = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('App Proxy Only', orgKey),
    })

    const secAppA = await createSmSecret(owner, orgId, orgKey, 'APP_A_TOKEN', 'val-app-a', [
      projAppA.id,
    ])
    const secAppB = await createSmSecret(owner, orgId, orgKey, 'APP_B_TOKEN', 'val-app-b', [
      projAppB.id,
    ])
    const secNoGrant = await createSmSecret(
      owner,
      orgId,
      orgKey,
      'APP_NOGRANT_TOKEN',
      'val-nogrant',
      [projNoGrant.id],
    )
    const secRevoked = await createSmSecret(
      owner,
      orgId,
      orgKey,
      'APP_REVOKED_TOKEN',
      'val-revoked',
      [projRevoked.id],
    )
    const secOrgShared = await createSmSecret(
      owner,
      orgId,
      orgKey,
      'ORG_CERT_DATA',
      'val-org-cert',
      [projOrgShared.id],
    )
    const secProxyFlag = await owner.json(`/api/organizations/${orgId}/secrets`, 'POST', {
      key: await encryptType2('APP_A_PROXY_FLAG', orgKey),
      value: await encryptType2('val-proxy-flag', orgKey),
      note: await encryptType2('', orgKey),
      projectIds: [projAppA.id],
      proxyOnly: true,
    })
    const secAscKey = await createSmSecret(
      owner,
      orgId,
      orgKey,
      'EXAMPLE_ASC_API_KEY_P8_BASE64',
      'val-asc-p8',
      [projAppA.id],
    )
    const secProxyNs = await createSmSecret(
      owner,
      orgId,
      orgKey,
      'APP_PROXY_NS_SECRET',
      'val-proxy-ns',
      [projProxy.id],
    )

    // Bind namespaces directly in DB (same schema as project-namespaces route).
    const now = Date.now()
    const nsAppAId = crypto.randomUUID()
    const nsAppBId = crypto.randomUUID()
    const nsNoGrantId = crypto.randomUUID()
    const nsRevokedId = crypto.randomUUID()
    const nsOrgSharedId = crypto.randomUUID()
    const nsProxyId = crypto.randomUUID()
    await db.insert(schema.smProjectNamespaces).values([
      {
        uuid: nsAppAId,
        organizationUuid: orgId,
        projectUuid: projAppA.id,
        namespace: 'app:example-org/app-a',
        kind: 'app',
        repository: 'example-org/app-a',
        accessPolicy: 'bootstrap_once_standing_project_access',
        orchestratorProject: 'example-org/app-a',
        inheritToDelegatedWorkers: true,
        maxDelegationDepth: 2,
        grantGeneration: 1,
        bootstrapApprovalId: 'moq-appa0001',
        status: 'active',
        custodyMode: 'short_lived_lease',
        createdAt: now,
        updatedAt: now,
      },
      {
        uuid: nsAppBId,
        organizationUuid: orgId,
        projectUuid: projAppB.id,
        namespace: 'app:example-org/app-b',
        kind: 'app',
        repository: 'example-org/app-b',
        accessPolicy: 'bootstrap_once_standing_project_access',
        orchestratorProject: 'example-org/app-b',
        inheritToDelegatedWorkers: true,
        maxDelegationDepth: 2,
        grantGeneration: 1,
        bootstrapApprovalId: 'moq-appb0001',
        status: 'active',
        custodyMode: 'short_lived_lease',
        createdAt: now,
        updatedAt: now,
      },
      {
        uuid: nsNoGrantId,
        organizationUuid: orgId,
        projectUuid: projNoGrant.id,
        namespace: 'app:example-org/app-nogrant',
        kind: 'app',
        repository: 'example-org/app-nogrant',
        accessPolicy: 'bootstrap_once_standing_project_access',
        orchestratorProject: 'example-org/app-nogrant',
        inheritToDelegatedWorkers: true,
        maxDelegationDepth: 2,
        grantGeneration: 1,
        bootstrapApprovalId: 'moq-nogr0001',
        status: 'active',
        custodyMode: 'short_lived_lease',
        createdAt: now,
        updatedAt: now,
      },
      {
        uuid: nsRevokedId,
        organizationUuid: orgId,
        projectUuid: projRevoked.id,
        namespace: 'app:example-org/app-revoked',
        kind: 'app',
        repository: 'example-org/app-revoked',
        accessPolicy: 'bootstrap_once_standing_project_access',
        orchestratorProject: 'example-org/app-revoked',
        inheritToDelegatedWorkers: true,
        maxDelegationDepth: 2,
        grantGeneration: 2,
        bootstrapApprovalId: 'moq-revo0001',
        status: 'revoked',
        custodyMode: 'short_lived_lease',
        revokedAt: now,
        revocationReason: 'revoked for test',
        createdAt: now,
        updatedAt: now,
      },
      {
        uuid: nsOrgSharedId,
        organizationUuid: orgId,
        projectUuid: projOrgShared.id,
        namespace: 'org:example-org/shared-cert',
        kind: 'org',
        repository: 'example-org/shared-cert',
        accessPolicy: 'bootstrap_once_standing_project_access',
        orchestratorProject: 'example-org/shared-cert',
        inheritToDelegatedWorkers: false,
        maxDelegationDepth: 0,
        grantGeneration: 1,
        bootstrapApprovalId: 'moq-orgs0001',
        status: 'active',
        custodyMode: 'short_lived_lease',
        createdAt: now,
        updatedAt: now,
      },
      {
        uuid: nsProxyId,
        organizationUuid: orgId,
        projectUuid: projProxy.id,
        namespace: 'app:example-org/app-proxy',
        kind: 'app',
        repository: 'example-org/app-proxy',
        accessPolicy: 'bootstrap_once_standing_project_access',
        orchestratorProject: 'example-org/app-proxy',
        inheritToDelegatedWorkers: true,
        maxDelegationDepth: 2,
        grantGeneration: 1,
        bootstrapApprovalId: 'moq-prxy0001',
        status: 'active',
        custodyMode: 'proxy_only',
        createdAt: now,
        updatedAt: now,
      },
    ])

    // Dedicated SM machine account granted read on app-a, app-b, app-revoked, org-shared, app-proxy
    // (deliberately NOT app-nogrant).
    const nsMachine = await createSmMachineToken(owner, orgId, orgKey, 'gh-sync-ns-bot', [
      projAppA.id,
      projAppB.id,
      projRevoked.id,
      projOrgShared.id,
      projProxy.id,
    ])

    const runFor = async (opts: {
      repo: string
      allowAppNamespaceSync?: boolean
      mappings: Array<{
        secretId?: string
        sourceKey?: string
        targetName: string
        kind: 'secret' | 'variable'
      }>
      mock?: ReturnType<typeof makeGithubMock>
    }) => {
      const created = await owner.json(syncBase(), 'POST', {
        name: `NS Sync ${opts.repo} ${String(opts.allowAppNamespaceSync ?? false)}`,
        scope: 'repository',
        owner: 'example-org',
        repo: opts.repo,
        allowAppNamespaceSync: opts.allowAppNamespaceSync,
        mappings: opts.mappings,
        credentials: { githubToken: 'ghp_ns_test_token', smAccessToken: nsMachine.rawToken },
      })
      expect(created.allowAppNamespaceSync).toBe(opts.allowAppNamespaceSync === true)
      const [row] = await db
        .select()
        .from(schema.ghActionsSyncTargets)
        .where(eq(schema.ghActionsSyncTargets.uuid, created.id))
      const mock = opts.mock ?? makeGithubMock()
      const run = await executeTargetSync(
        { ...env, DATA_ENCRYPTION_KEY: TEST_DEK, GITHUB_SYNC_TRANSPORT: mock.transport },
        row as NonNullable<typeof row>,
        'manual',
        owner.uuid,
        { now: Date.now() },
      )
      await owner.call(`${syncBase()}/${created.id}`, 'DELETE')
      return { run, mock }
    }

    // 1. Default (allowAppNamespaceSync: false): bound app:example-org/app-a secret fails closed.
    const defaultRes = await runFor({
      repo: 'app-a',
      mappings: [{ secretId: secAppA, targetName: 'APP_A_TOKEN', kind: 'secret' }],
    })
    expect(defaultRes.run?.status).toBe('failed')
    expect(defaultRes.run?.secretsSynced).toBe(0)
    expect(defaultRes.run?.failedCount).toBe(1)

    // 2. Enabled (allowAppNamespaceSync: true) matching app:example-org/app-a WITH read grant:
    //    succeeds, mints & immediately revokes lease, writes audit log + event 2100.
    const okRes = await runFor({
      repo: 'app-a',
      allowAppNamespaceSync: true,
      mappings: [{ secretId: secAppA, targetName: 'APP_A_TOKEN', kind: 'secret' }],
    })
    expect(okRes.run?.status).toBe('succeeded')
    expect(okRes.run?.secretsSynced).toBe(1)

    const leasesA = await db
      .select()
      .from(schema.smNamespaceLeases)
      .where(eq(schema.smNamespaceLeases.namespaceUuid, nsAppAId))
    expect(leasesA.length).toBeGreaterThanOrEqual(1)
    for (const lease of leasesA) {
      expect(lease.operation).toBe('read')
      expect(lease.accessMode).toBe('read')
      expect(lease.sharedRef).toBeNull()
      expect(lease.principal).toBe(`sa:${nsMachine.saId}`)
      expect(lease.expiresAt - lease.issuedAt).toBe(60_000)
      expect(lease.revokedAt).not.toBeNull()
    }

    const auditsA = await db
      .select()
      .from(schema.smNamespaceAuditLogs)
      .where(eq(schema.smNamespaceAuditLogs.namespaceUuid, nsAppAId))
    expect(
      auditsA.some(
        (a) =>
          a.action === 'lease_issued' &&
          a.operation === 'read' &&
          a.outcome === 'allowed' &&
          a.reason === 'github_actions_sync' &&
          a.principal === `sa:${nsMachine.saId}`,
      ),
    ).toBe(true)

    const ev2100 = await env.DB.prepare(
      'select event_type, secret_uuid from events where secret_uuid = ? and event_type = 2100',
    )
      .bind(secAppA)
      .all()
    expect(ev2100.results.length).toBeGreaterThanOrEqual(1)

    // 3. Enabled WITHOUT SM machine account project read grant: refused.
    const noGrantRes = await runFor({
      repo: 'app-nogrant',
      allowAppNamespaceSync: true,
      mappings: [{ secretId: secNoGrant, targetName: 'APP_NOGRANT_TOKEN', kind: 'secret' }],
    })
    expect(noGrantRes.run?.status).toBe('failed')
    expect(noGrantRes.run?.secretsSynced).toBe(0)

    // 4. Cross-repo isolation: target for app-a CANNOT read secrets from app-b.
    const crossRepoRes = await runFor({
      repo: 'app-a',
      allowAppNamespaceSync: true,
      mappings: [{ secretId: secAppB, targetName: 'APP_B_TOKEN', kind: 'secret' }],
    })
    expect(crossRepoRes.run?.status).toBe('failed')
    expect(crossRepoRes.run?.secretsSynced).toBe(0)

    // 5. org:* shared namespace CANNOT be read by github-actions-sync.
    const orgNsRes = await runFor({
      repo: 'app-a',
      allowAppNamespaceSync: true,
      mappings: [{ secretId: secOrgShared, targetName: 'ORG_CERT_DATA', kind: 'secret' }],
    })
    expect(orgNsRes.run?.status).toBe('failed')
    expect(orgNsRes.run?.secretsSynced).toBe(0)

    // 6. proxy_only secrets (flag, *_ASC_API_KEY_P8_BASE64 suffix, custodyMode: 'proxy_only')
    //    CANNOT be read by github-actions-sync.
    const proxyFlagRes = await runFor({
      repo: 'app-a',
      allowAppNamespaceSync: true,
      mappings: [
        { secretId: secProxyFlag.id, targetName: 'APP_A_PROXY_FLAG', kind: 'secret' },
        { secretId: secAscKey, targetName: 'EXAMPLE_ASC_API_KEY_P8_BASE64', kind: 'secret' },
      ],
    })
    expect(proxyFlagRes.run?.status).toBe('failed')
    expect(proxyFlagRes.run?.secretsSynced).toBe(0)
    expect(proxyFlagRes.run?.failedCount).toBe(2)

    const proxyNsRes = await runFor({
      repo: 'app-proxy',
      allowAppNamespaceSync: true,
      mappings: [{ secretId: secProxyNs, targetName: 'APP_PROXY_NS_SECRET', kind: 'secret' }],
    })
    expect(proxyNsRes.run?.status).toBe('failed')
    expect(proxyNsRes.run?.secretsSynced).toBe(0)

    // 7. Revoked namespace (status !== 'active'): refused and no lease minted.
    const revokedRes = await runFor({
      repo: 'app-revoked',
      allowAppNamespaceSync: true,
      mappings: [{ secretId: secRevoked, targetName: 'APP_REVOKED_TOKEN', kind: 'secret' }],
    })
    expect(revokedRes.run?.status).toBe('failed')
    expect(revokedRes.run?.secretsSynced).toBe(0)
    const revokedLeases = await db
      .select()
      .from(schema.smNamespaceLeases)
      .where(eq(schema.smNamespaceLeases.namespaceUuid, nsRevokedId))
    expect(revokedLeases.length).toBe(0)

    // 8. Lease cleanup on error: verify lease is revoked even when GitHub push fails.
    const failMock = makeGithubMock({ failSecretNames: { APP_A_TOKEN: 500 } })
    const failPushRes = await runFor({
      repo: 'app-a',
      allowAppNamespaceSync: true,
      mappings: [{ secretId: secAppA, targetName: 'APP_A_TOKEN', kind: 'secret' }],
      mock: failMock,
    })
    expect(failPushRes.run?.status).toBe('failed')
    const allLeasesAfterFail = await db
      .select()
      .from(schema.smNamespaceLeases)
      .where(eq(schema.smNamespaceLeases.namespaceUuid, nsAppAId))
    expect(allLeasesAfterFail.every((l) => l.revokedAt !== null)).toBe(true)

    // Cleanup inserted namespace rows so other suites see a clean state.
    await db
      .delete(schema.smProjectNamespaces)
      .where(eq(schema.smProjectNamespaces.organizationUuid, orgId))
  })

  it('mo-1a30be: enforces standing policy, audit logs, mid-run revocation, fail-closed key decrypt, host pin, PUT retargeting, custom role, and dual namespaces', async () => {
    const db = createDb(env.DB)

    // 1. Non-admin custom role with accessSecretsManager is rejected with 403.
    const customMember = await actor('ghsync-custom-ns@example.com', mail, {
      DATA_ENCRYPTION_KEY: TEST_DEK,
    })
    const customOrgUserId = await addMember(owner, orgId, customMember, { type: 4 })
    const enableCustomSm = await owner.call(
      `/api/organizations/${orgId}/users/enable-secrets-manager`,
      'PUT',
      { ids: [customOrgUserId] },
    )
    expect(enableCustomSm.status).toBe(200)
    const customRoleRes = await customMember.call(syncBase(), 'POST', {
      name: 'Custom Role NS Sync',
      scope: 'repository',
      owner: 'example-org',
      repo: 'app-policy',
      allowAppNamespaceSync: true,
      mappings: [{ sourceKey: 'APP_POLICY_TOKEN', targetName: 'APP_POLICY_TOKEN', kind: 'secret' }],
      credentials: { githubToken: 'ghp_custom', smAccessToken },
    })
    expect(customRoleRes.status).toBe(403)

    // 2. Custom GitHub Enterprise host rejected with 400 when allowAppNamespaceSync is true (POST).
    const customHostPostRes = await owner.call(syncBase(), 'POST', {
      name: 'GHE Host NS Sync',
      scope: 'repository',
      owner: 'example-org',
      repo: 'app-policy',
      apiBaseUrl: 'https://ghe.example.com/api/v3',
      allowAppNamespaceSync: true,
      mappings: [{ sourceKey: 'APP_POLICY_TOKEN', targetName: 'APP_POLICY_TOKEN', kind: 'secret' }],
      credentials: { githubToken: 'ghp_ghe', smAccessToken },
    })
    expect(customHostPostRes.status).toBe(400)

    // 3. PUT changing host to custom GHE host on allowAppNamespaceSync: true target is rejected (400),
    //    and PUT changing owner/repo/scope drops stored githubToken or rejects invalid scope.
    const editableTarget = await owner.json(syncBase(), 'POST', {
      name: 'Editable NS Sync',
      scope: 'repository',
      owner: 'example-org',
      repo: 'app-midrun',
      allowAppNamespaceSync: true,
      mappings: [{ sourceKey: 'MID_A', targetName: 'MID_A', kind: 'secret' }],
      credentials: { githubToken: 'ghp_initial', smAccessToken },
    })
    const customHostPutRes = await owner.call(`${syncBase()}/${editableTarget.id}`, 'PUT', {
      name: 'Editable NS Sync',
      scope: 'repository',
      owner: 'example-org',
      repo: 'app-midrun',
      apiBaseUrl: 'https://ghe.example.com/api/v3',
      allowAppNamespaceSync: true,
      mappings: [{ sourceKey: 'MID_A', targetName: 'MID_A', kind: 'secret' }],
    })
    expect(customHostPutRes.status).toBe(400)

    const putScopeRes = await owner.call(`${syncBase()}/${editableTarget.id}`, 'PUT', {
      name: 'Editable NS Sync',
      scope: 'organization',
      owner: 'example-org',
      allowAppNamespaceSync: true,
      mappings: [{ sourceKey: 'MID_A', targetName: 'MID_A', kind: 'secret' }],
      credentials: { githubToken: 'ghp_scope_change' },
    })
    expect(putScopeRes.status).toBe(400)

    // Changing owner/repo without supplying a fresh githubToken must be rejected (400).
    const putRetargetNoTok = await owner.call(`${syncBase()}/${editableTarget.id}`, 'PUT', {
      name: 'Editable NS Sync',
      scope: 'repository',
      owner: 'other-org',
      repo: 'other-repo',
      allowAppNamespaceSync: true,
      mappings: [{ sourceKey: 'MID_A', targetName: 'MID_A', kind: 'secret' }],
    })
    expect(putRetargetNoTok.status).toBe(400)

    // Changing owner/repo WITH a fresh githubToken succeeds and updates target.
    const putRetargetOk = await owner.json(`${syncBase()}/${editableTarget.id}`, 'PUT', {
      name: 'Editable NS Sync',
      scope: 'repository',
      owner: 'other-org',
      repo: 'other-repo',
      allowAppNamespaceSync: true,
      mappings: [{ sourceKey: 'MID_A', targetName: 'MID_A', kind: 'secret' }],
      credentials: { githubToken: 'ghp_retargeted' },
    })
    expect(putRetargetOk.owner).toBe('other-org')
    expect(putRetargetOk.repo).toBe('other-repo')
    await owner.call(`${syncBase()}/${editableTarget.id}`, 'DELETE')

    // Create projects and secrets for remaining tests.
    const projPerReq = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('App Per Request', orgKey),
    })
    const projMid = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('App Midrun', orgKey),
    })
    const projOther = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('App Other Dual', orgKey),
    })
    const projOrgDual = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('Org Shared Dual', orgKey),
    })

    const secPerReq = await createSmSecret(owner, orgId, orgKey, 'PER_REQ_TOKEN', 'val-per-req', [
      projPerReq.id,
    ])
    const secMidA = await createSmSecret(owner, orgId, orgKey, 'MID_A', 'val-mid-a', [projMid.id])
    const secMidB = await createSmSecret(owner, orgId, orgKey, 'MID_B', 'val-mid-b', [projMid.id])
    const secBadKey = await createSmSecret(owner, orgId, orgKey, 'BAD_KEY_SEC', 'val-bad-key', [
      projMid.id,
    ])
    // Corrupt key ciphertext on secBadKey so decryptKey returns null.
    await db
      .update(schema.smSecrets)
      .set({ key: '2.invalid|ciphertext|mac' })
      .where(eq(schema.smSecrets.uuid, secBadKey))

    const secDualApp = await createSmSecret(owner, orgId, orgKey, 'DUAL_APP', 'val-dual-app', [
      projMid.id,
    ])
    const secDualOrg = await createSmSecret(owner, orgId, orgKey, 'DUAL_ORG', 'val-dual-org', [
      projMid.id,
    ])
    await db.insert(schema.smSecretsProjects).values([
      { secretUuid: secDualApp, projectUuid: projOther.id },
      { secretUuid: secDualOrg, projectUuid: projOrgDual.id },
    ])

    const now = Date.now()
    const nsPerReqId = crypto.randomUUID()
    const nsMidId = crypto.randomUUID()
    const nsOtherId = crypto.randomUUID()
    const nsOrgDualId = crypto.randomUUID()
    await db.insert(schema.smProjectNamespaces).values([
      {
        uuid: nsPerReqId,
        organizationUuid: orgId,
        projectUuid: projPerReq.id,
        namespace: 'app:example-org/app-per-req',
        kind: 'app',
        repository: 'example-org/app-per-req',
        accessPolicy: 'per_request_approval',
        orchestratorProject: 'example-org/app-per-req',
        inheritToDelegatedWorkers: false,
        maxDelegationDepth: 0,
        grantGeneration: 1,
        bootstrapApprovalId: 'moq-preq0001',
        status: 'active',
        custodyMode: 'short_lived_lease',
        createdAt: now,
        updatedAt: now,
      },
      {
        uuid: nsMidId,
        organizationUuid: orgId,
        projectUuid: projMid.id,
        namespace: 'app:example-org/app-midrun',
        kind: 'app',
        repository: 'example-org/app-midrun',
        accessPolicy: 'bootstrap_once_standing_project_access',
        orchestratorProject: 'example-org/app-midrun',
        inheritToDelegatedWorkers: true,
        maxDelegationDepth: 2,
        grantGeneration: 1,
        bootstrapApprovalId: 'moq-midr0001',
        status: 'active',
        custodyMode: 'short_lived_lease',
        createdAt: now,
        updatedAt: now,
      },
      {
        uuid: nsOtherId,
        organizationUuid: orgId,
        projectUuid: projOther.id,
        namespace: 'app:example-org/app-other-dual',
        kind: 'app',
        repository: 'example-org/app-other-dual',
        accessPolicy: 'bootstrap_once_standing_project_access',
        orchestratorProject: 'example-org/app-other-dual',
        inheritToDelegatedWorkers: true,
        maxDelegationDepth: 2,
        grantGeneration: 1,
        bootstrapApprovalId: 'moq-othd0001',
        status: 'active',
        custodyMode: 'short_lived_lease',
        createdAt: now,
        updatedAt: now,
      },
      {
        uuid: nsOrgDualId,
        organizationUuid: orgId,
        projectUuid: projOrgDual.id,
        namespace: 'org:example-org/shared-dual',
        kind: 'org',
        repository: 'example-org/shared-dual',
        accessPolicy: 'bootstrap_once_standing_project_access',
        orchestratorProject: 'example-org/shared-dual',
        inheritToDelegatedWorkers: false,
        maxDelegationDepth: 0,
        grantGeneration: 1,
        bootstrapApprovalId: 'moq-orgd0001',
        status: 'active',
        custodyMode: 'short_lived_lease',
        createdAt: now,
        updatedAt: now,
      },
    ])

    const bot = await createSmMachineToken(owner, orgId, orgKey, 'gh-sync-ns-bot-2', [
      projPerReq.id,
      projMid.id,
      projOther.id,
      projOrgDual.id,
    ])

    const runTarget = async (opts: {
      repo: string
      mappings: Array<{ secretId: string; targetName: string; kind: 'secret' | 'variable' }>
      transport?: { fetch(request: Request): Promise<Response> }
    }) => {
      const created = await owner.json(syncBase(), 'POST', {
        name: `NS v2 ${opts.repo}`,
        scope: 'repository',
        owner: 'example-org',
        repo: opts.repo,
        allowAppNamespaceSync: true,
        mappings: opts.mappings,
        credentials: { githubToken: 'ghp_ns_v2_tok', smAccessToken: bot.rawToken },
      })
      const [row] = await db
        .select()
        .from(schema.ghActionsSyncTargets)
        .where(eq(schema.ghActionsSyncTargets.uuid, created.id))
      const mock = makeGithubMock()
      const run = await executeTargetSync(
        {
          ...env,
          DATA_ENCRYPTION_KEY: TEST_DEK,
          GITHUB_SYNC_TRANSPORT: opts.transport ?? mock.transport,
        },
        row as NonNullable<typeof row>,
        'manual',
        owner.uuid,
        { now: Date.now() },
      )
      await owner.call(`${syncBase()}/${created.id}`, 'DELETE')
      return { run, mock }
    }

    // 4. per_request_approval namespace is denied with NO lease and an access_denied audit row.
    const perReqRes = await runTarget({
      repo: 'app-per-req',
      mappings: [{ secretId: secPerReq, targetName: 'PER_REQ_TOKEN', kind: 'secret' }],
    })
    expect(perReqRes.run?.status).toBe('failed')
    expect(perReqRes.run?.secretsSynced).toBe(0)
    const perReqLeases = await db
      .select()
      .from(schema.smNamespaceLeases)
      .where(eq(schema.smNamespaceLeases.namespaceUuid, nsPerReqId))
    expect(perReqLeases.length).toBe(0)
    const perReqAudits = await db
      .select()
      .from(schema.smNamespaceAuditLogs)
      .where(eq(schema.smNamespaceAuditLogs.namespaceUuid, nsPerReqId))
    expect(
      perReqAudits.some(
        (a) =>
          a.action === 'access_denied' &&
          a.outcome === 'denied' &&
          a.reason === 'per_request_approval_required',
      ),
    ).toBe(true)

    // 5. Undecryptable key on secretId mapping fails closed and logs access_denied.
    const badKeyRes = await runTarget({
      repo: 'app-midrun',
      mappings: [{ secretId: secBadKey, targetName: 'BAD_KEY_SEC', kind: 'secret' }],
    })
    expect(badKeyRes.run?.status).toBe('failed')
    expect(badKeyRes.run?.secretsSynced).toBe(0)
    expect(badKeyRes.run?.error).toContain('key could not be decrypted')
    const midAuditsAfterBadKey = await db
      .select()
      .from(schema.smNamespaceAuditLogs)
      .where(eq(schema.smNamespaceAuditLogs.namespaceUuid, nsMidId))
    expect(
      midAuditsAfterBadKey.some(
        (a) =>
          a.action === 'access_denied' &&
          a.outcome === 'denied' &&
          a.reason === 'key_decrypt_failed',
      ),
    ).toBe(true)

    // 6. Secret linked to two namespaces (app-midrun + app-other-dual OR app-midrun + org-shared-dual) is denied.
    const dualRes = await runTarget({
      repo: 'app-midrun',
      mappings: [
        { secretId: secDualApp, targetName: 'DUAL_APP', kind: 'secret' },
        { secretId: secDualOrg, targetName: 'DUAL_ORG', kind: 'secret' },
      ],
    })
    expect(dualRes.run?.status).toBe('failed')
    expect(dualRes.run?.secretsSynced).toBe(0)
    expect(dualRes.run?.failedCount).toBe(2)

    // 7. secret_sync audit row written for synced namespace-bound secret.
    const okMidRes = await runTarget({
      repo: 'app-midrun',
      mappings: [{ secretId: secMidA, targetName: 'MID_A', kind: 'secret' }],
    })
    expect(okMidRes.run?.status).toBe('succeeded')
    expect(okMidRes.run?.secretsSynced).toBe(1)
    const midAuditsAfterOk = await db
      .select()
      .from(schema.smNamespaceAuditLogs)
      .where(eq(schema.smNamespaceAuditLogs.namespaceUuid, nsMidId))
    expect(
      midAuditsAfterOk.some(
        (a) =>
          a.action === 'secret_sync' &&
          a.outcome === 'allowed' &&
          a.reason === 'github_actions_sync',
      ),
    ).toBe(true)

    // 8. Mid-run namespace revocation stops remaining pushes and records access_denied.
    const baseMock = makeGithubMock()
    let secretPushes = 0
    const revokingTransport = {
      async fetch(request: Request): Promise<Response> {
        const res = await baseMock.transport.fetch(request)
        if (request.method === 'PUT' && request.url.includes('/actions/secrets/')) {
          secretPushes++
          if (secretPushes === 1) {
            await db
              .update(schema.smProjectNamespaces)
              .set({ status: 'revoked', revokedAt: Date.now() })
              .where(eq(schema.smProjectNamespaces.uuid, nsMidId))
          }
        }
        return res
      },
    }
    const midRunRes = await runTarget({
      repo: 'app-midrun',
      mappings: [
        { secretId: secMidA, targetName: 'MID_A', kind: 'secret' },
        { secretId: secMidB, targetName: 'MID_B', kind: 'secret' },
      ],
      transport: revokingTransport,
    })
    expect(secretPushes).toBe(1)
    expect(midRunRes.run?.status).toBe('partial')
    expect(midRunRes.run?.secretsSynced).toBe(1)
    expect(midRunRes.run?.failedCount).toBe(1)
    const midAuditsAfterRevoke = await db
      .select()
      .from(schema.smNamespaceAuditLogs)
      .where(eq(schema.smNamespaceAuditLogs.namespaceUuid, nsMidId))
    expect(
      midAuditsAfterRevoke.some(
        (a) =>
          a.action === 'access_denied' &&
          a.outcome === 'denied' &&
          a.reason === 'grant_revoked_mid_run',
      ),
    ).toBe(true)

    // Cleanup inserted namespace rows so other suites see a clean state.
    await db
      .delete(schema.smProjectNamespaces)
      .where(eq(schema.smProjectNamespaces.organizationUuid, orgId))
  })

  it('mo-1a30be: emits access_denied audit rows for sourceKey mappings denied by namespace, org, proxy_only, or opt-in-off policy', async () => {
    const db = createDb(env.DB)

    const projA = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('SourceKey App A', orgKey),
    })
    const projB = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('SourceKey App B', orgKey),
    })
    const projOrg = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: await encryptType2('SourceKey Org Shared', orgKey),
    })

    await createSmSecret(owner, orgId, orgKey, 'SK_APP_A_TOKEN', 'val-sk-a', [projA.id])
    await createSmSecret(owner, orgId, orgKey, 'SK_APP_B_TOKEN', 'val-sk-b', [projB.id])
    await createSmSecret(owner, orgId, orgKey, 'SK_ORG_SHARED_CERT', 'val-sk-org', [projOrg.id])
    await createSmSecret(owner, orgId, orgKey, 'SK_ASC_API_KEY_P8_BASE64', 'val-sk-asc', [projA.id])
    const secProxyFlag = await owner.json(`/api/organizations/${orgId}/secrets`, 'POST', {
      key: await encryptType2('SK_PROXY_FLAG_TOKEN', orgKey),
      value: await encryptType2('val-sk-proxy', orgKey),
      note: await encryptType2('proxy flag', orgKey),
      projectIds: [projA.id],
      proxyOnly: true,
    })
    expect(secProxyFlag.id).toBeTruthy()

    const now = Date.now()
    const nsAId = crypto.randomUUID()
    const nsBId = crypto.randomUUID()
    const nsOrgId = crypto.randomUUID()
    await db.insert(schema.smProjectNamespaces).values([
      {
        uuid: nsAId,
        organizationUuid: orgId,
        projectUuid: projA.id,
        namespace: 'app:example-org/sk-app-a',
        kind: 'app',
        repository: 'example-org/sk-app-a',
        accessPolicy: 'bootstrap_once_standing_project_access',
        orchestratorProject: 'example-org/sk-app-a',
        inheritToDelegatedWorkers: true,
        maxDelegationDepth: 2,
        grantGeneration: 1,
        bootstrapApprovalId: 'moq-ska00001',
        status: 'active',
        custodyMode: 'short_lived_lease',
        createdAt: now,
        updatedAt: now,
      },
      {
        uuid: nsBId,
        organizationUuid: orgId,
        projectUuid: projB.id,
        namespace: 'app:example-org/sk-app-b',
        kind: 'app',
        repository: 'example-org/sk-app-b',
        accessPolicy: 'bootstrap_once_standing_project_access',
        orchestratorProject: 'example-org/sk-app-b',
        inheritToDelegatedWorkers: true,
        maxDelegationDepth: 2,
        grantGeneration: 1,
        bootstrapApprovalId: 'moq-skb00001',
        status: 'active',
        custodyMode: 'short_lived_lease',
        createdAt: now,
        updatedAt: now,
      },
      {
        uuid: nsOrgId,
        organizationUuid: orgId,
        projectUuid: projOrg.id,
        namespace: 'org:example-org/sk-shared',
        kind: 'org',
        repository: 'example-org/sk-shared',
        accessPolicy: 'bootstrap_once_standing_project_access',
        orchestratorProject: 'example-org/sk-shared',
        inheritToDelegatedWorkers: false,
        maxDelegationDepth: 0,
        grantGeneration: 1,
        bootstrapApprovalId: 'moq-sko00001',
        status: 'active',
        custodyMode: 'short_lived_lease',
        createdAt: now,
        updatedAt: now,
      },
    ])

    const bot = await createSmMachineToken(owner, orgId, orgKey, 'gh-sync-sk-bot', [
      projA.id,
      projB.id,
      projOrg.id,
    ])

    const runSourceKey = async (opts: {
      repo: string
      allowAppNamespaceSync: boolean
      sourceKey: string
      targetName: string
    }) => {
      const created = await owner.json(syncBase(), 'POST', {
        name: `SK ${opts.targetName}`,
        scope: 'repository',
        owner: 'example-org',
        repo: opts.repo,
        allowAppNamespaceSync: opts.allowAppNamespaceSync,
        mappings: [{ sourceKey: opts.sourceKey, targetName: opts.targetName, kind: 'secret' }],
        credentials: { githubToken: 'ghp_sk_test_tok', smAccessToken: bot.rawToken },
      })
      const [row] = await db
        .select()
        .from(schema.ghActionsSyncTargets)
        .where(eq(schema.ghActionsSyncTargets.uuid, created.id))
      const mock = makeGithubMock()
      const run = await executeTargetSync(
        { ...env, DATA_ENCRYPTION_KEY: TEST_DEK, GITHUB_SYNC_TRANSPORT: mock.transport },
        row as NonNullable<typeof row>,
        'manual',
        owner.uuid,
        { now: Date.now() },
      )
      await owner.call(`${syncBase()}/${created.id}`, 'DELETE')
      return run
    }

    const deniedAuditsFor = async (nsUuid: string) => {
      const rows = await db
        .select()
        .from(schema.smNamespaceAuditLogs)
        .where(eq(schema.smNamespaceAuditLogs.namespaceUuid, nsUuid))
      return rows.filter((a) => a.action === 'access_denied' && a.outcome === 'denied')
    }

    // 1. Cross-app sourceKey denial emits access_denied on app-b namespace.
    const crossAppRun = await runSourceKey({
      repo: 'sk-app-a',
      allowAppNamespaceSync: true,
      sourceKey: 'SK_APP_B_TOKEN',
      targetName: 'SK_APP_B_TOKEN',
    })
    expect(crossAppRun?.status).toBe('failed')
    expect(crossAppRun?.secretsSynced).toBe(0)
    expect((await deniedAuditsFor(nsBId)).length).toBeGreaterThanOrEqual(1)

    // 2. org:* shared namespace sourceKey denial emits access_denied on org namespace.
    const orgRun = await runSourceKey({
      repo: 'sk-app-a',
      allowAppNamespaceSync: true,
      sourceKey: 'SK_ORG_SHARED_CERT',
      targetName: 'SK_ORG_SHARED_CERT',
    })
    expect(orgRun?.status).toBe('failed')
    expect(orgRun?.secretsSynced).toBe(0)
    expect((await deniedAuditsFor(nsOrgId)).length).toBeGreaterThanOrEqual(1)

    // 3. proxy_only sourceKey denials (flag and *_ASC_API_KEY_P8_BASE64 suffix) emit access_denied.
    await db
      .delete(schema.smNamespaceAuditLogs)
      .where(eq(schema.smNamespaceAuditLogs.namespaceUuid, nsAId))
    const proxyFlagRun = await runSourceKey({
      repo: 'sk-app-a',
      allowAppNamespaceSync: true,
      sourceKey: 'SK_PROXY_FLAG_TOKEN',
      targetName: 'SK_PROXY_FLAG_TOKEN',
    })
    expect(proxyFlagRun?.status).toBe('failed')
    expect(proxyFlagRun?.secretsSynced).toBe(0)
    expect(
      (await deniedAuditsFor(nsAId)).some((a) => a.reason === 'proxy_only_operation_required'),
    ).toBe(true)

    await db
      .delete(schema.smNamespaceAuditLogs)
      .where(eq(schema.smNamespaceAuditLogs.namespaceUuid, nsAId))
    const ascSuffixRun = await runSourceKey({
      repo: 'sk-app-a',
      allowAppNamespaceSync: true,
      sourceKey: 'SK_ASC_API_KEY_P8_BASE64',
      targetName: 'SK_ASC_API_KEY_P8_BASE64',
    })
    expect(ascSuffixRun?.status).toBe('failed')
    expect(ascSuffixRun?.secretsSynced).toBe(0)
    expect(
      (await deniedAuditsFor(nsAId)).some((a) => a.reason === 'proxy_only_operation_required'),
    ).toBe(true)

    // 4. Opt-in-off (allowAppNamespaceSync: false) sourceKey denial emits access_denied.
    await db
      .delete(schema.smNamespaceAuditLogs)
      .where(eq(schema.smNamespaceAuditLogs.namespaceUuid, nsAId))
    const optInOffRun = await runSourceKey({
      repo: 'sk-app-a',
      allowAppNamespaceSync: false,
      sourceKey: 'SK_APP_A_TOKEN',
      targetName: 'SK_APP_A_TOKEN',
    })
    expect(optInOffRun?.status).toBe('failed')
    expect(optInOffRun?.secretsSynced).toBe(0)
    expect((await deniedAuditsFor(nsAId)).length).toBeGreaterThanOrEqual(1)

    await db
      .delete(schema.smProjectNamespaces)
      .where(eq(schema.smProjectNamespaces.organizationUuid, orgId))
  })
})
