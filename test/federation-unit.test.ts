// Federation building blocks (TASKS #308): signatures, address checks, identity at rest.
import { env } from 'cloudflare:workers'
import { describe, expect, it } from 'vitest'
import { assertForwardable } from '../src/federation/hosting'
import { fingerprintOf, loadIdentity, normaliseFingerprint } from '../src/federation/identity'
import { parsePeerDomain, readText, relayBody, safeFetch } from '../src/federation/net'
import { sanitizeCipher } from '../src/federation/sanitize'
import {
  contentDigest,
  parseSignature,
  signatureBase,
  signRequest,
  verifyRequest,
} from '../src/federation/signature'

describe('HTTP message signatures', () => {
  it('signs and verifies with a fixed component list', async () => {
    const pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair
    const pub = new Uint8Array(
      (await crypto.subtle.exportKey('raw', pair.publicKey)) as ArrayBuffer,
    )
    const pubB64u = btoa(String.fromCharCode(...pub))
      .replaceAll('+', '-')
      .replaceAll('/', '_')
      .replace(/=+$/, '')
    const url = 'https://peer.example.org/federation/v1/events'
    const body = new TextEncoder().encode('{"a":1}')
    const headers = new Headers()
    const keyid = '00000000-0000-0000-0000-000000000000'
    await signRequest('POST', url, headers, body, keyid, pair.privateKey)
    expect(headers.get('content-digest')).toBe(await contentDigest(body))
    const parsed = parseSignature(headers)
    expect(parsed?.params.keyid).toBe(keyid)
    if (!parsed) return
    const req = { method: 'POST', url, headers }
    expect(await verifyRequest(req, body, parsed, pubB64u)).toBeNull()
    expect(signatureBase(req, parsed.params)).toContain(
      '"@target-uri": https://peer.example.org/federation/v1/events',
    )
    expect(await verifyRequest({ ...req, url: `${url}?x=1` }, body, parsed, pubB64u)).toBe(
      'signature',
    )
    expect(await verifyRequest({ ...req, method: 'PUT' }, body, parsed, pubB64u)).toBe('signature')
    expect(await verifyRequest(req, new Uint8Array([1]), parsed, pubB64u)).toBe('digest')
    expect(await verifyRequest(req, body, parsed, pubB64u, Date.now() + 3600_000)).toBe('expired')
    // A different covered component list is not accepted at all.
    const changed = new Headers(headers)
    changed.set('signature-input', (headers.get('signature-input') ?? '').replace('"@method" ', ''))
    expect(parseSignature(changed)).toBeNull()
  })
})

describe('peer address checks', () => {
  it('accepts host names only', () => {
    expect(parsePeerDomain('Vault.Example.com')).toBe('vault.example.com')
    expect(parsePeerDomain('https://vault.example.com/')).toBe('vault.example.com')
    for (const bad of [
      '127.0.0.1',
      'localhost',
      'x.local',
      'a.internal',
      'vault.example.com:8443',
      'http://vault.example.com',
      'a b.example.com',
      '[::1]',
    ]) {
      expect(parsePeerDomain(bad)).toBeNull()
    }
  })
})

describe('instance identity', () => {
  it('creates one key pair, stores it encrypted and reloads it', async () => {
    const a = await loadIdentity(env)
    const b = await loadIdentity(env)
    expect(a.instanceId).toBe(b.instanceId)
    const row = await env.DB.prepare('SELECT private_key_enc FROM federation_identity').first<{
      private_key_enc: string
    }>()
    expect(row?.private_key_enc.startsWith('v1.')).toBe(true)
    // The wrong secret cannot open it.
    await expect(loadIdentity({ ...env, FEDERATION_KEY_SECRET: 'x'.repeat(40) })).rejects.toThrow()
    const fp = await fingerprintOf(a.publicKey)
    expect(normaliseFingerprint(fp.toLowerCase().replaceAll(':', ' '))).toBe(
      normaliseFingerprint(fp),
    )
  })
})

describe('privileged access through federation', () => {
  const org = '11111111-1111-4111-8111-111111111111'
  const cipher = '22222222-2222-4222-8222-222222222222'
  const col = '33333333-3333-4333-8333-333333333333'

  it('keeps partialData, the reduced row of a restricted item', () => {
    const out = sanitizeCipher(
      {
        id: cipher,
        organizationId: org,
        collectionIds: [col],
        type: 1,
        name: '2.name',
        login: null,
        partialData: '{"name":"2.name"}',
        edit: false,
        viewPassword: false,
        evil: 'dropped',
      },
      org,
      new Set([col]),
      'peer.example.com',
    )
    expect(out).toMatchObject({ partialData: '{"name":"2.name"}', login: null, edit: false })
    expect(out).not.toHaveProperty('evil')
  })

  it('forwards lease and access request routes, and nothing else new', () => {
    const none = new Uint8Array()
    const q = new URLSearchParams()
    for (const [method, path] of [
      ['GET', `/api/leases/ciphers/${cipher}/pre-check`],
      ['GET', `/api/leases/ciphers/${cipher}/state`],
      ['POST', `/api/leases/ciphers/${cipher}`],
      ['GET', '/api/leases/mine'],
      ['POST', `/api/leases/${cipher}/extend`],
      ['POST', `/api/leases/${cipher}/revoke`],
      ['GET', '/api/access-requests/inbox'],
      ['POST', `/api/access-requests/${cipher}/decision`],
      ['POST', `/api/access-requests/${cipher}/activate`],
    ] as const) {
      expect(() => assertForwardable(method, path, q, none), `${method} ${path}`).not.toThrow()
    }
    expect(() => assertForwardable('GET', '/api/leasesx', q, none)).toThrow()
    expect(() =>
      assertForwardable('GET', '/api/access-connectors/rotation/jobs', q, none),
    ).toThrow()
  })
})

describe('federation outbound timeout', () => {
  it('enforces the timeout across body reads after headers arrive', async () => {
    const realFetch = globalThis.fetch
    globalThis.fetch = (async () => {
      const body = new ReadableStream<Uint8Array>({
        start() {
          // Intentionally never closes or pushes chunks.
        },
      })
      return new Response(body, { status: 200 })
    }) as typeof fetch
    try {
      const res = await safeFetch(
        env,
        new Request('https://peer.example.com/federation/v1/info'),
        false,
        50,
      )
      const outcome = await Promise.race([
        readText(res, 4096)
          .then(() => 'resolved')
          .catch((err: unknown) => err),
        new Promise<string>((resolve) => setTimeout(() => resolve('hung'), 400)),
      ])
      expect(outcome).not.toBe('hung')
      expect(outcome).toBeInstanceOf(Error)
    } finally {
      globalThis.fetch = realFetch
    }
  })

  it('allows relayed attachment streams longer than the header deadline when chunks keep arriving', async () => {
    const realFetch = globalThis.fetch
    globalThis.fetch = (async () => {
      const body = new ReadableStream<Uint8Array>({
        async start(controller) {
          for (let i = 0; i < 4; i++) {
            await new Promise((r) => setTimeout(r, 25))
            controller.enqueue(new TextEncoder().encode(`chunk-${i}:`))
          }
          controller.close()
        },
      })
      return new Response(body, { status: 200 })
    }) as typeof fetch
    try {
      const res = await safeFetch(
        env,
        new Request('https://peer.example.com/attachments/a/b'),
        false,
        50,
      )
      const stream = relayBody(res, 80)
      const text = await new Response(stream).text()
      expect(text).toBe('chunk-0:chunk-1:chunk-2:chunk-3:')
    } finally {
      globalThis.fetch = realFetch
    }
  })

  it('aborts a relayed stream when the upstream stalls past the idle timeout', async () => {
    const realFetch = globalThis.fetch
    globalThis.fetch = (async () => {
      const body = new ReadableStream<Uint8Array>({
        start() {
          // Intentionally stalls after headers arrive.
        },
      })
      return new Response(body, { status: 200 })
    }) as typeof fetch
    try {
      const res = await safeFetch(
        env,
        new Request('https://peer.example.com/attachments/a/b'),
        false,
        50,
      )
      const stream = relayBody(res, 40)
      await expect(new Response(stream).text()).rejects.toThrow()
    } finally {
      globalThis.fetch = realFetch
    }
  })
})
