import { env } from 'cloudflare:workers'
import { Validator } from '@cfworker/json-schema'
import { describe, expect, it } from 'vitest'
import { parse } from 'yaml'
import raw from '../docs/api/openapi.yaml?raw'
import { AdminEventType } from '../src/admin/service'
import {
  BASE,
  createSession,
  freezeRateLimitWindow,
  liveSessionArtefacts,
  login,
  withEnv,
} from './helpers'
import { actor, createOrg, mailbox } from './org-helpers'

const P = '/api/cloudwarden/admin'

// Responses must match the documented schemas.
const spec = parse(raw) as any
const SPEC_URI = 'https://spec.example.com/openapi'
const absolute = (node: any): any => {
  if (Array.isArray(node)) return node.map(absolute)
  if (node && typeof node === 'object') {
    return Object.fromEntries(
      Object.entries(node).map(([k, v]) => [
        k,
        k === '$ref' && typeof v === 'string' && v.startsWith('#/') ? SPEC_URI + v : absolute(v),
      ]),
    )
  }
  return node
}
function matchesSpec(method: string, path: string, status: number, body: unknown) {
  const response = spec.paths[path]?.[method]?.responses?.[String(status)]
  expect(response, `${method} ${path} documents ${status}`).toBeDefined()
  const schema = response.content?.['application/json']?.schema
  const validator = new Validator(absolute(schema), '2020-12', false)
  validator.addSchema({ $id: SPEC_URI, components: absolute(spec.components) })
  const result = validator.validate(body)
  expect(result.valid, JSON.stringify(result.errors.slice(0, 3))).toBe(true)
}
let n = 0
const unique = (local: string) => `${local}${++n}@example.com`

interface Who {
  email: string
  token: string
  id: string
  over: Record<string, unknown>
  call(path: string, method?: string, body?: unknown): Promise<Response>
}

async function person(
  local: string,
  admin: boolean,
  extra: Record<string, unknown> = {},
): Promise<Who> {
  const email = unique(local)
  const s = await createSession(email)
  const over = {
    ADMIN_ENABLED: 'true',
    ADMIN_EMAILS: admin ? email : 'nobody@example.com',
    ...extra,
  }
  const call = (path: string, method = 'GET', body?: unknown) =>
    withEnv(over, path, {
      method,
      headers: {
        Authorization: `Bearer ${s.access_token}`,
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
  const profile = (await (await call('/api/accounts/profile')).json()) as { id: string }
  return { email, token: s.access_token, id: profile.id, over, call }
}

async function createSessionFor(email: string) {
  const res = await login(email)
  return ((await res.json()) as { access_token: string }).access_token
}

const events = async (type: number) =>
  (
    await env.DB.prepare('SELECT * FROM events WHERE event_type = ?1').bind(type).all<{
      user_uuid: string | null
      organization_uuid: string | null
      acting_user_uuid: string | null
    }>()
  ).results

describe('admin API access control', () => {
  const routes: [string, string][] = [
    ['GET', '/overview'],
    ['GET', '/users'],
    ['GET', '/invitations'],
    ['GET', '/organizations'],
    ['GET', '/diagnostics'],
    ['POST', '/users/x/disable'],
    ['PUT', '/users/x/role'],
    ['POST', '/users/x/role'],
    ['POST', '/users/x/enable'],
    ['POST', '/users/x/deauthorize'],
    ['POST', '/users/x/remove-2fa'],
    ['DELETE', '/users/x'],
    ['POST', '/invitations'],
    ['DELETE', '/invitations/a%40example.com'],
    ['DELETE', '/organizations/x'],
  ]

  it('answers 401 in the standard error shape without a bearer token', async () => {
    for (const [method, path] of routes) {
      const res = await withEnv({ ADMIN_ENABLED: 'true' }, `${P}${path}`, { method })
      expect(res.status, `${method} ${path}`).toBe(401)
      expect(await res.json()).toEqual({
        message: 'Unauthorized',
        validationErrors: null,
        object: 'error',
      })
    }
  })

  it('answers 403 for a signed-in user who is not an admin, on every route', async () => {
    const u = await person('plain', false)
    for (const [method, path] of routes) {
      const res = await u.call(
        `${P}${path}`,
        method,
        method === 'POST' || method === 'PUT' ? {} : undefined,
      )
      expect(res.status, `${method} ${path}`).toBe(403)
      expect(res.headers.get('cache-control')).toBe('no-store')
      expect(await res.json()).toEqual({
        message: 'Forbidden',
        validationErrors: null,
        object: 'error',
      })
    }
  })

  it('answers 403 for a listed admin when ADMIN_ENABLED is not true', async () => {
    const a = await person('off', true)
    const res = await withEnv({ ...a.over, ADMIN_ENABLED: 'false' }, `${P}/overview`, {
      headers: { Authorization: `Bearer ${a.token}` },
    })
    expect(res.status).toBe(403)
  })

  it('matches admin addresses case-insensitively', async () => {
    const a = await person('case', true)
    const res = await a.call(`${P}/overview`)
    expect(res.status).toBe(200)
    const upper = await withEnv(
      { ...a.over, ADMIN_EMAILS: ` ${a.email.toUpperCase()} ` },
      `${P}/overview`,
      {
        headers: { Authorization: `Bearer ${a.token}` },
      },
    )
    expect(upper.status).toBe(200)
  })

  it('rate limits per admin and does not count other admins', async () => {
    const restore = freezeRateLimitWindow()
    try {
      const a = await person('rl', true)
      const b = await person('rl', true)
      await env.DB.prepare(
        'INSERT INTO admin_rate_limits (key, window_start, count) VALUES (?1, ?2, 1000)',
      )
        .bind(`adminapi:${a.id}`, Math.floor(Date.now() / 60_000) * 60_000)
        .run()
      const limited = await a.call(`${P}/overview`)
      expect(limited.status).toBe(429)
      expect(limited.headers.get('retry-after')).toBe('60')
      expect((await limited.json()) as { object: string }).toMatchObject({ object: 'error' })
      expect((await b.call(`${P}/overview`)).status).toBe(200)
    } finally {
      restore()
    }
  })
})

describe('admin API hardening', () => {
  it('refuses an admin address that is not email verified, on the API and /me', async () => {
    const a = await person('unver', true)
    await env.DB.prepare('UPDATE users SET verified_at = NULL WHERE uuid = ?1').bind(a.id).run()
    expect((await a.call(`${P}/overview`)).status).toBe(403)
    expect(await (await a.call('/api/cloudwarden/me')).json()).toEqual({
      isAdmin: false,
      email: a.email,
      role: 'owner',
      canCreateOrganizations: false,
    })
  })

  it('rate limits before the admin check, so non-admins are counted too', async () => {
    const restore = freezeRateLimitWindow()
    try {
      const u = await person('rlplain', false)
      await env.DB.prepare(
        'INSERT INTO admin_rate_limits (key, window_start, count) VALUES (?1, ?2, 1000)',
      )
        .bind(`adminapi:${u.id}`, Math.floor(Date.now() / 60_000) * 60_000)
        .run()
      expect((await u.call(`${P}/overview`)).status).toBe(429)
    } finally {
      restore()
    }
  })

  it('refuses destructive actions against other admin accounts but allows enabling', async () => {
    const a = await person('boss', true)
    const other = await person('boss2', true)
    // Make the first admin list both addresses.
    a.over.ADMIN_EMAILS = `${a.email},${other.email}`
    for (const [method, path] of [
      ['POST', 'disable'],
      ['POST', 'deauthorize'],
      ['POST', 'remove-2fa'],
      ['DELETE', ''],
    ] as const) {
      const res = await a.call(`${P}/users/${other.id}${path ? `/${path}` : ''}`, method)
      expect(res.status, `${method} ${path}`).toBe(400)
      expect(await res.json()).toMatchObject({
        message: expect.stringMatching(/admin account/),
        object: 'error',
      })
    }
    expect((await other.call('/api/accounts/profile')).status).toBe(200)
    expect((await a.call(`${P}/users/${other.id}/enable`, 'POST')).status).toBe(204)
    // Self deauthorize is refused for the same reason.
    expect((await a.call(`${P}/users/${a.id}/deauthorize`, 'POST')).status).toBe(400)
  })

  it('keeps admin audit events out of the affected user feed', async () => {
    const a = await person('feedadmin', true)
    const t = await person('feedtarget', false)
    expect((await a.call(`${P}/users/${t.id}/deauthorize`, 'POST')).status).toBe(204)
    // The stamp rotated, so sign the target in again for a fresh token.
    const fresh = await createSessionFor(t.email)
    await env.DB.prepare(
      'INSERT INTO events (uuid, event_type, user_uuid, event_date) VALUES (?1, 1000, ?2, ?3)',
    )
      .bind(crypto.randomUUID(), t.id, Date.now())
      .run()
    const res = await withEnv({}, '/api/events', { headers: { Authorization: `Bearer ${fresh}` } })
    expect(res.status).toBe(200)
    const body = (await res.json()) as { data: { type: number }[] }
    expect(body.data.map((e) => e.type)).toContain(1000)
    expect(body.data.every((e) => e.type < 9001 || e.type > 9014)).toBe(true)
    const rows = await events(AdminEventType.UserDeauthorized)
    expect(rows.some((e) => e.user_uuid === t.id)).toBe(true)
  })
})

describe('GET /api/cloudwarden/me', () => {
  it('reports isAdmin and email', async () => {
    const a = await person('me', true)
    const u = await person('me', false)
    expect(await (await a.call('/api/cloudwarden/me')).json()).toEqual({
      isAdmin: true,
      email: a.email,
      role: 'owner',
      canCreateOrganizations: true,
    })
    expect(await (await u.call('/api/cloudwarden/me')).json()).toEqual({
      isAdmin: false,
      email: u.email,
      role: 'user',
      canCreateOrganizations: false,
    })
    const res = await a.call('/api/cloudwarden/me')
    expect(res.headers.get('cache-control')).toBe('no-store')
  })
})

describe('admin API reads', () => {
  it('overview returns counts, version and config flags', async () => {
    const a = await person('ov', true)
    const res = await a.call(`${P}/overview`)
    expect(res.status).toBe(200)
    expect(res.headers.get('cache-control')).toBe('no-store')
    const body = (await res.json()) as any
    expect(body.counts.users).toBeGreaterThanOrEqual(1)
    expect(Object.keys(body.counts).sort()).toEqual(['ciphers', 'organizations', 'sends', 'users'])
    expect(typeof body.version).toBe('string')
    expect(body).toMatchObject({
      domain: BASE,
      signupsAllowed: true,
      adminEnabled: true,
      emailConfigured: false,
      jwtSecretConfigured: true,
    })
    expect(JSON.stringify(body)).not.toMatch(/secret-test/)
    matchesSpec('get', `${P}/overview`, 200, body)
  })

  it('lists users with the documented fields and paginates', async () => {
    const a = await person('list', true)
    const b = await person('list', false)
    await env.DB.prepare(
      "INSERT INTO twofactor (uuid,user_uuid,atype,enabled,data,last_used) VALUES ('tf-a',?1,0,1,'x',0),('tf-b',?1,8,1,'x',0)",
    )
      .bind(b.id)
      .run()
    const res = await a.call(`${P}/users?pageSize=100`)
    expect(res.status).toBe(200)
    const body = (await res.json()) as any
    matchesSpec('get', `${P}/users`, 200, body)
    expect(body).toMatchObject({ object: 'list', page: 1, pageSize: 100 })
    expect(body.total).toBeGreaterThanOrEqual(2)
    const row = body.data.find((u: any) => u.id === b.id)
    expect(row).toEqual({
      id: b.id,
      email: b.email,
      name: 'Test User',
      createdAt: expect.stringMatching(/^\d{4}-\d\d-\d\dT/),
      lastActive: expect.stringMatching(/^\d{4}-\d\d-\d\dT/),
      itemCount: 0,
      twoFactorProviders: [{ type: 0, name: 'Authenticator' }],
      enabled: true,
      emailVerified: true,
      role: 'user',
      self: false,
    })
    await env.DB.prepare('UPDATE users SET verified_at = NULL WHERE uuid = ?1').bind(b.id).run()
    const again = (await (await a.call(`${P}/users?pageSize=100`)).json()) as any
    expect(again.data.find((u: any) => u.id === b.id).emailVerified).toBe(false)
    // Pagination: pages do not overlap and hasMore is accurate.
    const p1 = (await (await a.call(`${P}/users?pageSize=1&page=1`)).json()) as any
    const p2 = (await (await a.call(`${P}/users?pageSize=1&page=2`)).json()) as any
    expect(p1.data).toHaveLength(1)
    expect(p2.data).toHaveLength(1)
    expect(p1.data[0].id).not.toBe(p2.data[0].id)
    expect(p1.hasMore).toBe(true)
    const last = (await (await a.call(`${P}/users?pageSize=1&page=${body.total}`)).json()) as any
    expect(last.hasMore).toBe(false)
  })

  it('rejects bad pagination and clamps pageSize', async () => {
    const a = await person('pg', true)
    const bad = await a.call(`${P}/users?page=0`)
    expect(bad.status).toBe(400)
    expect(await bad.json()).toMatchObject({
      object: 'error',
      validationErrors: { page: [expect.any(String)] },
    })
    expect((await a.call(`${P}/users?pageSize=abc`)).status).toBe(400)
    const big = (await (await a.call(`${P}/users?pageSize=100000`)).json()) as any
    expect(big.pageSize).toBe(100)
  })

  it('lists organisations with counts and diagnostics', async () => {
    const a = await person('orgs', true)
    const owner = await actor(unique('owner'))
    const org = await createOrg(owner, 'Counted')
    const list = (await (await a.call(`${P}/organizations`)).json()) as any
    const row = list.data.find((o: any) => o.id === org.id)
    expect(row).toMatchObject({ name: 'Counted', memberCount: 1, itemCount: 0 })
    const diag = (await (await a.call(`${P}/diagnostics`)).json()) as any
    matchesSpec('get', `${P}/diagnostics`, 200, diag)
    expect(diag.push).toMatchObject({ configured: false, state: 'not configured' })
    matchesSpec('get', `${P}/organizations`, 200, list)
    expect(diag.storage).toMatchObject({ attachments: expect.any(Number), r2Bound: true })
    expect(diag.server.version).toEqual(expect.any(String))
    expect(diag).toMatchObject({
      pendingInvitations: expect.any(Number),
    })
  })
})

describe('admin API user actions', () => {
  it('disables and enables a user, and a disabled user is locked out', async () => {
    const a = await person('act', true)
    const t = await person('target', false)
    const r = await a.call(`${P}/users/${t.id}/disable`, 'POST')
    expect(r.status).toBe(204)
    expect((await t.call('/api/accounts/profile')).status).toBe(401)
    const row = (await (await a.call(`${P}/users?pageSize=100`)).json()) as any
    expect(row.data.find((u: any) => u.id === t.id).enabled).toBe(false)
    expect((await a.call(`${P}/users/${t.id}/enable`, 'POST')).status).toBe(204)
    expect((await t.call('/api/accounts/profile')).status).toBe(200)
    expect(
      (await events(AdminEventType.UserDisabled)).some(
        (e) => e.user_uuid === t.id && e.acting_user_uuid === a.id,
      ),
    ).toBe(true)
    expect(
      (await events(AdminEventType.UserEnabled)).some(
        (e) => e.user_uuid === t.id && e.acting_user_uuid === a.id,
      ),
    ).toBe(true)
  })

  it('refuses to disable yourself', async () => {
    const a = await person('selfdis', true)
    const res = await a.call(`${P}/users/${a.id}/disable`, 'POST')
    expect(res.status).toBe(400)
    expect(await res.json()).toMatchObject({ object: 'error' })
    expect((await a.call('/api/accounts/profile')).status).toBe(200)
  })

  it('deauthorizes a user by rotating the security stamp', async () => {
    const a = await person('deauth', true)
    const t = await person('target', false)
    const old = await liveSessionArtefacts(t.email, t.token)
    expect((await a.call(`${P}/users/${t.id}/deauthorize`, 'POST')).status).toBe(204)
    expect((await t.call('/api/accounts/profile')).status).toBe(401)
    await old.expectRevoked()
    expect((await events(AdminEventType.UserDeauthorized)).some((e) => e.user_uuid === t.id)).toBe(
      true,
    )
  })

  it('removes two-factor providers and recovery code and signs the user out', async () => {
    const a = await person('rm2fa', true)
    const t = await person('target', false)
    const old = await liveSessionArtefacts(t.email, t.token)
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO twofactor (uuid,user_uuid,atype,enabled,data,last_used) VALUES (?1,?2,0,1,'x',0)",
      ).bind(crypto.randomUUID(), t.id),
      env.DB.prepare("UPDATE users SET totp_recover = 'code' WHERE uuid = ?1").bind(t.id),
    ])
    expect((await a.call(`${P}/users/${t.id}/remove-2fa`, 'POST')).status).toBe(204)
    const left = await env.DB.prepare('SELECT COUNT(*) n FROM twofactor WHERE user_uuid = ?1')
      .bind(t.id)
      .first<{ n: number }>()
    expect(left?.n).toBe(0)
    const u = await env.DB.prepare('SELECT totp_recover r FROM users WHERE uuid = ?1')
      .bind(t.id)
      .first<{ r: string | null }>()
    expect(u?.r).toBeNull()
    expect((await t.call('/api/accounts/profile')).status).toBe(401)
    await old.expectRevoked()
    expect(
      (await events(AdminEventType.UserTwoFactorRemoved)).some((e) => e.user_uuid === t.id),
    ).toBe(true)
  })

  it('answers 404 for an unknown user on every action', async () => {
    const a = await person('nf', true)
    for (const [m, p] of [
      ['POST', 'disable'],
      ['POST', 'enable'],
      ['POST', 'deauthorize'],
      ['POST', 'remove-2fa'],
    ]) {
      const res = await a.call(`${P}/users/nope/${p}`, m)
      expect(res.status, p).toBe(404)
      expect(await res.json()).toMatchObject({ object: 'error', validationErrors: null })
    }
    expect((await a.call(`${P}/users/nope`, 'DELETE')).status).toBe(404)
  })

  it('deletes a user and audits it', async () => {
    const a = await person('del', true)
    const t = await person('target', false)
    expect((await a.call(`${P}/users/${t.id}`, 'DELETE')).status).toBe(204)
    const gone = await env.DB.prepare('SELECT COUNT(*) n FROM users WHERE uuid = ?1')
      .bind(t.id)
      .first<{ n: number }>()
    expect(gone?.n).toBe(0)
    expect((await a.call(`${P}/users/${t.id}`, 'DELETE')).status).toBe(404)
    expect(
      (await events(AdminEventType.UserDeleted)).some(
        (e) => e.user_uuid === t.id && e.acting_user_uuid === a.id,
      ),
    ).toBe(true)
  })

  it('refuses to delete yourself', async () => {
    const a = await person('selfdel', true)
    const res = await a.call(`${P}/users/${a.id}`, 'DELETE')
    expect(res.status).toBe(400)
    expect(await res.json()).toMatchObject({
      message: expect.stringMatching(/own account/),
      object: 'error',
    })
    expect((await a.call('/api/accounts/profile')).status).toBe(200)
  })

  it('refuses to delete the sole owner of an organisation, as account deletion does', async () => {
    const a = await person('solo', true)
    const mb = mailbox()
    const owner = await actor(unique('soleowner'), mb)
    await createOrg(owner, 'Sole')
    const res = await a.call(`${P}/users/${owner.uuid}`, 'DELETE')
    expect(res.status).toBe(400)
    expect(await res.json()).toMatchObject({
      message: expect.stringMatching(/only owner/),
      object: 'error',
    })
    const still = await env.DB.prepare('SELECT COUNT(*) n FROM users WHERE uuid = ?1')
      .bind(owner.uuid)
      .first<{ n: number }>()
    expect(still?.n).toBe(1)
  })
})

describe('admin API invitations', () => {
  it('creates, lists, de-duplicates and deletes invitations', async () => {
    const a = await person('inv', true)
    const addr = unique('invitee')
    const created = await a.call(`${P}/invitations`, 'POST', { email: `  ${addr.toUpperCase()} ` })
    expect(created.status).toBe(201)
    const createdBody = await created.clone().json()
    matchesSpec('post', `${P}/invitations`, 201, createdBody)
    expect(await created.json()).toEqual({
      email: addr,
      createdAt: expect.any(String),
      emailStatus: 'not-configured',
      // Without mail the admin gets a link to copy (docs/emailless.md).
      link: expect.stringContaining('/#/instance-setup?email='),
      codeExpiresAt: expect.any(String),
    })
    const again = await a.call(`${P}/invitations`, 'POST', { email: addr })
    expect(again.status).toBe(200)
    const list = (await (await a.call(`${P}/invitations`)).json()) as any
    matchesSpec('get', `${P}/invitations`, 200, list)
    expect(list.data.filter((i: any) => i.email === addr)).toHaveLength(1)
    const inv = await env.DB.prepare('SELECT invited_by FROM invitations WHERE email = ?1')
      .bind(addr)
      .first<{ invited_by: string }>()
    expect(inv?.invited_by).toBe(a.email)
    expect(
      (await events(AdminEventType.InvitationCreated)).some((e) => e.acting_user_uuid === a.id),
    ).toBe(true)
    // No address in the audit trail.
    const raw = await env.DB.prepare('SELECT * FROM events').all()
    expect(JSON.stringify(raw.results)).not.toContain(addr)

    expect((await a.call(`${P}/invitations/${encodeURIComponent(addr)}`, 'DELETE')).status).toBe(
      204,
    )
    expect((await a.call(`${P}/invitations/${encodeURIComponent(addr)}`, 'DELETE')).status).toBe(
      404,
    )
    expect(
      (await events(AdminEventType.InvitationDeleted)).some((e) => e.acting_user_uuid === a.id),
    ).toBe(true)
  })

  it('emails the invitation when a transport is configured', async () => {
    const mb = mailbox()
    const a = await person('invmail', true, { EMAIL: mb.EMAIL, MAIL_FROM: mb.MAIL_FROM })
    const addr = unique('mailed')
    const res = await a.call(`${P}/invitations`, 'POST', { email: addr })
    expect(res.status).toBe(201)
    expect(((await res.json()) as any).emailStatus).toBe('sent')
    expect(mb.sent.map((m) => m.to)).toContain(addr)
  })

  it('reports a failed delivery without failing the request', async () => {
    const a = await person('invfail', true, {
      EMAIL: {
        send: async () => {
          throw new Error('boom')
        },
      },
      MAIL_FROM: 'Cloudwarden <noreply@example.com>',
    })
    const res = await a.call(`${P}/invitations`, 'POST', { email: unique('failed') })
    expect(res.status).toBe(201)
    expect(((await res.json()) as any).emailStatus).toBe('failed')
  })

  it('validates the address', async () => {
    const a = await person('invbad', true)
    for (const body of [{ email: 'nope' }, {}, { email: 5 }]) {
      const res = await a.call(`${P}/invitations`, 'POST', body)
      expect(res.status).toBe(400)
      expect(await res.json()).toMatchObject({
        object: 'error',
        validationErrors: { email: [expect.any(String)] },
      })
    }
    const notJson = await withEnv(a.over, `${P}/invitations`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${a.token}`, 'Content-Type': 'application/json' },
      body: '{',
    })
    expect(notJson.status).toBe(400)
  })
})

describe('admin API organisations', () => {
  it('deletes an organisation but keeps its members, and audits it', async () => {
    const a = await person('delorg', true)
    const owner = await actor(unique('orgowner'))
    const org = await createOrg(owner, 'Doomed')
    expect((await a.call(`${P}/organizations/${org.id}`, 'DELETE')).status).toBe(204)
    const row = await env.DB.prepare('SELECT COUNT(*) n FROM organizations WHERE uuid = ?1')
      .bind(org.id)
      .first<{ n: number }>()
    expect(row?.n).toBe(0)
    expect((await owner.call('/api/accounts/profile')).status).toBe(200)
    expect((await a.call(`${P}/organizations/${org.id}`, 'DELETE')).status).toBe(404)
    expect(
      (await events(AdminEventType.OrganizationDeleted)).some(
        (e) => e.organization_uuid === org.id && e.acting_user_uuid === a.id,
      ),
    ).toBe(true)
  })

  it('erases org events, federation rows, report blobs and bumps member revision on admin delete', async () => {
    const a = await person('delorgfull', true)
    const owner = await actor(unique('orgownerfull'))
    const org = await createOrg(owner, 'Doomed Full')
    const now = Date.now()
    // Seed an older org event, a report blob, and a federation invitation row
    await env.DB.prepare(
      'INSERT INTO events (uuid, event_type, organization_uuid, event_date) VALUES (?1, ?2, ?3, ?4)',
    )
      .bind(crypto.randomUUID(), 1600, org.id, now - 1000)
      .run()
    const peerId = crypto.randomUUID()
    await env.DB.prepare(
      'INSERT INTO federation_peers (uuid, instance_id, domain, public_key, fingerprint, protocol_version, status, local_approved, remote_approved, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, 1, 1, ?7, ?7)',
    )
      .bind(peerId, peerId, `peer-${peerId.slice(0, 8)}.example.com`, 'pub', 'fp-1', 'active', now)
      .run()
    await env.DB.prepare(
      'INSERT INTO federation_invitations (uuid, peer_uuid, remote_member_uuid, organization_uuid, organization_name, user_uuid, status, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)',
    )
      .bind(
        crypto.randomUUID(),
        peerId,
        crypto.randomUUID(),
        org.id,
        'Doomed Full',
        owner.uuid,
        'pending',
        now,
      )
      .run()
    const reportKey = `org-reports/${org.id}/report-1.bin`
    await env.ATTACHMENTS.put(reportKey, new Uint8Array([9, 8, 7]))
    const beforeRev = await env.DB.prepare('SELECT updated_at FROM users WHERE uuid = ?1')
      .bind(owner.uuid)
      .first<{ updated_at: number }>()
    // Make sure member revision is slightly in the past so bump is observable
    await env.DB.prepare('UPDATE users SET updated_at = ?1 WHERE uuid = ?2')
      .bind((beforeRev?.updated_at ?? now) - 5000, owner.uuid)
      .run()

    expect((await a.call(`${P}/organizations/${org.id}`, 'DELETE')).status).toBe(204)

    // Old org event removed; only the AdminEventType.OrganizationDeleted event remains
    const remainingEvents = (
      await env.DB.prepare('SELECT event_type FROM events WHERE organization_uuid = ?1')
        .bind(org.id)
        .all<{ event_type: number }>()
    ).results
    expect(remainingEvents.map((e) => e.event_type)).toEqual([AdminEventType.OrganizationDeleted])

    // Federation invitation removed
    const fedInv = await env.DB.prepare(
      'SELECT COUNT(*) AS n FROM federation_invitations WHERE organization_uuid = ?1',
    )
      .bind(org.id)
      .first<{ n: number }>()
    expect(fedInv?.n).toBe(0)

    // Member revision bumped
    const afterRev = await env.DB.prepare('SELECT updated_at FROM users WHERE uuid = ?1')
      .bind(owner.uuid)
      .first<{ updated_at: number }>()
    expect(afterRev?.updated_at).toBeGreaterThan((beforeRev?.updated_at ?? now) - 5000)

    // Report blob deleted
    expect(await env.ATTACHMENTS.head(reportKey)).toBeNull()
  })

  it('returns 204 when R2 blob deletion fails during admin org delete', async () => {
    const failingR2 = new Proxy(env.ATTACHMENTS, {
      get(target, prop, receiver) {
        if (prop === 'delete') {
          return async () => {
            throw new Error('R2 transient failure')
          }
        }
        const value = Reflect.get(target, prop, receiver)
        return typeof value === 'function' ? value.bind(target) : value
      },
    })
    const a = await person('delorgr2', true, { ATTACHMENTS: failingR2 })
    const owner = await actor(unique('orgownerr2'))
    const org = await createOrg(owner, 'Doomed R2')
    const reportKey = `org-reports/${org.id}/report-r2.bin`
    await env.ATTACHMENTS.put(reportKey, new Uint8Array([1, 2, 3]))

    expect((await a.call(`${P}/organizations/${org.id}`, 'DELETE')).status).toBe(204)

    // D1 organisation row is gone even though R2 delete threw (orphan sweep cleans up blobs).
    const row = await env.DB.prepare('SELECT COUNT(*) n FROM organizations WHERE uuid = ?1')
      .bind(org.id)
      .first<{ n: number }>()
    expect(row?.n).toBe(0)
    await env.ATTACHMENTS.delete(reportKey)
  })

  it('protects granted instance admins from disable, deauthorize, remove-2fa and delete', async () => {
    const owner = await person('guardowner', true)
    const granted = await person('guardadmin', false)
    await env.DB.prepare(
      "UPDATE users SET verified_at = ?1, instance_role = 'admin' WHERE uuid = ?2",
    )
      .bind(Date.now(), granted.id)
      .run()

    for (const [method, path] of [
      ['POST', `${P}/users/${granted.id}/disable`],
      ['POST', `${P}/users/${granted.id}/deauthorize`],
      ['POST', `${P}/users/${granted.id}/remove-2fa`],
      ['DELETE', `${P}/users/${granted.id}`],
    ] as const) {
      const res = await owner.call(path, method)
      expect(res.status, `${method} ${path}`).toBe(400)
    }
  })
})
