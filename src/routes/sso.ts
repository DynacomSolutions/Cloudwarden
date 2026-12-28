import type { Context } from 'hono'
import { Hono } from 'hono'
import * as oauth from 'oauth4webapi'
import { randomB64u } from '../auth/crypto'
import { signPurposeToken, verifyPurposeToken } from '../auth/purpose-token'
import { createDb } from '../db'
import type { Env } from '../env'
import { ApiError } from '../errors'
import { errorKind, log } from '../log'
import { eventStatement } from '../orgs/events'
import { batch } from '../orgs/util'
import { rateLimit } from '../ratelimit'
import {
  activeSso,
  loadSsoConfig,
  openConfig,
  orgByIdentifier,
  parseConfigData,
  SsoType,
} from '../sso/config'
import { SsoError } from '../sso/errors'
import {
  CLIENT_IDS,
  clientRedirect,
  createFlow,
  FLOW_TTL_MS,
  flowCookie,
  isS256Challenge,
  issueCode,
  LINK_PURPOSE,
  PREVALIDATE_PURPOSE,
  PREVALIDATE_TTL_SECONDS,
  provisionSsoUser,
  recordAssertion,
  redirectAllowed,
  type SsoIdentity,
  takeFlow,
} from '../sso/flow'
import { completeOidc, oidcAuthorizationUrl } from '../sso/oidc'
import { buildAuthnRequest, newRequestId, spMetadata, validateSamlResponse } from '../sso/saml'
import { ensureSpKeys, SsoEventType } from '../sso/sp-keys'
import { esc } from '../sso/xml'

/**
 * Browser-facing SSO endpoints (TASKS #280 to #282): prevalidation, the authorize endpoint the
 * clients open, and the service provider callbacks for OpenID Connect and SAML 2.0.
 */
export const sso = new Hono<Env>()

type Ctx = Context<Env>

const PAGE_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

type PageLang = 'en-GB' | 'th'

const SSO_FONT_STACK =
  'system-ui,-apple-system,"Noto Sans Thai","Sarabun","Leelawadee UI","Thonburi",Tahoma,sans-serif'

const SSO_STRINGS = {
  'en-GB': {
    signingIn: 'Signing in',
    continue: 'Continue',
    signedInTitle: 'Signed in',
    signedInBody: 'You can close this window and return to the app.',
    signedOutTitle: 'Signed out',
    signedOutBody: 'You have been signed out. You can close this window.',
    ssoFailed: 'Single sign-on failed',
    ssoFailedDetail: 'Single sign-on could not be completed. Return to the app and try again.',
    notFound: 'Not found',
    invalidClientRedirect: 'The client or its redirect address is not allowed.',
    noSsoConfig: 'This organisation has no SSO configuration.',
    invalidReturnAddress: 'The return address is not a sign-in request for this server.',
    orgIdentifierRequired: 'An organisation identifier is required.',
  },
  th: {
    signingIn: 'กำลังลงชื่อเข้าใช้',
    continue: 'ดำเนินการต่อ',
    signedInTitle: 'ลงชื่อเข้าใช้แล้ว',
    signedInBody: 'คุณสามารถปิดหน้าต่างนี้และกลับไปยังแอปได้',
    signedOutTitle: 'ออกจากระบบแล้ว',
    signedOutBody: 'คุณออกจากระบบแล้ว คุณสามารถปิดหน้าต่างนี้ได้',
    ssoFailed: 'การลงชื่อเข้าใช้ครั้งเดียวล้มเหลว',
    ssoFailedDetail: 'ไม่สามารถดำเนินการลงชื่อเข้าใช้ครั้งเดียวได้ โปรดกลับไปยังแอปและลองอีกครั้ง',
    notFound: 'ไม่พบข้อมูล',
    invalidClientRedirect: 'ไม่อนุญาตให้ใช้ไคลเอนต์หรือที่อยู่เปลี่ยนเส้นทางนี้',
    noSsoConfig: 'องค์กรนี้ไม่มีการกำหนดค่า SSO',
    invalidReturnAddress: 'ที่อยู่ส่งกลับไม่ใช่คำขอลงชื่อเข้าใช้สำหรับเซิร์ฟเวอร์นี้',
    orgIdentifierRequired: 'ต้องระบุตัวระบุองค์กร',
  },
} as const satisfies Record<PageLang, Record<string, string>>

function pageLang(c: Ctx): PageLang {
  const header = c.req.header('Accept-Language') ?? ''
  const parts = header
    .split(',')
    .map((part) => {
      const [rawTag, ...params] = part.trim().split(';')
      const tag = (rawTag ?? '').trim().toLowerCase()
      const qParam = params.find((p) => p.trim().toLowerCase().startsWith('q='))
      const q = qParam ? Number.parseFloat(qParam.trim().slice(2)) : 1
      return { tag, q: Number.isFinite(q) ? q : 0 }
    })
    .filter((entry) => entry.tag && entry.q > 0)
    .sort((a, b) => b.q - a.q)

  for (const { tag } of parts) {
    if (tag === 'th' || tag.startsWith('th-')) return 'th'
    if (tag === 'en' || tag.startsWith('en-')) return 'en-GB'
  }
  return 'en-GB'
}

/** A small HTML page for errors and the signed-out callback. Inputs are escaped. */
function page(c: Ctx, title: string, message: string, status: 200 | 400 = 400, detailEn?: string) {
  const lang = pageLang(c)
  const detail = detailEn
    ? `<p lang="en" style="font-size:0.875rem;color:#525252">${esc(detailEn)}</p>`
    : ''
  const body = `<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${esc(title)}</title><style>body{font-family:${SSO_FONT_STACK};max-width:32rem;margin:4rem auto;padding:0 1rem;color:#1b2029;background:#f3f6f9;line-height:1.6;overflow-wrap:break-word}h1{font-size:1.25rem;line-height:1.45}</style></head><body><h1>${esc(title)}</h1><p>${esc(message)}</p>${detail}</body></html>`
  return c.html(body, status, {
    'Content-Security-Policy': PAGE_CSP,
    'Cache-Control': 'no-store',
    'Set-Cookie': flowCookie('', 0),
  })
}

/** An auto-submitting form (SAML HTTP-POST binding towards the identity provider). */
function postForm(c: Ctx, url: string, fields: Record<string, string>, cookie: string) {
  const lang = pageLang(c)
  const s = SSO_STRINGS[lang]
  const nonce = randomB64u(16)
  const inputs = Object.entries(fields)
    .map(([k, v]) => `<input type="hidden" name="${esc(k)}" value="${esc(v)}">`)
    .join('')
  const origin = new URL(url).origin
  const body = `<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${esc(s.signingIn)}</title><style>body{font-family:${SSO_FONT_STACK};line-height:1.6;padding:1rem}</style></head><body><form id="f" method="post" action="${esc(url)}">${inputs}<noscript><button type="submit">${esc(s.continue)}</button></noscript></form><script nonce="${nonce}">document.getElementById('f').submit()</script></body></html>`
  return c.html(body, 200, {
    'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; form-action ${origin}; frame-ancestors 'none'; base-uri 'none'`,
    'Cache-Control': 'no-store',
    'Set-Cookie': cookie,
  })
}

const fail = (c: Ctx, err: unknown) => {
  if (!(err instanceof SsoError)) throw err
  log('warn', 'sso.failed', { reason: err.message, errorKind: errorKind(err.cause) }, c.env)
  const lang = pageLang(c)
  const s = SSO_STRINGS[lang]
  if (lang === 'th') {
    return page(c, s.ssoFailed, s.ssoFailedDetail, 400, err.message)
  }
  return page(c, s.ssoFailed, err.message)
}

// ----- 1. Prevalidation -----

sso.get('/identity/sso/prevalidate', rateLimit('sso', 30), async (c) => {
  const db = createDb(c.env.DB)
  const identifier = c.req.query('domainHint') ?? ''
  const org = await orgByIdentifier(db, identifier)
  if (!org || !(await activeSso(db, org.uuid))) {
    throw new ApiError(400, 'Organization not found or SSO configuration not enabled.')
  }
  const token = await signPurposeToken(
    c.env,
    PREVALIDATE_PURPOSE,
    { sub: org.uuid, email: '' },
    PREVALIDATE_TTL_SECONDS,
  )
  return c.json({ token, object: 'ssoPreValidate' })
})

// ----- 2. Authorize -----

sso.get('/identity/connect/authorize', rateLimit('sso', 30), async (c) => {
  const q = c.req.query()
  const clientId = q.client_id ?? ''
  const redirectUri = q.redirect_uri ?? ''
  // The redirect URI is checked before anything else, and errors never redirect, so this
  // endpoint cannot be used as an open redirect.
  if (!CLIENT_IDS.has(clientId) || !redirectAllowed(c.env, clientId, redirectUri)) {
    const s = SSO_STRINGS[pageLang(c)]
    return page(c, s.ssoFailed, s.invalidClientRedirect)
  }
  try {
    if (q.response_type !== 'code')
      throw new SsoError('Only the authorization code flow is supported.')
    if (!(q.scope ?? '').split(' ').includes('api'))
      throw new SsoError('The requested scope is not allowed.')
    if (q.code_challenge_method !== 'S256' || !isS256Challenge(q.code_challenge ?? '')) {
      throw new SsoError('A PKCE S256 code challenge is required.')
    }
    if (!q.state || q.state.length > 2048)
      throw new SsoError('The state parameter is missing or too long.')
    if (q.response_mode && q.response_mode !== 'query')
      throw new SsoError('Only the query response mode is supported.')

    const db = createDb(c.env.DB)
    const org = await orgByIdentifier(db, q.domain_hint ?? '')
    const cfg = org ? await activeSso(db, org.uuid) : null
    if (!org || !cfg)
      throw new SsoError('No organization with single sign-on was found for this identifier.')
    const pre = await verifyPurposeToken(c.env, PREVALIDATE_PURPOSE, q.ssoToken ?? '')
    if (!pre || pre.sub !== org.uuid)
      throw new SsoError('The sign-in request has expired. Start again.')

    let linkUserUuid: string | null = null
    if (q.user_identifier) {
      const link = await verifyPurposeToken(c.env, LINK_PURPOSE, q.user_identifier)
      if (!link) throw new SsoError('The account link request has expired.')
      // Single use: the token is spent by this flow, which is bound to this browser.
      if (!(await recordAssertion(db, `link|${q.user_identifier}`, link.exp * 1000))) {
        throw new SsoError('The account link request was already used.')
      }
      linkUserUuid = link.sub
    }

    const isSaml = cfg.data.configType === SsoType.Saml2
    if (!isSaml && cfg.data.configType !== SsoType.OpenIdConnect) {
      throw new SsoError('Single sign-on is not configured for this organization.')
    }
    const nonce = isSaml ? null : oauth.generateRandomNonce()
    const idpCodeVerifier = isSaml ? null : oauth.generateRandomCodeVerifier()
    const samlRequestId = isSaml ? newRequestId() : null
    const { flow, cookie } = await createFlow(db, {
      organizationUuid: org.uuid,
      clientId,
      redirectUri,
      codeChallenge: q.code_challenge ?? '',
      clientState: q.state,
      nonce,
      idpCodeVerifier,
      samlRequestId,
      linkUserUuid,
    })
    const setCookie = flowCookie(cookie, FLOW_TTL_MS / 1000)

    if (isSaml) {
      const sp = await ensureSpKeys(c.env, db, cfg.row)
      const out = await buildAuthnRequest(
        c.env,
        org.uuid,
        cfg.data,
        sp,
        samlRequestId as string,
        flow.uuid,
      )
      if (out.binding === 'post') return postForm(c, out.url, out.fields, setCookie)
      return c.body(null, 302, {
        Location: out.url,
        'Set-Cookie': setCookie,
        'Cache-Control': 'no-store',
      })
    }
    const url = await oidcAuthorizationUrl(c.env, org.uuid, cfg.data, {
      state: flow.uuid,
      nonce: nonce as string,
      codeVerifier: idpCodeVerifier as string,
    })
    return c.body(null, 302, {
      Location: url.toString(),
      'Set-Cookie': setCookie,
      'Cache-Control': 'no-store',
    })
  } catch (err) {
    return fail(c, err)
  }
})

// ----- 3. Callbacks -----

async function finish(c: Ctx, flow: Awaited<ReturnType<typeof takeFlow>>, identity: SsoIdentity) {
  const db = createDb(c.env.DB)
  const { user, firstLogin } = await provisionSsoUser(
    db,
    flow.organizationUuid,
    identity,
    flow.linkUserUuid,
  )
  const code = await issueCode(db, flow, user.uuid)
  if (firstLogin) {
    await batch(db, [
      eventStatement(
        db,
        c,
        {
          type: SsoEventType.OrganizationUserFirstSsoLogin,
          organizationUuid: flow.organizationUuid,
          userUuid: user.uuid,
        },
        user.uuid,
      ),
    ])
  }
  return c.body(null, 302, {
    Location: clientRedirect(flow, code),
    'Set-Cookie': flowCookie('', 0),
    'Cache-Control': 'no-store',
  })
}

const oidcCallback = async (c: Ctx) => {
  try {
    const params =
      c.req.method === 'POST'
        ? new URLSearchParams(
            Object.entries(await c.req.parseBody()).filter(
              (e): e is [string, string] => typeof e[1] === 'string',
            ),
          )
        : new URL(c.req.url).searchParams
    const db = createDb(c.env.DB)
    const flow = await takeFlow(db, params.get('state') ?? '', c.req.header('Cookie'))
    const cfg = await activeSso(db, flow.organizationUuid)
    if (
      !cfg ||
      cfg.data.configType !== SsoType.OpenIdConnect ||
      !flow.nonce ||
      !flow.idpCodeVerifier
    ) {
      throw new SsoError('Single sign-on is no longer configured for this organization.')
    }
    const data = await openConfig(c.env, flow.organizationUuid, cfg.data)
    const identity = await completeOidc(c.env, flow.organizationUuid, data, params, {
      state: flow.uuid,
      nonce: flow.nonce,
      codeVerifier: flow.idpCodeVerifier,
    })
    return await finish(c, flow, identity)
  } catch (err) {
    return fail(c, err)
  }
}
sso.get('/sso/oidc-signin', rateLimit('sso', 30), oidcCallback)
sso.post('/sso/oidc-signin', rateLimit('sso', 30), oidcCallback)

sso.get('/sso/oidc-signedout', (c) => {
  const s = SSO_STRINGS[pageLang(c)]
  return page(c, s.signedOutTitle, s.signedOutBody, 200)
})

sso.post('/sso/saml2/:orgId/Acs', rateLimit('sso', 30), async (c) => {
  try {
    const form = await c.req.parseBody()
    const samlResponse = typeof form.SAMLResponse === 'string' ? form.SAMLResponse : ''
    const relayState = typeof form.RelayState === 'string' ? form.RelayState : ''
    if (!samlResponse) throw new SsoError('No SAML response was received.')
    const db = createDb(c.env.DB)
    const flow = await takeFlow(db, relayState, c.req.header('Cookie'))
    if (flow.organizationUuid !== c.req.param('orgId') || !flow.samlRequestId) {
      throw new SsoError('The SAML response was sent to the wrong organization.')
    }
    const cfg = await activeSso(db, flow.organizationUuid)
    if (!cfg || cfg.data.configType !== SsoType.Saml2) {
      throw new SsoError('Single sign-on is no longer configured for this organization.')
    }
    const sp = await ensureSpKeys(c.env, db, cfg.row)
    const result = await validateSamlResponse(
      c.env,
      flow.organizationUuid,
      cfg.data,
      sp,
      samlResponse,
      {
        requestId: flow.samlRequestId,
        now: Date.now(),
      },
    )
    if (!(await recordAssertion(db, result.assertionKey, result.expiresAt))) {
      throw new SsoError('This SAML assertion was already used.')
    }
    return await finish(c, flow, result.identity)
  } catch (err) {
    return fail(c, err)
  }
})

/** Service provider metadata, for administrators to give their identity provider. */
sso.get('/sso/saml2/:orgId', async (c) => {
  const db = createDb(c.env.DB)
  const orgId = c.req.param('orgId')
  const row = await loadSsoConfig(db, orgId)
  if (!row) {
    const s = SSO_STRINGS[pageLang(c)]
    return page(c, s.notFound, s.noSsoConfig)
  }
  const sp = await ensureSpKeys(c.env, db, row)
  return c.body(spMetadata(c.env, orgId, parseConfigData(row), sp.certificateDer), 200, {
    'Content-Type': 'application/samlmetadata+xml; charset=utf-8',
    'Cache-Control': 'no-store',
  })
})

// ----- 4. Upstream SSO paths (TASKS #346) -----
//
// SDK based clients call the paths of the official Identity SSO controller: `Login`, then
// `ExternalChallenge`, then the identity provider returns to `ExternalCallback`. They map onto the
// flow above and add no behaviour of their own, so PKCE, state, the redirect allow-list and the
// prevalidation token are all enforced by `/identity/connect/authorize` and the callbacks.

/** Authorize endpoints a `returnUrl` may name: this server's own, on this server's origin. */
const AUTHORIZE_PATHS = new Set(['/identity/connect/authorize', '/connect/authorize'])

/** The query of the authorize request a `returnUrl` stands for, or null when it is anything else. */
function authorizeQuery(c: Ctx, raw: string | undefined): URLSearchParams | null {
  if (!raw || raw.length > 8192) return null
  const own = new Set([new URL(c.req.url).origin])
  try {
    own.add(new URL(c.env.DOMAIN).origin)
  } catch {
    // A DOMAIN that is not a URL only means the request origin is the sole own origin.
  }
  let url: URL
  try {
    url = new URL(raw, c.req.url)
  } catch {
    return null
  }
  if (!own.has(url.origin) || !AUTHORIZE_PATHS.has(url.pathname)) return null
  return url.searchParams
}

const badReturn = (c: Ctx) => {
  const s = SSO_STRINGS[pageLang(c)]
  return page(c, s.ssoFailed, s.invalidReturnAddress)
}

/** `GET /sso/Login?returnUrl=`: continues the authorize request named by `returnUrl`. */
sso.get('/identity/sso/Login', rateLimit('sso', 30), (c) => {
  const q = authorizeQuery(c, c.req.query('returnUrl'))
  if (!q) return badReturn(c)
  const domainHint = q.get('domain_hint')
  if (!domainHint) {
    const s = SSO_STRINGS[pageLang(c)]
    return page(c, s.ssoFailed, s.orgIdentifierRequired)
  }
  const next = new URLSearchParams({ domainHint, returnUrl: c.req.query('returnUrl') ?? '' })
  const token = q.get('ssoToken')
  if (token) next.set('ssoToken', token)
  const identifier = q.get('user_identifier')
  if (identifier) next.set('userIdentifier', identifier)
  return c.body(null, 302, {
    Location: `/identity/sso/ExternalChallenge?${next}`,
    'Cache-Control': 'no-store',
  })
})

/**
 * `GET /sso/ExternalChallenge`: sends the browser to the identity provider. The parameters the
 * official controller takes override the ones inside `returnUrl`; the authorize endpoint then
 * validates everything (client, redirect address, PKCE, state, prevalidation token).
 */
sso.get('/identity/sso/ExternalChallenge', rateLimit('sso', 30), (c) => {
  const q = authorizeQuery(c, c.req.query('returnUrl'))
  if (!q) return badReturn(c)
  const next = new URLSearchParams(q)
  const domainHint = c.req.query('domainHint')
  if (domainHint) next.set('domain_hint', domainHint)
  const token = c.req.query('ssoToken')
  if (token) next.set('ssoToken', token)
  const identifier = c.req.query('userIdentifier')
  if (identifier) next.set('user_identifier', identifier)
  return c.body(null, 302, {
    Location: `/identity/connect/authorize?${next}`,
    'Cache-Control': 'no-store',
  })
})

/** `GET /sso/ExternalCallback`: where an OpenID Connect provider returns to. */
sso.get('/identity/sso/ExternalCallback', rateLimit('sso', 30), oidcCallback)

/**
 * `GET /api/sso-cookie-vendor` (TASKS #345). It exists for deployments where a reverse proxy
 * authenticates users before the vault (a load balancer with an identity provider step): the
 * proxy sets a session cookie, and clients open this page to acquire it. The server never sees
 * or returns the cookie value; it only confirms that the browser arrived with the cookie named by
 * `SSO_COOKIE_VENDOR_COOKIE_NAME` (sharded `name-N` cookies count). Without that setting there is
 * no proxy to vend for, so the endpoint answers 404 like any unknown path.
 */
sso.get('/api/sso-cookie-vendor', rateLimit('sso', 30), (c) => {
  const name = c.env.SSO_COOKIE_VENDOR_COOKIE_NAME?.trim()
  if (!name) throw new ApiError(404, 'Not found')
  const present = (c.req.header('Cookie') ?? '').split(';').some((part) => {
    const key = part.split('=')[0]?.trim() ?? ''
    return key === name || (key.startsWith(`${name}-`) && /^\d+$/.test(key.slice(name.length + 1)))
  })
  if (!present) throw new ApiError(401, 'The sign-in cookie is missing.')
  // Not `page()`: that clears the SSO flow cookie, and this page must leave a login in progress alone.
  const lang = pageLang(c)
  const s = SSO_STRINGS[lang]
  return c.html(
    `<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${esc(s.signedInTitle)}</title><style>body{font-family:${SSO_FONT_STACK};max-width:32rem;margin:4rem auto;padding:0 1rem;color:#1b2029;background:#f3f6f9;line-height:1.6;overflow-wrap:break-word}</style></head><body><p>${esc(s.signedInBody)}</p></body></html>`,
    200,
    { 'Content-Security-Policy': PAGE_CSP, 'Cache-Control': 'no-store' },
  )
})
