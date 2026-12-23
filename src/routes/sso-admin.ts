import { and, eq, inArray, isNotNull, ne } from 'drizzle-orm'
import type { Context } from 'hono'
import { Hono } from 'hono'
import { z } from 'zod'
import { accountKeysRequest, newAccountKeyColumns, resolveAccountKeys } from '../auth/account-keys'
import { authenticationData, checkNested, unlockData } from '../auth/credentials'
import { randomB64u } from '../auth/crypto'
import { requireAuth } from '../auth/middleware'
import { hashMasterPassword } from '../auth/passwords'
import { signPurposeToken } from '../auth/purpose-token'
import { createDb, type Db, runBatch, schema } from '../db'
import { later } from '../email/send'
import type { Env, User } from '../env'
import { ApiError } from '../errors'
import { isStandInUser } from '../federation/standin'
import { pushLogOut } from '../notifications/publish'
import {
  bumpOrgRevision,
  getMember,
  isAdminRole,
  requireOrg,
  requirePermission,
} from '../orgs/access'
import { EventType, PolicyType, Status } from '../orgs/constants'
import {
  checkDomain,
  claimedElsewhere,
  DOMAIN_MAX_CHECKS,
  domainJson,
  emailDomain,
  newDomainToken,
  normalizeDomain,
  orgClaimsEmail,
} from '../orgs/domains'
import { eventStatement, userEventStatements } from '../orgs/events'
import { assertNotSoleOwner } from '../orgs/members'
import { assertSingleOrgCompliant, assertTwoFactorCompliant, parseData } from '../orgs/policies'
import { assertOrgKeys, resetPasswordPolicy } from '../orgs/recovery'
import { authOnce, batch } from '../orgs/util'
import { rateLimit } from '../ratelimit'
import {
  loadSsoConfig,
  MemberDecryptionType,
  openConfig,
  orgByIdentifier,
  parseConfigData,
  providerChanged,
  REDACTED_SECRET,
  redactConfig,
  type SsoConfigData,
  SsoType,
  sealConfig,
  ssoConfigSchema,
  ssoUrls,
} from '../sso/config'
import { hasMasterPassword } from '../sso/decryption'
import { SsoError } from '../sso/errors'
import { LINK_PURPOSE, LINK_TTL_SECONDS } from '../sso/flow'
import { insecureLoopback, testOidc } from '../sso/oidc'
import { testSaml } from '../sso/saml'
import { ensureSpKeys, SsoEventType } from '../sso/sp-keys'
import { kdfProblem, parseBody } from '../validation'
import { userAttachmentKeys } from '../vault/attachments'
import { deleteBlobs } from '../vault/blobs'
import { userSendKeys } from '../vault/sends'

/**
 * Organisation SSO settings, claimed domains, and the account endpoints of the SSO, trusted
 * device and key connector flows (TASKS #280 to #286).
 */

type Ctx = Context<Env>

// ----- Anonymous: SSO discovery by email (mounted before the authenticated routers) -----

export const publicSso = new Hono<Env>()

const emailBody = z.object({ email: z.string().min(3).max(256) })

async function ssoDomainsFor(c: Ctx, email: string) {
  const domain = emailDomain(email)
  if (!domain) return []
  const db = createDb(c.env.DB)
  return db
    .select({ org: schema.organizations, d: schema.organizationDomains })
    .from(schema.organizationDomains)
    .innerJoin(
      schema.organizations,
      eq(schema.organizations.uuid, schema.organizationDomains.organizationUuid),
    )
    .innerJoin(schema.ssoConfigs, eq(schema.ssoConfigs.organizationUuid, schema.organizations.uuid))
    .where(
      and(
        eq(schema.organizationDomains.domainName, domain),
        isNotNull(schema.organizationDomains.verifiedAt),
        eq(schema.ssoConfigs.enabled, true),
        isNotNull(schema.organizations.identifier),
      ),
    )
}

publicSso.post('/api/organizations/domain/sso/verified', rateLimit('sso-domain', 30), async (c) => {
  const { email } = await parseBody(c, emailBody)
  const rows = await ssoDomainsFor(c, email)
  return c.json({
    object: 'list',
    data: rows.map((r) => ({
      object: 'verifiedOrganizationDomainSsoDetails',
      organizationName: r.org.name,
      organizationIdentifier: r.org.identifier,
      domainName: r.d.domainName,
    })),
    continuationToken: null,
  })
})

publicSso.post('/api/organizations/domain/sso/details', rateLimit('sso-domain', 30), async (c) => {
  const { email } = await parseBody(c, emailBody)
  const [row] = await ssoDomainsFor(c, email)
  if (!row) throw new ApiError(404, 'Claimed domain not found.')
  return c.json({
    object: 'organizationDomainSsoDetails',
    id: row.d.uuid,
    organizationIdentifier: row.org.identifier,
    ssoAvailable: true,
    domainName: row.d.domainName,
    verifiedDate: new Date(row.d.verifiedAt ?? 0).toISOString(),
  })
})

// ----- Organisation SSO configuration -----

export const ssoAdmin = new Hono<Env>()
ssoAdmin.use('/api/organizations/*', authOnce)

const orgParam = (c: Ctx) => c.req.param('orgId') ?? ''

async function ssoJson(c: Ctx, orgUuid: string) {
  const db = createDb(c.env.DB)
  const org = await requireOrg(db, orgUuid)
  const row = await loadSsoConfig(db, orgUuid)
  const urls = ssoUrls(c.env, orgUuid)
  return {
    object: 'organizationSso',
    enabled: row?.enabled ?? false,
    identifier: org.identifier,
    data: row ? redactConfig(parseConfigData(row)) : null,
    urls: {
      callbackPath: urls.callbackPath,
      signedOutCallbackPath: urls.signedOutCallbackPath,
      spEntityId: urls.spEntityId,
      spEntityIdStatic: urls.spEntityIdStatic,
      spMetadataUrl: urls.spMetadataUrl,
      spAcsUrl: urls.spAcsUrl,
    },
  }
}

ssoAdmin.get('/api/organizations/:orgId/sso', async (c) => {
  await requirePermission(createDb(c.env.DB), c.var.user.uuid, orgParam(c), 'manageSso')
  return c.json(await ssoJson(c, orgParam(c)))
})

const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._-]{0,49}$/
const saveSchema = z.object({
  enabled: z.boolean(),
  identifier: z.string().max(50).nullish(),
  data: ssoConfigSchema.nullish(),
})

const httpsUrl = (v: string | null | undefined) => {
  try {
    return new URL(v ?? '').protocol === 'https:'
  } catch {
    return false
  }
}

/** Field problems of a configuration about to be enabled. */
function configProblems(data: SsoConfigData, env: Env['Bindings']): Record<string, string[]> {
  const errors: Record<string, string[]> = {}
  const add = (k: string, m: string) => {
    errors[k] = [...(errors[k] ?? []), m]
  }
  if (data.configType === SsoType.OpenIdConnect) {
    const loopbackOk =
      insecureLoopback(env) && /^http:\/\/(127\.0\.0\.1|localhost)[:/]/.test(data.authority ?? '')
    if (!httpsUrl(data.authority) && !loopbackOk)
      add('authority', 'An https authority URL is required.')
    if (!data.clientId?.trim()) add('clientId', 'The client ID is required.')
    if (data.metadataAddress && !httpsUrl(data.metadataAddress))
      add('metadataAddress', 'The metadata address must use https.')
  } else if (data.configType === SsoType.Saml2) {
    if (!data.idpEntityId?.trim())
      add('idpEntityId', 'The identity provider entity ID is required.')
    if (!httpsUrl(data.idpSingleSignOnServiceUrl))
      add('idpSingleSignOnServiceUrl', 'An https single sign-on URL is required.')
    const problems = testSaml(data).problems.filter((p) => p.includes('certificate'))
    for (const p of problems) add('idpX509PublicCert', p)
  } else {
    add('configType', 'Choose OpenID Connect or SAML 2.0.')
  }
  if (
    data.memberDecryptionType === MemberDecryptionType.KeyConnector &&
    !httpsUrl(data.keyConnectorUrl)
  ) {
    add('keyConnectorUrl', 'An https key connector URL is required.')
  }
  return errors
}

async function policyEnabled(c: Ctx, orgUuid: string, type: number) {
  const [p] = await createDb(c.env.DB)
    .select()
    .from(schema.policies)
    .where(and(eq(schema.policies.organizationUuid, orgUuid), eq(schema.policies.atype, type)))
    .limit(1)
  return p ?? null
}

const upsertPolicy = (
  c: Ctx,
  orgUuid: string,
  type: number,
  data: Record<string, unknown> | null,
  now: number,
) => {
  const db = createDb(c.env.DB)
  const json = data ? JSON.stringify(data) : null
  return db
    .insert(schema.policies)
    .values({
      uuid: crypto.randomUUID(),
      organizationUuid: orgUuid,
      atype: type,
      enabled: true,
      data: json,
      updatedAt: now,
    })
    .onConflictDoUpdate({
      target: [schema.policies.organizationUuid, schema.policies.atype],
      set: { enabled: true, ...(data ? { data: json } : {}), updatedAt: now },
    })
}

ssoAdmin.post('/api/organizations/:orgId/sso', async (c) => {
  const orgUuid = orgParam(c)
  const db = createDb(c.env.DB)
  await requirePermission(db, c.var.user.uuid, orgUuid, 'manageSso')
  const body = await parseBody(c, saveSchema)
  await requireOrg(db, orgUuid)
  const data: SsoConfigData = body.data ?? {}
  const identifier = body.identifier?.trim() || null

  if (identifier && !IDENTIFIER.test(identifier)) {
    throw new ApiError(400, 'The request is invalid.', {
      identifier: ['Use up to 50 letters, digits, dots, hyphens or underscores.'],
    })
  }
  if (identifier) {
    const other = await orgByIdentifier(db, identifier)
    if (other && other.uuid !== orgUuid) {
      throw new ApiError(400, 'The request is invalid.', {
        identifier: ['This identifier is already in use.'],
      })
    }
  }
  if (body.enabled) {
    if (!identifier)
      throw new ApiError(400, 'The request is invalid.', {
        identifier: ['An SSO identifier is required.'],
      })
    const problems = configProblems(data, c.env)
    if (Object.keys(problems).length > 0)
      throw new ApiError(400, 'The request is invalid.', problems)
  }

  const previous = await loadSsoConfig(db, orgUuid)
  const before = previous ? parseConfigData(previous) : null
  const wasKc =
    previous?.enabled && before?.memberDecryptionType === MemberDecryptionType.KeyConnector
  const isKc = body.enabled && data.memberDecryptionType === MemberDecryptionType.KeyConnector
  const isTde =
    body.enabled && data.memberDecryptionType === MemberDecryptionType.TrustedDeviceEncryption

  if (wasKc && !isKc) {
    const [kcUser] = await db
      .select({ uuid: schema.users.uuid })
      .from(schema.users)
      .innerJoin(
        schema.usersOrganizations,
        eq(schema.usersOrganizations.userUuid, schema.users.uuid),
      )
      .where(
        and(
          eq(schema.usersOrganizations.organizationUuid, orgUuid),
          eq(schema.users.usesKeyConnector, true),
        ),
      )
      .limit(1)
    if (kcUser) {
      throw new ApiError(
        400,
        'Key Connector cannot be turned off while members use it. They must set a master password first.',
      )
    }
  }
  if (isKc) {
    const single = await policyEnabled(c, orgUuid, PolicyType.SingleOrg)
    const requireSso = await policyEnabled(c, orgUuid, PolicyType.RequireSso)
    if (!single?.enabled || !requireSso?.enabled) {
      throw new ApiError(
        400,
        'Key Connector requires the single organization and require single sign-on policies.',
      )
    }
  }

  const now = Date.now()
  // The placeholder shown to administrators keeps the stored (encrypted) secret.
  // A kept secret belongs to the provider it was entered for: changing the authority, metadata
  // address or client ID requires entering the secret again.
  if (data.clientSecret === REDACTED_SECRET && providerChanged(before, data)) {
    throw new ApiError(400, 'The request is invalid.', {
      clientSecret: ['Enter the client secret again after changing the provider settings.'],
    })
  }
  const toStore =
    data.clientSecret === REDACTED_SECRET
      ? { ...data, clientSecret: before?.clientSecret ?? null }
      : await sealConfig(c.env, orgUuid, data)
  const json = JSON.stringify(ssoConfigSchema.parse(toStore))
  const statements: unknown[] = [
    db
      .insert(schema.ssoConfigs)
      .values({
        organizationUuid: orgUuid,
        enabled: body.enabled,
        data: json,
        createdAt: now,
        updatedAt: now,
      })
      .onConflictDoUpdate({
        target: schema.ssoConfigs.organizationUuid,
        set: { enabled: body.enabled, data: json, updatedAt: now },
      }),
    db
      .update(schema.organizations)
      .set({ identifier, updatedAt: now })
      .where(eq(schema.organizations.uuid, orgUuid)),
    bumpOrgRevision(db, orgUuid, now),
  ]
  // Trusted devices need the policies that make them safe: one organisation per member, sign-in
  // through SSO, and automatic account recovery enrolment (the admin approval path).
  if (isTde) {
    const recovery = await policyEnabled(c, orgUuid, PolicyType.ResetPassword)
    statements.push(
      upsertPolicy(c, orgUuid, PolicyType.SingleOrg, null, now),
      upsertPolicy(c, orgUuid, PolicyType.RequireSso, null, now),
      upsertPolicy(
        c,
        orgUuid,
        PolicyType.ResetPassword,
        { ...(parseData(recovery?.data ?? null) ?? {}), autoEnrollEnabled: true },
        now,
      ),
    )
  }
  if (Boolean(previous?.enabled) !== body.enabled) {
    statements.push(
      eventStatement(db, c, {
        type: body.enabled
          ? SsoEventType.OrganizationEnabledSso
          : SsoEventType.OrganizationDisabledSso,
        organizationUuid: orgUuid,
      }),
    )
  }
  if (Boolean(wasKc) !== Boolean(isKc)) {
    statements.push(
      eventStatement(db, c, {
        type: isKc
          ? SsoEventType.OrganizationEnabledKeyConnector
          : SsoEventType.OrganizationDisabledKeyConnector,
        organizationUuid: orgUuid,
      }),
    )
  }
  try {
    await batch(db, statements)
  } catch {
    throw new ApiError(400, 'The request is invalid.', {
      identifier: ['This identifier is already in use.'],
    })
  }
  if (data.configType === SsoType.Saml2) {
    const row = await loadSsoConfig(db, orgUuid)
    if (row) await ensureSpKeys(c.env, db, row)
  }
  return c.json(await ssoJson(c, orgUuid))
})

/** Checks a configuration against the identity provider without saving it (admin test button). */
ssoAdmin.post('/api/organizations/:orgId/sso/test', rateLimit('sso-test', 10), async (c) => {
  await requirePermission(createDb(c.env.DB), c.var.user.uuid, orgParam(c), 'manageSso')
  const body = await parseBody(c, z.object({ data: ssoConfigSchema }))
  let data = body.data
  if (data.clientSecret === REDACTED_SECRET) {
    const row = await loadSsoConfig(createDb(c.env.DB), orgParam(c))
    const stored = row ? await openConfig(c.env, orgParam(c), parseConfigData(row)) : null
    if (providerChanged(stored, data)) {
      return c.json({
        object: 'ssoTest',
        success: false,
        problems: ['Enter the client secret again after changing the provider settings.'],
        issuer: null,
      })
    }
    data = { ...data, clientSecret: stored?.clientSecret ?? null }
  }
  try {
    if (data.configType === SsoType.OpenIdConnect) {
      const r = await testOidc(data, c.env)
      return c.json({
        object: 'ssoTest',
        success: r.problems.length === 0,
        problems: r.problems,
        issuer: r.issuer,
      })
    }
    if (data.configType === SsoType.Saml2) {
      const r = testSaml(data)
      return c.json({
        object: 'ssoTest',
        success: r.problems.length === 0,
        problems: r.problems,
        issuer: data.idpEntityId ?? null,
      })
    }
    return c.json({
      object: 'ssoTest',
      success: false,
      problems: ['Choose OpenID Connect or SAML 2.0.'],
      issuer: null,
    })
  } catch (err) {
    const message =
      err instanceof SsoError ? err.message : 'The identity provider could not be reached.'
    return c.json({ object: 'ssoTest', success: false, problems: [message], issuer: null })
  }
})

// ----- Claimed domains -----

async function findDomain(c: Ctx) {
  const [row] = await createDb(c.env.DB)
    .select()
    .from(schema.organizationDomains)
    .where(
      and(
        eq(schema.organizationDomains.uuid, c.req.param('id') ?? ''),
        eq(schema.organizationDomains.organizationUuid, orgParam(c)),
      ),
    )
    .limit(1)
  if (!row) throw new ApiError(404, 'Domain not found.')
  return row
}

const listDomains = (mini: boolean) => async (c: Ctx) => {
  const db = createDb(c.env.DB)
  await requirePermission(db, c.var.user.uuid, orgParam(c), 'manageSso')
  const rows = await db
    .select()
    .from(schema.organizationDomains)
    .where(eq(schema.organizationDomains.organizationUuid, orgParam(c)))
  return c.json({
    object: 'list',
    data: rows.map((d) =>
      mini
        ? {
            object: 'organizationDomainMini',
            domainName: d.domainName,
            verifiedDate: domainJson(d).verifiedDate,
          }
        : domainJson(d),
    ),
    continuationToken: null,
  })
}
ssoAdmin.get('/api/organizations/:orgId/domain', listDomains(false))
ssoAdmin.get('/api/organizations/:orgId/domain/mini', listDomains(true))

ssoAdmin.get('/api/organizations/:orgId/domain/:id', async (c) => {
  await requirePermission(createDb(c.env.DB), c.var.user.uuid, orgParam(c), 'manageSso')
  return c.json(domainJson(await findDomain(c)))
})

ssoAdmin.post('/api/organizations/:orgId/domain', async (c) => {
  const db = createDb(c.env.DB)
  const orgUuid = orgParam(c)
  await requirePermission(db, c.var.user.uuid, orgUuid, 'manageSso')
  const { domainName } = await parseBody(c, z.object({ domainName: z.string().min(1).max(255) }))
  const name = normalizeDomain(domainName)
  if (!name)
    throw new ApiError(400, 'The request is invalid.', {
      domainName: ['Enter a valid domain name.'],
    })
  const [verified] = await db
    .select({ org: schema.organizationDomains.organizationUuid })
    .from(schema.organizationDomains)
    .where(
      and(
        eq(schema.organizationDomains.domainName, name),
        isNotNull(schema.organizationDomains.verifiedAt),
      ),
    )
    .limit(1)
  if (verified) throw new ApiError(409, 'The domain is already claimed by an organization.')
  const now = Date.now()
  const row = {
    uuid: crypto.randomUUID(),
    organizationUuid: orgUuid,
    domainName: name,
    txt: newDomainToken(),
    verifiedAt: null,
    lastCheckedAt: null,
    nextRunAt: now,
    jobRunCount: 0,
    createdAt: now,
  }
  try {
    await batch(db, [
      db.insert(schema.organizationDomains).values(row),
      eventStatement(db, c, {
        type: SsoEventType.OrganizationDomainAdded,
        organizationUuid: orgUuid,
      }),
    ])
  } catch {
    throw new ApiError(409, 'The domain has already been added.')
  }
  return c.json(domainJson(row))
})

ssoAdmin.post(
  '/api/organizations/:orgId/domain/:id/verify',
  rateLimit('domain-verify', 10),
  async (c) => {
    const db = createDb(c.env.DB)
    await requirePermission(db, c.var.user.uuid, orgParam(c), 'manageSso')
    const domain = await findDomain(c)
    if (domain.verifiedAt !== null) return c.json(domainJson(domain))
    if (await claimedElsewhere(db, domain))
      throw new ApiError(409, 'The domain is already claimed by an organization.')
    const checked = await checkDomain(db, {
      ...domain,
      jobRunCount: Math.min(domain.jobRunCount, DOMAIN_MAX_CHECKS - 1),
    })
    await batch(db, [
      eventStatement(db, c, {
        type:
          checked.verifiedAt !== null
            ? SsoEventType.OrganizationDomainVerified
            : SsoEventType.OrganizationDomainNotVerified,
        organizationUuid: domain.organizationUuid,
      }),
      ...(checked.verifiedAt !== null
        ? [bumpOrgRevision(db, domain.organizationUuid, Date.now())]
        : []),
    ])
    return c.json(domainJson(checked))
  },
)

const removeDomain = async (c: Ctx) => {
  const db = createDb(c.env.DB)
  await requirePermission(db, c.var.user.uuid, orgParam(c), 'manageSso')
  const domain = await findDomain(c)
  await batch(db, [
    db.delete(schema.organizationDomains).where(eq(schema.organizationDomains.uuid, domain.uuid)),
    eventStatement(db, c, {
      type: SsoEventType.OrganizationDomainRemoved,
      organizationUuid: domain.organizationUuid,
    }),
    bumpOrgRevision(db, domain.organizationUuid, Date.now()),
  ])
  return c.body(null, 200)
}
ssoAdmin.delete('/api/organizations/:orgId/domain/:id', removeDomain)
ssoAdmin.post('/api/organizations/:orgId/domain/:id/remove', removeDomain)

// ----- Members: automatic recovery enrolment status -----

/** `GET organizations/{ssoIdentifier}/auto-enroll-status`: the path carries the SSO identifier. */
ssoAdmin.get('/api/organizations/:identifier/auto-enroll-status', async (c) => {
  const db = createDb(c.env.DB)
  const org =
    (await orgByIdentifier(db, c.req.param('identifier'))) ??
    (await requireOrg(db, c.req.param('identifier')).catch(() => undefined))
  const member = org ? await getMember(db, c.var.user.uuid, org.uuid) : undefined
  if (!org || !member || member.status === Status.Revoked)
    throw new ApiError(404, 'Organization not found.')
  const [p] = await db
    .select()
    .from(schema.policies)
    .where(
      and(
        eq(schema.policies.organizationUuid, org.uuid),
        eq(schema.policies.atype, PolicyType.ResetPassword),
      ),
    )
    .limit(1)
  return c.json({
    object: 'organizationAutoEnrollStatus',
    id: org.uuid,
    resetPasswordEnabled: p?.enabled === true && parseData(p.data)?.autoEnrollEnabled === true,
  })
})

// ----- Claimed accounts: an administrator deletes a member's account -----

async function deleteClaimedAccount(
  c: Ctx,
  orgUuid: string,
  memberId: string,
): Promise<string | null> {
  const db = createDb(c.env.DB)
  const actor = await requirePermission(db, c.var.user.uuid, orgUuid, 'manageUsers')
  const [target] = await db
    .select({ m: schema.usersOrganizations, u: schema.users })
    .from(schema.usersOrganizations)
    .innerJoin(schema.users, eq(schema.users.uuid, schema.usersOrganizations.userUuid))
    .where(
      and(
        eq(schema.usersOrganizations.uuid, memberId),
        eq(schema.usersOrganizations.organizationUuid, orgUuid),
      ),
    )
    .limit(1)
  if (!target) return 'Member not found.'
  if (target.u.uuid === c.var.user.uuid) return 'You cannot delete your own account here.'
  if (target.m.atype === 0 && actor.atype !== 0) return 'Only owners can delete owners.'
  if (isAdminRole(target.m) && !isAdminRole(actor))
    return 'Custom members cannot delete administrators.'
  if (
    target.m.status !== Status.Confirmed ||
    !(await orgClaimsEmail(db, orgUuid, target.u.email))
  ) {
    return 'Only accounts claimed by the organization can be deleted.'
  }
  try {
    await assertNotSoleOwner(db, target.u.uuid)
  } catch (e) {
    return (e as ApiError).message
  }
  const keys = [
    ...(await userAttachmentKeys(db, target.u.uuid)),
    ...(await userSendKeys(db, target.u.uuid)),
  ]
  await runBatch(db, [db.delete(schema.users).where(eq(schema.users.uuid, target.u.uuid))])
  deleteBlobs(c, keys)
  await batch(db, [
    eventStatement(db, c, {
      type: EventType.OrganizationUserDeleted,
      organizationUuid: orgUuid,
      organizationUserUuid: memberId,
    }),
  ])
  return null
}

ssoAdmin.delete('/api/organizations/:orgId/users/delete-account', async (c) => {
  const { ids } = await parseBody(c, z.object({ ids: z.array(z.string()).max(500) }))
  const data = []
  for (const id of ids) {
    const error = await deleteClaimedAccount(c, orgParam(c), id)
    data.push({ object: 'organizationUserBulkResponse', id, error: error ?? '' })
  }
  return c.json({ object: 'list', data, continuationToken: null })
})

const deleteOne = async (c: Ctx) => {
  const error = await deleteClaimedAccount(c, orgParam(c), c.req.param('id') ?? '')
  if (error) throw new ApiError(400, error)
  return c.body(null, 200)
}
ssoAdmin.delete('/api/organizations/:orgId/users/:id/delete-account', deleteOne)
ssoAdmin.post('/api/organizations/:orgId/users/:id/delete-account', deleteOne)

// ----- Account endpoints -----

export const ssoAccounts = new Hono<Env>()

/** A short-lived token that lets a signed-in user link their account to an organisation's SSO. */
ssoAccounts.get('/api/accounts/sso/user-identifier', requireAuth, async (c) => {
  // Linking proves account ownership through the master password session; accounts without one
  // (created by SSO) have nothing to link.
  if (!hasMasterPassword(c.var.user)) {
    throw new ApiError(400, 'Set a master password before linking single sign-on.')
  }
  const token = await signPurposeToken(
    c.env,
    LINK_PURPOSE,
    // `ref` is a nonce: every token is distinct, so single use cannot block a fresh one.
    { sub: c.var.user.uuid, email: c.var.user.email, ref: randomB64u(12) },
    LINK_TTL_SECONDS,
  )
  return c.text(token)
})

const unlink = async (c: Ctx) => {
  const db = createDb(c.env.DB)
  const user = c.var.user
  const orgUuid = c.req.param('orgId') ?? ''
  if (!hasMasterPassword(user)) {
    throw new ApiError(400, 'Set a master password before unlinking single sign-on.')
  }
  const result = await db
    .delete(schema.ssoUsers)
    .where(
      and(eq(schema.ssoUsers.userUuid, user.uuid), eq(schema.ssoUsers.organizationUuid, orgUuid)),
    )
  if (result.meta.changes === 0) throw new ApiError(404, 'No SSO link for this organization.')
  const member = await getMember(db, user.uuid, orgUuid)
  await batch(db, [
    eventStatement(db, c, {
      type: SsoEventType.OrganizationUserUnlinkedSso,
      organizationUuid: orgUuid,
      organizationUserUuid: member?.uuid ?? null,
      userUuid: user.uuid,
    }),
    db.update(schema.users).set({ updatedAt: Date.now() }).where(eq(schema.users.uuid, user.uuid)),
  ])
  return c.body(null, 200)
}
ssoAccounts.delete('/api/accounts/sso/:orgId', requireAuth, unlink)
ssoAccounts.post('/api/accounts/sso/:orgId/delete', requireAuth, unlink)

const kdfFields = {
  kdf: z.number().int(),
  kdfIterations: z.number().int(),
  kdfMemory: z.number().int().nullish(),
  kdfParallelism: z.number().int().nullish(),
}
const keysField = z
  .object({ publicKey: z.string().min(1), encryptedPrivateKey: z.string().min(1) })
  .nullish()

/** The organisation named by an SSO identifier in a request body, if the user is a member. */
async function memberOrgByIdentifier(c: Ctx, identifier: string | null | undefined) {
  if (!identifier) return null
  const db = createDb(c.env.DB)
  const org = await orgByIdentifier(db, identifier)
  if (!org) throw new ApiError(400, 'Organization not found.')
  const member = await getMember(db, c.var.user.uuid, org.uuid)
  if (!member || member.status === Status.Revoked)
    throw new ApiError(400, 'You are not a member of this organization.')
  return { org, member }
}

function kdfColumns(k: {
  kdf: number
  kdfIterations: number
  kdfMemory?: number | null
  kdfParallelism?: number | null
}) {
  const problem = kdfProblem(k)
  if (problem) throw new ApiError(400, problem)
  const argon = k.kdf === 1
  return {
    kdfType: k.kdf,
    kdfIterations: k.kdfIterations,
    kdfMemory: argon ? (k.kdfMemory ?? null) : null,
    kdfParallelism: argon ? (k.kdfParallelism ?? null) : null,
  }
}

/** Keys may be set once; an account that has them keeps them. */
const keyColumns = (
  user: User,
  keys: { publicKey: string; encryptedPrivateKey: string } | null | undefined,
) =>
  keys && !user.publicKey && !user.privateKey
    ? { publicKey: keys.publicKey, privateKey: keys.encryptedPrivateKey }
    : {}

/**
 * `POST accounts/set-password`: the first master password of an account created by SSO (or of a
 * trusted device member who chooses one). Refused when the account already has a password.
 */
ssoAccounts.post('/api/accounts/set-password', requireAuth, async (c) => {
  const body = await parseBody(
    c,
    z.object({
      masterPasswordHash: z.string().min(1),
      key: z.string().min(1),
      masterPasswordHint: z.string().max(50).nullish(),
      orgIdentifier: z.string().nullish(),
      keys: keysField,
      ...kdfFields,
    }),
  )
  const user = c.var.user
  if (hasMasterPassword(user))
    throw new ApiError(400, 'This account already has a master password.')
  if (user.usesKeyConnector) throw new ApiError(400, 'This account unlocks with Key Connector.')
  await memberOrgByIdentifier(c, body.orgIdentifier)
  const stored = await hashMasterPassword(body.masterPasswordHash)
  await createDb(c.env.DB)
    .update(schema.users)
    .set({
      ...stored,
      akey: body.key,
      passwordHint: body.masterPasswordHint ?? null,
      ...kdfColumns(body),
      ...keyColumns(user, body.keys),
      updatedAt: Date.now(),
    })
    .where(and(eq(schema.users.uuid, user.uuid), eq(schema.users.passwordHash, '')))
  return c.body(null, 200)
})

/** `PUT accounts/update-tde-offboarding-password`: a trusted device member whose organisation left TDE. */
ssoAccounts.put('/api/accounts/update-tde-offboarding-password', requireAuth, async (c) => {
  const body = await parseBody(
    c,
    z.object({ authenticationData, unlockData, masterPasswordHint: z.string().max(50).nullish() }),
  )
  const user = c.var.user
  if (hasMasterPassword(user))
    throw new ApiError(400, 'This account already has a master password.')
  if (user.usesKeyConnector) throw new ApiError(400, 'This account unlocks with Key Connector.')
  const kdf = checkNested(body.authenticationData, body.unlockData, user.email)
  const stored = await hashMasterPassword(body.authenticationData.masterPasswordAuthenticationHash)
  const db = createDb(c.env.DB)
  await batch(db, [
    db
      .update(schema.users)
      .set({
        ...stored,
        akey: body.unlockData.masterKeyWrappedUserKey,
        passwordHint: body.masterPasswordHint ?? null,
        ...kdfColumns(kdf),
        updatedAt: Date.now(),
      })
      .where(and(eq(schema.users.uuid, user.uuid), eq(schema.users.passwordHash, ''))),
    ...(await userEventStatements(db, c, user.uuid, EventType.UserTdeOffboardingPasswordSet)),
  ])
  return c.body(null, 200)
})

/** An AES-CBC with HMAC-SHA256 encrypted string: `2.<iv>|<data>|<mac>`, all base64. */
const AES_CBC_HMAC_ENC_STRING =
  /^2\.[A-Za-z0-9+/]+={0,2}\|[A-Za-z0-9+/]+={0,2}\|[A-Za-z0-9+/]+={0,2}$/

async function keyConnectorOrg(c: Ctx, identifier: string | null | undefined) {
  const found = await memberOrgByIdentifier(c, identifier)
  if (!found) throw new ApiError(400, 'An organization identifier is required.')
  const row = await loadSsoConfig(createDb(c.env.DB), found.org.uuid)
  const data = row?.enabled ? parseConfigData(row) : null
  if (data?.memberDecryptionType !== MemberDecryptionType.KeyConnector) {
    throw new ApiError(400, 'This organization does not use Key Connector.')
  }
  return found
}

/**
 * The body of `POST accounts/set-key-connector-key`, in the V1 shape (`key`, `keys` and the KDF
 * fields) and the V2 shape (`keyConnectorKeyWrappedUserKey`, `accountKeys`, `containedKeyId`).
 */
const setKeyConnectorKeySchema = z.object({
  key: z.string().min(1).nullish(),
  keyConnectorKeyWrappedUserKey: z.string().min(1).nullish(),
  keys: keysField,
  accountKeys: accountKeysRequest.nullish(),
  containedKeyId: z.string().max(200).nullish(),
  orgIdentifier: z.string().min(1),
  kdf: z.number().int().nullish(),
  kdfIterations: z.number().int().nullish(),
  kdfMemory: z.number().int().nullish(),
  kdfParallelism: z.number().int().nullish(),
})

/** Keys of a request: the V2 account keys win over the V1 pair. */
function requestKeys(
  keys: { publicKey: string; encryptedPrivateKey: string } | null | undefined,
  accountKeys: z.infer<typeof accountKeysRequest> | null | undefined,
) {
  if (accountKeys) return resolveAccountKeys(accountKeys)
  return keys
    ? { publicKey: keys.publicKey, privateKey: keys.encryptedPrivateKey, v2: null }
    : { publicKey: null, privateKey: null, v2: null }
}

/**
 * A new SSO member of a key connector organisation stores the key connector wrapped user key and
 * account keys after enrolling with the key connector.
 */
async function setKeyConnectorKey(c: Ctx, body: z.infer<typeof setKeyConnectorKeySchema>) {
  const user = c.var.user
  const wrapped = body.keyConnectorKeyWrappedUserKey ?? body.key
  if (!wrapped) throw new ApiError(400, 'The key connector wrapped user key is required.')
  if (hasMasterPassword(user) || user.usesKeyConnector || user.akey) {
    throw new ApiError(400, 'This account already has its keys.')
  }
  const found = await keyConnectorOrg(c, body.orgIdentifier)
  const kdf =
    body.kdf == null || body.kdfIterations == null
      ? {}
      : kdfColumns({ ...body, kdf: body.kdf, kdfIterations: body.kdfIterations })
  await createDb(c.env.DB)
    .update(schema.users)
    .set({
      akey: wrapped,
      usesKeyConnector: true,
      ...kdf,
      ...newAccountKeyColumns(user, requestKeys(body.keys, body.accountKeys)),
      ...(body.containedKeyId ? { userKeyId: body.containedKeyId } : {}),
      updatedAt: Date.now(),
    })
    .where(and(eq(schema.users.uuid, user.uuid), eq(schema.users.usesKeyConnector, false)))
  return found
}

ssoAccounts.post('/api/accounts/set-key-connector-key', requireAuth, async (c) => {
  await setKeyConnectorKey(c, await parseBody(c, setKeyConnectorKeySchema))
  return c.body(null, 200)
})

/**
 * `POST accounts/convert-to-key-connector`: a member with a master password moves to the key
 * connector (the client has already stored the master key there). The password is removed.
 * Owners and administrators keep their master password.
 */
ssoAccounts.post('/api/accounts/convert-to-key-connector', requireAuth, async (c) => {
  const db = createDb(c.env.DB)
  const user = c.var.user
  if (user.usesKeyConnector) throw new ApiError(400, 'This account already uses Key Connector.')
  if (!hasMasterPassword(user)) throw new ApiError(400, 'This account has no master password.')
  // The official clients send no body here (the remove-password page confirms with the user and
  // has already stored the master key in the Key Connector), so no password proof is required.
  const rows = await db
    .select({ m: schema.usersOrganizations, cfg: schema.ssoConfigs })
    .from(schema.usersOrganizations)
    .innerJoin(
      schema.ssoConfigs,
      eq(schema.ssoConfigs.organizationUuid, schema.usersOrganizations.organizationUuid),
    )
    .where(
      and(
        eq(schema.usersOrganizations.userUuid, user.uuid),
        eq(schema.ssoConfigs.enabled, true),
        ne(schema.usersOrganizations.status, Status.Revoked),
      ),
    )
  const kcRows = rows.filter(
    (r) => parseConfigData(r.cfg).memberDecryptionType === MemberDecryptionType.KeyConnector,
  )
  if (kcRows.length === 0) throw new ApiError(400, 'None of your organizations use Key Connector.')
  if (kcRows.some((r) => isAdminRole(r.m)))
    throw new ApiError(400, 'Owners and administrators keep their master password.')
  await batch(db, [
    db
      .update(schema.users)
      .set({
        passwordHash: '',
        salt: '',
        passwordIterations: 0,
        passwordHint: null,
        usesKeyConnector: true,
        updatedAt: Date.now(),
      })
      .where(eq(schema.users.uuid, user.uuid)),
    eventStatement(db, c, {
      type: SsoEventType.UserMigratedKeyToKeyConnector,
      userUuid: user.uuid,
    }),
  ])
  return c.body(null, 200)
})

/**
 * `POST accounts/key-connector/enroll`: an SSO member without a master password and without keys
 * joins a Key Connector organisation. The client has already stored a fresh master key at the Key
 * Connector and sends the user key wrapped with it. Members with a master password use
 * `convert-to-key-connector`. The security stamp rotates and the other sessions end.
 */
ssoAccounts.post('/api/accounts/key-connector/enroll', requireAuth, async (c) => {
  const body = await parseBody(
    c,
    z.object({
      keyConnectorKeyWrappedUserKey: z
        .string()
        .max(10_000)
        .regex(AES_CBC_HMAC_ENC_STRING, 'A type 2 encrypted string is required.'),
    }),
  )
  const db = createDb(c.env.DB)
  const user = c.var.user
  if (isStandInUser(user)) throw new ApiError(400, 'This account belongs to another server.')
  if (user.usesKeyConnector) throw new ApiError(400, 'This account already uses Key Connector.')
  // Only for accounts without a master password (SSO members joining a Key Connector
  // organisation); members with a master password use `convert-to-key-connector`.
  if (hasMasterPassword(user)) throw new ApiError(400, 'This account has a master password.')
  if (user.akey) throw new ApiError(400, 'This account already has its keys.')
  const rows = await db
    .select({ m: schema.usersOrganizations, cfg: schema.ssoConfigs })
    .from(schema.usersOrganizations)
    .innerJoin(
      schema.ssoConfigs,
      eq(schema.ssoConfigs.organizationUuid, schema.usersOrganizations.organizationUuid),
    )
    .where(
      and(
        eq(schema.usersOrganizations.userUuid, user.uuid),
        eq(schema.ssoConfigs.enabled, true),
        // New SSO members are accepted, not yet confirmed: they enrol before an admin confirms.
        inArray(schema.usersOrganizations.status, [Status.Accepted, Status.Confirmed]),
      ),
    )
  const kcRows = rows.filter(
    (r) => parseConfigData(r.cfg).memberDecryptionType === MemberDecryptionType.KeyConnector,
  )
  if (kcRows.length === 0) throw new ApiError(400, 'None of your organizations use Key Connector.')
  const device = c.var.auth.deviceIdentifier
  const stamp = crypto.randomUUID()
  await batch(db, [
    db
      .update(schema.users)
      .set({
        akey: body.keyConnectorKeyWrappedUserKey,
        usesKeyConnector: true,
        // The wrapping key changed: other sessions end. This device keeps its refresh token and
        // gets a new access token on its next refresh.
        securityStamp: stamp,
        updatedAt: Date.now(),
      })
      .where(
        and(
          eq(schema.users.uuid, user.uuid),
          eq(schema.users.usesKeyConnector, false),
          eq(schema.users.akey, ''),
        ),
      ),
    db
      .update(schema.devices)
      .set({ refreshToken: '' })
      .where(
        and(
          eq(schema.devices.userUuid, user.uuid),
          device ? ne(schema.devices.identifier, device) : undefined,
        ),
      ),
    // Keep this device's refresh token valid under the new stamp (TASKS #412).
    db
      .update(schema.devices)
      .set({ refreshStamp: stamp })
      .where(
        and(
          eq(schema.devices.userUuid, user.uuid),
          device ? eq(schema.devices.identifier, device) : undefined,
        ),
      ),
    // Every device forgets its second-factor remember token; login requests are void.
    db
      .update(schema.devices)
      .set({ twofactorRemember: null })
      .where(eq(schema.devices.userUuid, user.uuid)),
    db.delete(schema.authRequests).where(eq(schema.authRequests.userUuid, user.uuid)),
    eventStatement(db, c, {
      type: SsoEventType.UserMigratedKeyToKeyConnector,
      userUuid: user.uuid,
    }),
  ])
  later(c, pushLogOut(c.env, user.uuid, device))
  return c.body(null, 200)
})

ssoAccounts.get(
  '/api/accounts/key-connector/confirmation-details/:identifier',
  requireAuth,
  async (c) => {
    const { org } = await keyConnectorOrg(c, c.req.param('identifier'))
    return c.json({ object: 'keyConnectorConfirmationDetails', organizationName: org.name })
  },
)

// ----- SSO JIT provision finish (2026.11 clients) -----

/**
 * A new SSO member finishes provisioning in one call: it sets the unlock secret and keys that the
 * older flow spread over several calls. SSO sign-in has already created the membership as
 * accepted; `acceptOrganizationInvite` also accepts an invitation that is still pending.
 */
const acceptInvite = async (
  db: Db,
  user: Pick<User, 'uuid'>,
  org: { uuid: string },
  member: { uuid: string; status: number; atype: number },
  accept: boolean,
) => {
  if (!accept || member.status !== Status.Invited) return []
  // The same gates as accepting an invitation by link: policies may demand two-step login or
  // forbid membership in more than one organisation.
  await assertTwoFactorCompliant(db, user.uuid, org.uuid)
  await assertSingleOrgCompliant(db, user.uuid, org.uuid, member.atype)
  return [
    db
      .update(schema.usersOrganizations)
      .set({ status: Status.Accepted, updatedAt: Date.now() })
      .where(
        and(
          eq(schema.usersOrganizations.uuid, member.uuid),
          eq(schema.usersOrganizations.status, Status.Invited),
        ),
      ),
  ]
}

/** The JIT finish sets the first keys of an account: an account with keys keeps them. */
function assertNoAccountKeys(user: Pick<User, 'publicKey' | 'privateKey'>) {
  if (user.publicKey || user.privateKey) {
    throw new ApiError(400, 'User account keys are already initialized.')
  }
}

const jitUnlock = unlockData.extend({ containedKeyId: z.string().max(200).nullish() })

ssoAccounts.post('/api/sso-jit-provision-finish/password', requireAuth, async (c) => {
  const body = await parseBody(
    c,
    z.object({
      masterPasswordAuthentication: authenticationData,
      masterPasswordUnlock: jitUnlock,
      accountKeys: accountKeysRequest.nullish(),
      keys: keysField,
      masterPasswordHint: z.string().max(50).nullish(),
      orgIdentifier: z.string().min(1),
      acceptOrganizationInvite: z.boolean(),
    }),
  )
  const user = c.var.user
  if (hasMasterPassword(user))
    throw new ApiError(400, 'This account already has a master password.')
  if (user.usesKeyConnector) throw new ApiError(400, 'This account unlocks with Key Connector.')
  assertNoAccountKeys(user)
  if (body.accountKeys && body.keys) {
    throw new ApiError(400, 'Send either account keys or keys, not both.')
  }
  const keys = requestKeys(body.keys, body.accountKeys)
  if (!keys.publicKey || !keys.privateKey)
    throw new ApiError(400, 'An account key pair is required.')
  const kdf = checkNested(body.masterPasswordAuthentication, body.masterPasswordUnlock, user.email)
  const found = await memberOrgByIdentifier(c, body.orgIdentifier)
  if (!found) throw new ApiError(400, 'An organization identifier is required.')
  const stored = await hashMasterPassword(
    body.masterPasswordAuthentication.masterPasswordAuthenticationHash,
  )
  const db = createDb(c.env.DB)
  await batch(db, [
    db
      .update(schema.users)
      .set({
        ...stored,
        akey: body.masterPasswordUnlock.masterKeyWrappedUserKey,
        passwordHint: body.masterPasswordHint ?? null,
        ...kdfColumns(kdf),
        ...newAccountKeyColumns(user, keys),
        ...(body.masterPasswordUnlock.containedKeyId
          ? { userKeyId: body.masterPasswordUnlock.containedKeyId }
          : {}),
        updatedAt: Date.now(),
      })
      .where(and(eq(schema.users.uuid, user.uuid), eq(schema.users.passwordHash, ''))),
    ...(await acceptInvite(db, user, found.org, found.member, body.acceptOrganizationInvite)),
  ])
  return c.body(null, 200)
})

ssoAccounts.post('/api/sso-jit-provision-finish/key-connector', requireAuth, async (c) => {
  const body = await parseBody(
    c,
    z.object({
      keyConnectorKeys: setKeyConnectorKeySchema,
      acceptOrganizationInvite: z.boolean(),
    }),
  )
  assertNoAccountKeys(c.var.user)
  const found = await setKeyConnectorKey(c, body.keyConnectorKeys)
  const db = createDb(c.env.DB)
  const accept = await acceptInvite(
    db,
    c.var.user,
    found.org,
    found.member,
    body.acceptOrganizationInvite,
  )
  if (accept.length > 0) await batch(db, accept)
  return c.body(null, 200)
})

ssoAccounts.post('/api/sso-jit-provision-finish/trusted-device', requireAuth, async (c) => {
  const body = await parseBody(
    c,
    z.object({
      keys: z.object({
        publicKey: z.string().min(1),
        encryptedPrivateKey: z.string().min(1),
        accountKeys: accountKeysRequest.nullish(),
        userKeyId: z.string().max(200).nullish(),
      }),
      organizationId: z.string().min(1),
      accountRecoveryKey: z.string().min(1).max(10_000).nullish(),
      deviceKeys: z
        .object({
          encryptedUserKey: z.string().min(1).max(10_000),
          encryptedPublicKey: z.string().min(1).max(10_000),
          encryptedPrivateKey: z.string().min(1).max(10_000),
        })
        .nullish(),
      acceptOrganizationInvite: z.boolean(),
    }),
  )
  const user = c.var.user
  assertNoAccountKeys(user)
  const db = createDb(c.env.DB)
  const orgUuid = body.organizationId
  const member = await getMember(db, user.uuid, orgUuid)
  if (!member || member.status === Status.Revoked) {
    throw new ApiError(400, 'You are not a member of this organization.')
  }
  const row = await loadSsoConfig(db, orgUuid)
  const data = row?.enabled ? parseConfigData(row) : null
  if (data?.memberDecryptionType !== MemberDecryptionType.TrustedDeviceEncryption) {
    throw new ApiError(400, 'This organization does not use trusted device encryption.')
  }
  const policy = await resetPasswordPolicy(db, orgUuid)
  if (body.accountRecoveryKey && !policy.enabled) {
    throw new ApiError(400, 'Organization does not have the account recovery policy enabled.')
  }
  if (body.acceptOrganizationInvite && policy.autoEnrollEnabled && !body.accountRecoveryKey) {
    throw new ApiError(400, 'Master password reset enrolment is required, but was not provided.')
  }
  const enrol = body.acceptOrganizationInvite && body.accountRecoveryKey
  if (enrol) assertOrgKeys(await requireOrg(db, orgUuid))
  const device = body.deviceKeys
    ? (
        await db
          .select({ uuid: schema.devices.uuid })
          .from(schema.devices)
          .where(
            and(
              eq(schema.devices.userUuid, user.uuid),
              eq(schema.devices.identifier, c.var.auth.deviceIdentifier),
            ),
          )
          .limit(1)
      )[0]
    : undefined
  if (body.deviceKeys && !device) throw new ApiError(404, 'Device not found.')
  const keys = requestKeys(
    { publicKey: body.keys.publicKey, encryptedPrivateKey: body.keys.encryptedPrivateKey },
    body.keys.accountKeys,
  )
  const now = Date.now()
  await batch(db, [
    db
      .update(schema.users)
      .set({
        ...newAccountKeyColumns(user, keys),
        ...(body.keys.userKeyId ? { userKeyId: body.keys.userKeyId } : {}),
        updatedAt: now,
      })
      .where(eq(schema.users.uuid, user.uuid)),
    ...(device && body.deviceKeys
      ? [
          db
            .update(schema.devices)
            .set({ ...body.deviceKeys, updatedAt: now })
            .where(eq(schema.devices.uuid, device.uuid)),
        ]
      : []),
    ...(await acceptInvite(db, user, { uuid: orgUuid }, member, body.acceptOrganizationInvite)),
    ...(enrol
      ? [
          db
            .update(schema.usersOrganizations)
            .set({
              resetPasswordKey: body.accountRecoveryKey,
              v2UpgradeToken: null,
              updatedAt: now,
            })
            .where(eq(schema.usersOrganizations.uuid, member.uuid)),
          eventStatement(db, c, {
            type: EventType.OrganizationUserResetPasswordEnroll,
            organizationUuid: orgUuid,
            organizationUserUuid: member.uuid,
            userUuid: user.uuid,
          }),
        ]
      : []),
  ])
  return c.body(null, 200)
})
