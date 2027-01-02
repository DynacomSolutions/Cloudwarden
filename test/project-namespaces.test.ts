// Project-scoped secret namespaces, signed broker provenance, real-time lease enforcement,
// shared read-only org cert bindings, instant revocation, and audit logging (mo-955iys).
import { beforeAll, describe, expect, it } from 'vitest'
import {
  type BrokerProvenanceClaims,
  DEFAULT_BROKER_AUDIENCE,
  DEFAULT_BROKER_ISSUER,
  evaluateBoundProjectListAccess,
  evaluateNamespaceAccess,
  NAMESPACE_LEASE_HEADER,
  PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION,
  signBrokerProvenanceToken,
} from '../src/sm/project-namespace'
import { type Actor, actor, addMember, createOrg } from './org-helpers'

const enc = (label: string) =>
  `2.${btoa(`${label}-iv`)}|${btoa(`${label}-ct`)}|${btoa(`${label}-mac`)}`

const BROKER_SECRET = 'k'.repeat(48)
const WRONG_SECRET = 'w'.repeat(48)

const REPO = 'example-org/example-app'
const OTHER_REPO = 'example-org/other-app'
const NS = `app:${REPO}`
const DIST_CERT_REF = 'org:example-org/apple-distribution-cert'
const DEV_ID_REF = 'org:example-org/apple-developer-id-cert'
const MAC_CERT_REF = 'org:example-org/mac-installer-cert'
const UNBOUND_REF = 'org:example-org/unbound-cert'

let owner: Actor
let member: Actor
let outsider: Actor
let orgId: string
let projectId: string
let orgCertProjectId: string
let orgCertNsId: string
let appSecretId: string
let orgCertSecretId: string

const brokerEnv = {
  NAMESPACE_BROKER_SIGNING_SECRET: BROKER_SECRET,
}

const nowSec = () => Math.floor(Date.now() / 1000)

const signedToken = async (
  overrides: Partial<BrokerProvenanceClaims> = {},
  secret = BROKER_SECRET,
) => {
  const iat = nowSec()
  const claims: BrokerProvenanceClaims = {
    iss: DEFAULT_BROKER_ISSUER,
    aud: DEFAULT_BROKER_AUDIENCE,
    sub: member.uuid,
    organizationId: orgId,
    principal: 'orchestrator:example-org/example-app',
    orchestratorProject: REPO,
    threadChain: ['thread-orch-001'],
    grantGeneration: 1,
    iat,
    exp: iat + 300,
    ...overrides,
  }
  return signBrokerProvenanceToken(claims, secret)
}

const orgNamespacePayload = (namespace: string, extra: Record<string, unknown> = {}) => ({
  schemaVersion: PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION,
  namespace,
  bootstrapApprovalId: 'moq-org-cert-0001',
  ...extra,
})

const bootstrapPayload = (overrides: Record<string, unknown> = {}) => ({
  schemaVersion: PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION,
  namespace: NS,
  repository: REPO,
  projectId,
  accessPolicy: 'bootstrap_once_standing_project_access',
  allowedPrincipals: {
    orchestratorProject: REPO,
    inheritToDelegatedWorkers: true,
    maxDelegationDepth: 2,
  },
  sharedReadOnlyRefs: [DIST_CERT_REF, DEV_ID_REF],
  grantGeneration: 1,
  bootstrapApprovalId: 'moq-bootstrap-0001',
  ...overrides,
})

beforeAll(async () => {
  owner = await actor('ns-owner@example.com', undefined, brokerEnv)
  member = await actor('ns-member@example.com', undefined, brokerEnv)
  outsider = await actor('ns-outsider@example.com', undefined, brokerEnv)
  orgId = (await createOrg(owner, 'Namespace Test Org')).id
  const memberUser = await addMember(owner, orgId, member)
  await owner.json(`/api/organizations/${orgId}/users/enable-secrets-manager`, 'PUT', {
    ids: [memberUser],
  })
  projectId = (
    await owner.json(`/api/organizations/${orgId}/projects`, 'POST', { name: enc('example-app') })
  ).id
  orgCertProjectId = (
    await owner.json(`/api/organizations/${orgId}/projects`, 'POST', { name: enc('apple-dist') })
  ).id

  // Grant member traditional SM read/write policies on both projects so namespace RBAC is the gate.
  await owner.call(`/api/projects/${projectId}/access-policies/people`, 'PUT', {
    userAccessPolicyRequests: [{ granteeId: memberUser, read: true, write: true }],
    groupAccessPolicyRequests: [],
  })
  await owner.call(`/api/projects/${orgCertProjectId}/access-policies/people`, 'PUT', {
    userAccessPolicyRequests: [{ granteeId: memberUser, read: true, write: true }],
    groupAccessPolicyRequests: [],
  })

  appSecretId = (
    await owner.json(`/api/organizations/${orgId}/secrets`, 'POST', {
      key: enc('APP_API_KEY'),
      value: enc('app-secret-value'),
      projectIds: [projectId],
    })
  ).id
  orgCertSecretId = (
    await owner.json(`/api/organizations/${orgId}/secrets`, 'POST', {
      key: enc('APPLE_DIST_P12'),
      value: enc('cert-secret-value'),
      projectIds: [orgCertProjectId],
    })
  ).id

  // Create real org signing namespaces (B6).
  const base = `/api/organizations/${orgId}/project-namespaces`
  const distRes = await owner.call(
    `${base}/org`,
    'POST',
    orgNamespacePayload(DIST_CERT_REF, { projectId: orgCertProjectId }),
  )
  expect(distRes.status).toBe(201)
  orgCertNsId = ((await distRes.json()) as { id: string }).id

  expect((await owner.call(`${base}/org`, 'POST', orgNamespacePayload(DEV_ID_REF))).status).toBe(
    201,
  )
  expect((await owner.call(`${base}/org`, 'POST', orgNamespacePayload(MAC_CERT_REF))).status).toBe(
    201,
  )
})

const callWithLease = async (
  who: Actor,
  path: string,
  method: string,
  leaseId: string | null,
  body?: unknown,
) => {
  const { default: app } = await import('../src/index')
  const { env } = await import('cloudflare:workers')
  const { BASE } = await import('./helpers')
  return app.fetch(
    new Request(`${BASE}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${who.token}`,
        ...(leaseId ? { [NAMESPACE_LEASE_HEADER]: leaseId } : {}),
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    }),
    { ...env, ...brokerEnv },
  )
}

describe('evaluateNamespaceAccess unit rules', () => {
  const ns = {
    kind: 'app',
    namespace: NS,
    repository: REPO,
    accessPolicy: 'bootstrap_once_standing_project_access',
    orchestratorProject: REPO,
    inheritToDelegatedWorkers: true,
    maxDelegationDepth: 2,
    grantGeneration: 3,
    status: 'active',
  }
  const now = 1_700_000_000_000
  const baseProv = {
    actorUuid: '00000000-0000-4000-8000-000000000001',
    organizationUuid: '00000000-0000-4000-8000-000000000002',
    principal: 'orchestrator:example-org/example-app',
    orchestratorProject: REPO,
    targetAppId: REPO,
    threadChain: ['thread-root'],
    threadId: 'thread-root',
    parentThreadId: null,
    delegationDepth: 0,
    grantGeneration: 3,
    expiresAt: now + 60_000,
  }

  it('returns read for app read ops, read_write for write ops, read_only for shared org refs', () => {
    expect(evaluateNamespaceAccess(ns, [DIST_CERT_REF], baseProv, 'read', null, now)).toMatchObject(
      { allowed: true, status: 200, accessMode: 'read', targetNamespace: NS },
    )
    expect(
      evaluateNamespaceAccess(ns, [DIST_CERT_REF], baseProv, 'write', null, now),
    ).toMatchObject({ allowed: true, status: 200, accessMode: 'read_write', targetNamespace: NS })
    const worker = {
      ...baseProv,
      principal: 'worker:ios-build',
      threadChain: ['thread-root', 'thread-child-1', 'thread-child-2'],
      threadId: 'thread-child-2',
      parentThreadId: 'thread-child-1',
      delegationDepth: 2,
    }
    expect(
      evaluateNamespaceAccess(ns, [DIST_CERT_REF], worker, 'sign', DIST_CERT_REF, now),
    ).toMatchObject({
      allowed: true,
      status: 200,
      accessMode: 'read_only',
      targetNamespace: DIST_CERT_REF,
    })
  })

  it('fails closed with 403 on missing, expired, mismatched, depth-spoofed, stale, or revoked', () => {
    expect(evaluateNamespaceAccess(ns, [], null, 'read', null, now).status).toBe(403)
    expect(
      evaluateNamespaceAccess(ns, [], { ...baseProv, expiresAt: now - 1 }, 'read', null, now)
        .status,
    ).toBe(403)
    expect(
      evaluateNamespaceAccess(
        ns,
        [],
        { ...baseProv, orchestratorProject: OTHER_REPO },
        'read',
        null,
        now,
      ).status,
    ).toBe(403)
    expect(
      evaluateNamespaceAccess(
        ns,
        [],
        { ...baseProv, parentThreadId: 'thread-parent' },
        'read',
        null,
        now,
      ).status,
    ).toBe(403)
    expect(
      evaluateNamespaceAccess(
        ns,
        [],
        {
          ...baseProv,
          threadChain: ['thread-0', 'thread-1', 'thread-2', 'thread-3'],
          threadId: 'thread-3',
          parentThreadId: 'thread-2',
          delegationDepth: 3,
        },
        'read',
        null,
        now,
      ).status,
    ).toBe(403)
    expect(
      evaluateNamespaceAccess(ns, [], { ...baseProv, grantGeneration: 2 }, 'read', null, now)
        .status,
    ).toBe(403)
    expect(
      evaluateNamespaceAccess({ ...ns, status: 'revoked' }, [], baseProv, 'read', null, now).status,
    ).toBe(403)
    for (const op of ['write', 'update', 'delete', 'rotate'] as const) {
      expect(
        evaluateNamespaceAccess(ns, [DIST_CERT_REF], baseProv, op, DIST_CERT_REF, now).status,
      ).toBe(403)
    }
  })
})

describe('project-namespaces security & PoC regressions (B1-B6, M1-M8)', () => {
  it('validates canonical namespaces, approval id format, depth cap, same-org and existing org refs', async () => {
    const base = `/api/organizations/${orgId}/project-namespaces`

    // Non-admin and outsider blocked
    expect((await member.call(base, 'POST', bootstrapPayload())).status).toBe(403)
    expect((await outsider.call(base, 'POST', bootstrapPayload())).status).toBe(404)
    expect(
      (await member.call(`${base}/org`, 'POST', orgNamespacePayload('org:example-org/x'))).status,
    ).toBe(403)

    // M4: Case variant, dot segments, org-kind on app route
    expect(
      (
        await owner.call(
          base,
          'POST',
          bootstrapPayload({
            namespace: 'app:Example-Org/App',
            repository: 'Example-Org/App',
            allowedPrincipals: { orchestratorProject: 'Example-Org/App', maxDelegationDepth: 2 },
          }),
        )
      ).status,
    ).toBe(400)
    expect(
      (
        await owner.call(
          base,
          'POST',
          bootstrapPayload({
            namespace: 'app:../..',
            repository: '../..',
            allowedPrincipals: { orchestratorProject: '../..', maxDelegationDepth: 2 },
          }),
        )
      ).status,
    ).toBe(400)
    expect(
      (await owner.call(base, 'POST', bootstrapPayload({ namespace: DIST_CERT_REF }))).status,
    ).toBe(400)

    // M2: Invalid approval ID rejected
    expect(
      (
        await owner.call(
          base,
          'POST',
          bootstrapPayload({ bootstrapApprovalId: 'made-up-by-caller' }),
        )
      ).status,
    ).toBe(400)

    // M5: Depth > 2 rejected
    expect(
      (
        await owner.call(
          base,
          'POST',
          bootstrapPayload({
            allowedPrincipals: { orchestratorProject: REPO, maxDelegationDepth: 16 },
          }),
        )
      ).status,
    ).toBe(400)

    // B6: Cross-org and non-existent sharedReadOnlyRefs rejected
    expect(
      (
        await owner.call(
          base,
          'POST',
          bootstrapPayload({ sharedReadOnlyRefs: ['org:victim-org/apple-distribution-cert'] }),
        )
      ).status,
    ).toBe(400)
    expect(
      (await owner.call(base, 'POST', bootstrapPayload({ sharedReadOnlyRefs: [UNBOUND_REF] })))
        .status,
    ).toBe(400)

    // Valid bootstrap succeeds
    const createdRes = await owner.call(base, 'POST', bootstrapPayload())
    expect(createdRes.status).toBe(201)
    const created = (await createdRes.json()) as any
    expect(created.sharedReadOnlyRefs).toEqual([DEV_ID_REF, DIST_CERT_REF])

    // Duplicate active namespace -> 409
    expect((await owner.call(base, 'POST', bootstrapPayload())).status).toBe(409)

    // M6: Incrementally add a new sharedReadOnlyRef
    const added = await owner.json(`${base}/${created.id}/shared-refs`, 'POST', {
      sharedReadOnlyRefs: [MAC_CERT_REF],
    })
    expect(added.sharedReadOnlyRefs).toEqual([DEV_ID_REF, DIST_CERT_REF, MAC_CERT_REF])
  })

  it('rejects unsigned/forged/tampered/expired/stale provenance with 403 and non-forgeable audit (B1, B3, B5, M1, M3)', async () => {
    const base = `/api/organizations/${orgId}/project-namespaces`
    const repo = 'example-org/sec-app'
    const createdRes = await owner.call(
      base,
      'POST',
      bootstrapPayload({
        namespace: `app:${repo}`,
        repository: repo,
        projectId: null,
        allowedPrincipals: {
          orchestratorProject: repo,
          inheritToDelegatedWorkers: true,
          maxDelegationDepth: 2,
        },
      }),
    )
    expect(createdRes.status).toBe(201)
    const created = (await createdRes.json()) as { id: string }
    const leaseUrl = `${base}/${created.id}/leases`

    const auditBefore = (await owner.json(`${base}/${created.id}/audit`)).data.length

    // M1 & B1: Unsigned body claims (PoC attacks) -> 403 (never 400) and audited
    expect(
      (
        await member.call(leaseUrl, 'POST', {
          operation: 'write',
          provenance: {
            principal: 'CANARY-SECRET-VALUE',
            orchestratorProject: repo,
            threadId: 'forged',
            delegationDepth: 0,
            expiresAt: 9e15,
          },
        })
      ).status,
    ).toBe(403)
    expect((await member.call(leaseUrl, 'POST', { operation: 'read' })).status).toBe(403)
    expect(
      (
        await member.call(leaseUrl, 'POST', {
          operation: 'read',
          provenanceToken: 'not-a-jwt',
        })
      ).status,
    ).toBe(403)

    // Wrong signing secret -> 403
    expect(
      (
        await member.call(leaseUrl, 'POST', {
          operation: 'read',
          provenanceToken: await signedToken({ orchestratorProject: repo }, WRONG_SECRET),
        })
      ).status,
    ).toBe(403)

    // Wrong issuer, wrong audience, TTL > 900s, actor mismatch -> 403
    expect(
      (
        await member.call(leaseUrl, 'POST', {
          operation: 'read',
          provenanceToken: await signedToken({ iss: 'evil-issuer', orchestratorProject: repo }),
        })
      ).status,
    ).toBe(403)
    expect(
      (
        await member.call(leaseUrl, 'POST', {
          operation: 'read',
          provenanceToken: await signedToken({ aud: 'evil-aud', orchestratorProject: repo }),
        })
      ).status,
    ).toBe(403)
    const iat = nowSec()
    expect(
      (
        await member.call(leaseUrl, 'POST', {
          operation: 'read',
          provenanceToken: await signedToken({
            orchestratorProject: repo,
            iat,
            exp: iat + 901,
          }),
        })
      ).status,
    ).toBe(403)
    expect(
      (
        await member.call(leaseUrl, 'POST', {
          operation: 'read',
          provenanceToken: await signedToken({ sub: owner.uuid, orchestratorProject: repo }),
        })
      ).status,
    ).toBe(403)

    // Canary string inside signed principal -> rejected by strict regex -> 403
    expect(
      (
        await member.call(leaseUrl, 'POST', {
          operation: 'read',
          provenanceToken: await signedToken({
            principal: 'CANARY-SECRET-VALUE',
            orchestratorProject: repo,
          }),
        })
      ).status,
    ).toBe(403)

    // B3: Omitted grantGeneration -> 403
    const { grantGeneration: _omit, ...noGen } = {
      iss: DEFAULT_BROKER_ISSUER,
      aud: DEFAULT_BROKER_AUDIENCE,
      sub: member.uuid,
      organizationId: orgId,
      principal: `orchestrator:${repo}`,
      orchestratorProject: repo,
      threadChain: ['thread-orch-01'],
      grantGeneration: 1,
      iat,
      exp: iat + 300,
    }
    expect(
      (
        await member.call(leaseUrl, 'POST', {
          operation: 'read',
          provenanceToken: await signBrokerProvenanceToken(noGen as any, BROKER_SECRET),
        })
      ).status,
    ).toBe(403)

    // B5: All rejected requests produced audit rows, never stored canary text, and recorded real actor_id
    const audit = (await owner.json(`${base}/${created.id}/audit`)).data as any[]
    expect(audit.length - auditBefore).toBeGreaterThanOrEqual(9)
    expect(JSON.stringify(audit)).not.toContain('CANARY-SECRET-VALUE')
    for (const row of audit.filter((r) => r.action === 'access_denied')) {
      expect(row.actor_id).toBe(`user:${member.uuid}`)
    }

    // M3: Read lease returns accessMode: "read", write lease returns "read_write", shared ref returns "read_only"
    const readLease = await member.json(leaseUrl, 'POST', {
      operation: 'read',
      provenanceToken: await signedToken({
        principal: `orchestrator:${repo}`,
        orchestratorProject: repo,
      }),
    })
    expect(readLease.accessMode).toBe('read')
    expect(readLease.actor_id).toBe(`user:${member.uuid}`)

    const writeLease = await member.json(leaseUrl, 'POST', {
      operation: 'write',
      provenanceToken: await signedToken({
        principal: `orchestrator:${repo}`,
        orchestratorProject: repo,
      }),
    })
    expect(writeLease.accessMode).toBe('read_write')

    const sharedLease = await member.json(leaseUrl, 'POST', {
      operation: 'sign',
      sharedRef: DIST_CERT_REF,
      provenanceToken: await signedToken({
        principal: `worker:${repo}`,
        orchestratorProject: repo,
        threadChain: ['thread-orch-01', 'thread-worker-01'],
      }),
    })
    expect(sharedLease.accessMode).toBe('read_only')
    expect(sharedLease.delegation_depth).toBe(1)
  })

  it('enforces real-time lease RBAC, shared org read-only protection, revocation, and re-bootstrap (B2, B4, B6, M6)', async () => {
    const base = `/api/organizations/${orgId}/project-namespaces`
    const listed = await owner.json(base)
    const appNs = listed.data.find((r: any) => r.namespace === NS)
    expect(appNs).toBeTruthy()
    const leaseUrl = `${base}/${appNs.id}/leases`

    // Without lease, secret in bound app project fails closed with 403 (B2)
    expect((await callWithLease(member, `/api/secrets/${appSecretId}`, 'GET', null)).status).toBe(
      403,
    )

    // With valid read lease: GET allowed, PUT denied (403)
    const readLease = await member.json(leaseUrl, 'POST', {
      operation: 'read',
      provenanceToken: await signedToken(),
    })
    expect(
      (await callWithLease(member, `/api/secrets/${appSecretId}`, 'GET', readLease.leaseId)).status,
    ).toBe(200)
    expect(
      (
        await callWithLease(member, `/api/secrets/${appSecretId}`, 'PUT', readLease.leaseId, {
          key: enc('APP_API_KEY'),
          value: enc('updated-value'),
        })
      ).status,
    ).toBe(403)

    // With valid read_write lease: PUT allowed
    const writeLease = await member.json(leaseUrl, 'POST', {
      operation: 'write',
      provenanceToken: await signedToken(),
    })
    expect(
      (
        await callWithLease(member, `/api/secrets/${appSecretId}`, 'PUT', writeLease.leaseId, {
          key: enc('APP_API_KEY'),
          value: enc('updated-value'),
        })
      ).status,
    ).toBe(200)

    // Shared org cert secret: read denied without lease, allowed with sharedRef lease, write ALWAYS 403
    expect(
      (await callWithLease(member, `/api/secrets/${orgCertSecretId}`, 'GET', null)).status,
    ).toBe(403)
    const certLease = await member.json(leaseUrl, 'POST', {
      operation: 'read',
      sharedRef: DIST_CERT_REF,
      provenanceToken: await signedToken(),
    })
    expect(
      (await callWithLease(member, `/api/secrets/${orgCertSecretId}`, 'GET', certLease.leaseId))
        .status,
    ).toBe(200)
    expect(
      (
        await callWithLease(member, `/api/secrets/${orgCertSecretId}`, 'PUT', certLease.leaseId, {
          key: enc('APPLE_DIST_P12'),
          value: enc('tampered-cert'),
        })
      ).status,
    ).toBe(403)

    // Rotating the backing org namespace immediately invalidates the shared-ref lease (B4, B6)
    await owner.json(`${base}/${orgCertNsId}/bump-generation`, 'POST')
    expect(
      (await callWithLease(member, `/api/secrets/${orgCertSecretId}`, 'GET', certLease.leaseId))
        .status,
    ).toBe(403)

    // Revoking the app namespace immediately invalidates both read and write leases on secret paths (B4)
    const revoked = await owner.json(`${base}/${appNs.id}/revoke`, 'POST', {
      reason: 'Owner revoked standing access',
    })
    expect(revoked.status).toBe('revoked')
    expect(
      (await callWithLease(member, `/api/secrets/${appSecretId}`, 'GET', readLease.leaseId)).status,
    ).toBe(403)
    expect(
      (await callWithLease(member, `/api/secrets/${appSecretId}`, 'GET', writeLease.leaseId))
        .status,
    ).toBe(403)

    // M6: Re-bootstrap after revoke succeeds with incremented grantGeneration
    const reboot = await owner.call(base, 'POST', bootstrapPayload())
    expect(reboot.status).toBe(201)
    const rebooted = (await reboot.json()) as any
    expect(rebooted.status).toBe('active')
    expect(rebooted.grantGeneration).toBe(revoked.grantGeneration + 1)
  })
})

describe('R1, R2, R3 security regression tests (mo-955iys)', () => {
  const mkWorld = async (tag: string) => {
    const wOwner = await actor(`${tag}-owner@example.com`, undefined, brokerEnv)
    const wMember = await actor(`${tag}-member@example.com`, undefined, brokerEnv)
    const wOrgId = (await createOrg(wOwner, `Org ${tag}`)).id
    const mid = await addMember(wOwner, wOrgId, wMember)
    await wOwner.json(`/api/organizations/${wOrgId}/users/enable-secrets-manager`, 'PUT', {
      ids: [mid],
    })
    const base = `/api/organizations/${wOrgId}/project-namespaces`
    const project = async (name: string) => {
      const id = (
        await wOwner.json(`/api/organizations/${wOrgId}/projects`, 'POST', {
          name: enc(name),
        })
      ).id as string
      await wOwner.call(`/api/projects/${id}/access-policies/people`, 'PUT', {
        userAccessPolicyRequests: [{ granteeId: mid, read: true, write: true }],
        groupAccessPolicyRequests: [],
      })
      return id
    }
    const secret = async (p: string, val: string, extra: Record<string, unknown> = {}) =>
      (
        await wOwner.json(`/api/organizations/${wOrgId}/secrets`, 'POST', {
          key: enc('K'),
          value: enc(val),
          projectIds: [p],
          ...extra,
        })
      ).id as string
    const appBody = (repo: string, extra: Record<string, unknown> = {}) => ({
      schemaVersion: PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION,
      namespace: `app:${repo}`,
      repository: repo,
      accessPolicy: 'bootstrap_once_standing_project_access',
      allowedPrincipals: { orchestratorProject: repo },
      bootstrapApprovalId: `moq-${tag}-app01`,
      ...extra,
    })
    const orgBody = (ns: string, extra: Record<string, unknown> = {}) => ({
      schemaVersion: PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION,
      namespace: ns,
      bootstrapApprovalId: `moq-${tag}-org01`,
      ...extra,
    })
    const lease = async (
      nsId: string,
      repo: string,
      operation: string,
      claimOverrides: Partial<BrokerProvenanceClaims> = {},
      bodyExtra: Record<string, unknown> = {},
    ) => {
      const iat = nowSec()
      const tok = await signBrokerProvenanceToken(
        {
          iss: DEFAULT_BROKER_ISSUER,
          aud: DEFAULT_BROKER_AUDIENCE,
          sub: wMember.uuid,
          organizationId: wOrgId,
          principal: `orchestrator:${repo}`,
          orchestratorProject: repo,
          threadChain: ['thread-orch-r123'],
          grantGeneration: 1,
          iat,
          exp: iat + 300,
          ...claimOverrides,
        },
        BROKER_SECRET,
      )
      const res = await wMember.call(`${base}/${nsId}/leases`, 'POST', {
        operation,
        provenanceToken: tok,
        ...bodyExtra,
      })
      return { status: res.status, body: (await res.json()) as any }
    }
    const callAs = async (
      who: Actor,
      path: string,
      method = 'GET',
      leaseId?: string | null,
      body?: unknown,
      extraHeaders?: Record<string, string>,
    ) => {
      const { default: app } = await import('../src/index')
      const { env } = await import('cloudflare:workers')
      const { BASE } = await import('./helpers')
      return app.fetch(
        new Request(`${BASE}${path}`, {
          method,
          headers: {
            Authorization: `Bearer ${who.token}`,
            ...(leaseId ? { [NAMESPACE_LEASE_HEADER]: leaseId } : {}),
            ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
            ...extraHeaders,
          },
          ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        }),
        { ...env, ...brokerEnv },
      )
    }
    return {
      owner: wOwner,
      member: wMember,
      mid,
      orgId: wOrgId,
      base,
      project,
      secret,
      appBody,
      orgBody,
      lease,
      callAs,
    }
  }

  it('R1: forbids binding the same projectId to both an org: and an app: namespace in either order', async () => {
    const w = await mkWorld('r1bind')

    // org-first -> app create must fail with 409
    const cert1 = await w.project('cert-org-first')
    const o1 = await w.owner.call(
      `${w.base}/org`,
      'POST',
      w.orgBody('org:example-org/cert-1', { projectId: cert1 }),
    )
    expect(o1.status).toBe(201)
    const a1 = await w.owner.call(
      w.base,
      'POST',
      w.appBody('example-org/app-1', { projectId: cert1 }),
    )
    expect(a1.status).toBe(409)

    // app-first -> org create must fail with 409
    const cert2 = await w.project('cert-app-first')
    const a2 = await w.owner.call(
      w.base,
      'POST',
      w.appBody('example-org/app-2', { projectId: cert2 }),
    )
    expect(a2.status).toBe(201)
    const o2 = await w.owner.call(
      `${w.base}/org`,
      'POST',
      w.orgBody('org:example-org/cert-2', { projectId: cert2 }),
    )
    expect(o2.status).toBe(409)

    // Even after revoking the org namespace, binding an app namespace to cert1 stays rejected with 409
    const o1Id = ((await o1.json()) as any).id
    await w.owner.json(`${w.base}/${o1Id}/revoke`, 'POST', { reason: 'revoked' })
    const a1AfterRevoke = await w.owner.call(
      w.base,
      'POST',
      w.appBody('example-org/app-1', { projectId: cert1 }),
    )
    expect(a1AfterRevoke.status).toBe(409)
  })

  it('R1: evaluateBoundProjectListAccess fails closed on write/delete when org: and app: coexist in any order', () => {
    const baseNs = {
      organizationUuid: '00000000-0000-4000-8000-000000000001',
      projectUuid: '00000000-0000-4000-8000-000000000002',
      repository: 'example-org/repo',
      accessPolicy: 'bootstrap_once_standing_project_access',
      orchestratorProject: 'example-org/repo',
      inheritToDelegatedWorkers: true,
      maxDelegationDepth: 2,
      grantGeneration: 1,
      bootstrapApprovalId: 'moq-test0001',
      status: 'active',
      custodyMode: 'short_lived_lease',
      revokedAt: null,
      revokedByUserUuid: null,
      revocationReason: null,
      createdAt: 0,
      updatedAt: 0,
    }
    const orgNs = { ...baseNs, uuid: 'org-ns', kind: 'org', namespace: 'org:example-org/cert' }
    const appNs = { ...baseNs, uuid: 'app-ns', kind: 'app', namespace: 'app:example-org/repo' }
    const fakeCtx = { admin: false } as any
    const fakeLease = {
      lease: { sharedRef: null, accessMode: 'read_write', operation: 'write' },
      appNamespace: appNs,
      orgNamespace: null,
    } as any

    expect(
      evaluateBoundProjectListAccess(fakeCtx, [orgNs, appNs], fakeLease, 'write').allowed,
    ).toBe(false)
    expect(
      evaluateBoundProjectListAccess(fakeCtx, [appNs, orgNs], fakeLease, 'write').allowed,
    ).toBe(false)
    expect(
      evaluateBoundProjectListAccess(fakeCtx, [appNs, orgNs], fakeLease, 'delete').allowed,
    ).toBe(false)
    expect(evaluateBoundProjectListAccess(fakeCtx, [orgNs, appNs], fakeLease, 'read').allowed).toBe(
      false,
    )
  })

  it('R2: blocks moving a secret out of a bound project and blocks deleting a bound project', async () => {
    const w = await mkWorld('r2unbind')
    const p = await w.project('bound-proj')
    const loose = await w.project('loose-proj')
    const repo = 'example-org/r2app'
    const direct = await w.secret(p, 'direct', {
      accessPoliciesRequests: {
        userAccessPolicyRequests: [{ granteeId: w.mid, read: true, write: true }],
      },
    })
    const moved = await w.secret(p, 'moved')
    const ns = await w.owner.json(w.base, 'POST', w.appBody(repo, { projectId: p }))

    expect((await w.callAs(w.member, `/api/secrets/${direct}`)).status).toBe(403)
    expect((await w.callAs(w.member, `/api/secrets/${moved}`)).status).toBe(403)

    const updateLease = await w.lease(ns.id, repo, 'update')
    expect(updateLease.status).toBe(201)

    // Attempt to move secret from bound project to unbound project -> 403
    const moveRes = await w.callAs(
      w.member,
      `/api/secrets/${moved}`,
      'PUT',
      updateLease.body.leaseId,
      {
        key: enc('K'),
        value: enc('moved'),
        projectIds: [loose],
      },
    )
    expect(moveRes.status).toBe(403)

    // Attempt to delete bound project with update lease -> rejected with error
    const delMember = await w.callAs(
      w.member,
      '/api/projects/delete',
      'POST',
      updateLease.body.leaseId,
      [p],
    )
    const delMemberJson = (await delMember.json()) as any
    expect(delMemberJson.data[0].error).toBeTruthy()

    // Even admin cannot delete a project bound to a namespace
    const delAdmin = await w.callAs(w.owner, '/api/projects/delete', 'POST', null, [p])
    const delAdminJson = (await delAdmin.json()) as any
    expect(delAdminJson.data[0].error).toBeTruthy()

    // Namespace remains active and still bound to project p
    const nsAfter = await w.owner.json(`${w.base}/${ns.id}`)
    expect(nsAfter.status).toBe('active')
    expect(nsAfter.projectId).toBe(p)

    // After revoke, neither secret is readable without a lease
    await w.owner.json(`${w.base}/${ns.id}/revoke`, 'POST', { reason: 'revoked' })
    expect((await w.callAs(w.member, `/api/secrets/${direct}`)).status).toBe(403)
    expect((await w.callAs(w.member, `/api/secrets/${moved}`)).status).toBe(403)
  })

  it('R3: audits every lease-backed secret read, write, version, sync, export, and denial with target_app_id', async () => {
    const w = await mkWorld('r3audit')
    const p = await w.project('audit-proj')
    const s = await w.secret(p, 'v1')
    const repo = 'example-org/r3app'
    const ns = await w.owner.json(w.base, 'POST', w.appBody(repo, { projectId: p }))
    const audit = async () => (await w.owner.json(`${w.base}/${ns.id}/audit`)).data as any[]

    const readLease = await w.lease(ns.id, repo, 'read', { targetAppId: 'app:example-org/r3app' })
    expect(readLease.status).toBe(201)
    expect(readLease.body.target_app_id).toBe('app:example-org/r3app')
    const n0 = (await audit()).length

    // 3 leased reads + 1 denied unleased read
    for (let i = 0; i < 3; i++) {
      expect(
        (await w.callAs(w.member, `/api/secrets/${s}`, 'GET', readLease.body.leaseId)).status,
      ).toBe(200)
    }
    expect((await w.callAs(w.member, `/api/secrets/${s}`)).status).toBe(403)

    const afterReads = await audit()
    expect(afterReads.length - n0).toBe(4)
    expect('target_app_id' in afterReads[0]).toBe(true)
    const allowedReads = afterReads.filter(
      (r) => r.action === 'secret_read' && r.outcome === 'allowed',
    )
    expect(allowedReads.length).toBe(3)
    expect(allowedReads.every((r) => r.target_app_id === 'app:example-org/r3app')).toBe(true)
    const deniedRows = afterReads.filter(
      (r) => r.action === 'access_denied' && r.outcome === 'denied',
    )
    expect(deniedRows.length).toBeGreaterThanOrEqual(1)

    // Version read, sync, export, and write are also audited with target_app_id
    expect(
      (await w.callAs(w.member, `/api/secrets/${s}/versions`, 'GET', readLease.body.leaseId))
        .status,
    ).toBe(200)
    expect(
      (
        await w.callAs(
          w.member,
          `/api/organizations/${w.orgId}/secrets/sync`,
          'GET',
          readLease.body.leaseId,
        )
      ).status,
    ).toBe(200)
    expect(
      (await w.callAs(w.member, `/api/sm/${w.orgId}/export`, 'GET', readLease.body.leaseId)).status,
    ).toBe(200)

    const writeLease = await w.lease(ns.id, repo, 'update', {
      targetAppId: 'app:example-org/r3app',
    })
    expect(writeLease.status).toBe(201)
    expect(
      (
        await w.callAs(w.member, `/api/secrets/${s}`, 'PUT', writeLease.body.leaseId, {
          key: enc('K'),
          value: enc('v2'),
        })
      ).status,
    ).toBe(200)

    const finalAudit = await audit()
    for (const action of ['secret_version', 'secret_sync', 'secret_export', 'secret_write']) {
      const hit = finalAudit.find((r) => r.action === action && r.outcome === 'allowed')
      expect(hit, `expected audit row for ${action}`).toBeTruthy()
      expect(hit.target_app_id).toBe('app:example-org/r3app')
    }
  })

  // ===== Round 4 Opus 5.6 High security review regression tests (F1, F2, F3) =====

  const auditRows = async (w: Awaited<ReturnType<typeof mkWorld>>, id: string) =>
    ((await w.owner.json(`${w.base}/${id}/audit`)) as { data: any[] }).data

  it('F1: rejects reactivating a revoked org: or app: namespace onto a different projectId', async () => {
    const w = await mkWorld('f1rebind')

    // org: namespace
    const oldOrgP = await w.project('old-org')
    const newOrgP = await w.project('new-org')
    const orgSecret = await w.secret(oldOrgP, 'cert-val')
    const orgNs = await w.owner.json(
      `${w.base}/org`,
      'POST',
      w.orgBody('org:example-org/f1cert', { projectId: oldOrgP }),
    )
    expect((await w.callAs(w.member, `/api/secrets/${orgSecret}`)).status).toBe(403)
    await w.owner.json(`${w.base}/${orgNs.id}/revoke`, 'POST', { reason: 'revoked' })

    const orgRebind = await w.owner.call(
      `${w.base}/org`,
      'POST',
      w.orgBody('org:example-org/f1cert', { projectId: newOrgP }),
    )
    expect(orgRebind.status).toBe(409)
    expect((await w.callAs(w.member, `/api/secrets/${orgSecret}`)).status).toBe(403)
    expect(
      (
        await w.callAs(w.member, `/api/secrets/${orgSecret}`, 'PUT', null, {
          key: enc('K'),
          value: enc('tampered'),
        })
      ).status,
    ).toBe(403)
    expect(
      (
        await w.owner.call(
          w.base,
          'POST',
          w.appBody('example-org/f1hijack', { projectId: oldOrgP }),
        )
      ).status,
    ).toBe(409)

    // Reactivating on the original projectId succeeds with incremented generation
    const orgReactivate = await w.owner.call(
      `${w.base}/org`,
      'POST',
      w.orgBody('org:example-org/f1cert', { projectId: oldOrgP }),
    )
    expect(orgReactivate.status).toBe(201)

    // app: namespace
    const oldAppP = await w.project('old-app')
    const newAppP = await w.project('new-app')
    const appSecret = await w.secret(oldAppP, 'app-val')
    const appNs = await w.owner.json(
      w.base,
      'POST',
      w.appBody('example-org/f1app', { projectId: oldAppP }),
    )
    await w.owner.json(`${w.base}/${appNs.id}/revoke`, 'POST', { reason: 'revoked' })

    const appRebind = await w.owner.call(
      w.base,
      'POST',
      w.appBody('example-org/f1app', { projectId: newAppP }),
    )
    expect(appRebind.status).toBe(409)
    expect((await w.callAs(w.member, `/api/secrets/${appSecret}`)).status).toBe(403)
    expect(
      (
        await w.callAs(w.member, `/api/secrets/${appSecret}`, 'PUT', null, {
          key: enc('K'),
          value: enc('tampered'),
        })
      ).status,
    ).toBe(403)
    const appReactivate = await w.owner.call(
      w.base,
      'POST',
      w.appBody('example-org/f1app', { projectId: oldAppP }),
    )
    expect(appReactivate.status).toBe(201)
  })

  it('F2 Case 1: audits leased PUT moving an unbound secret into a bound project', async () => {
    const w = await mkWorld('f2c1')
    const p = await w.project('bound')
    const loose = await w.project('loose')
    const s = await w.secret(loose, 'x')
    const ns = await w.owner.json(w.base, 'POST', w.appBody('example-org/f2c1', { projectId: p }))
    const l = await w.lease(ns.id, 'example-org/f2c1', 'update')
    const n0 = (await auditRows(w, ns.id)).length
    const r = await w.callAs(w.member, `/api/secrets/${s}`, 'PUT', l.body.leaseId, {
      key: enc('K'),
      value: enc('moved-in'),
      projectIds: [p],
    })
    expect(r.status).toBe(200)
    const added = (await auditRows(w, ns.id)).slice(0, (await auditRows(w, ns.id)).length - n0)
    expect(added.length).toBeGreaterThanOrEqual(1)
    expect(added.some((row) => row.action === 'secret_write' && row.outcome === 'allowed')).toBe(
      true,
    )
  })

  it('F2 Case 2: audits leased project access-policy changes and unleased denials', async () => {
    const w = await mkWorld('f2c2')
    const p = await w.project('bound')
    const ns = await w.owner.json(w.base, 'POST', w.appBody('example-org/f2c2', { projectId: p }))
    const l = await w.lease(ns.id, 'example-org/f2c2', 'update')
    const body = {
      userAccessPolicyRequests: [{ granteeId: w.mid, read: true, write: true }],
      groupAccessPolicyRequests: [],
    }
    const n0 = (await auditRows(w, ns.id)).length
    const ok = await w.callAs(
      w.member,
      `/api/projects/${p}/access-policies/people`,
      'PUT',
      l.body.leaseId,
      body,
    )
    expect(ok.status).toBe(200)
    const n1 = (await auditRows(w, ns.id)).length - n0
    expect(n1).toBe(1)

    const saOk = await w.callAs(
      w.member,
      `/api/projects/${p}/access-policies/service-accounts`,
      'PUT',
      l.body.leaseId,
      { serviceAccountAccessPolicyRequests: [] },
    )
    expect(saOk.status).toBe(200)
    const nSa = (await auditRows(w, ns.id)).length - n0 - n1
    expect(nSa).toBe(1)

    const denied = await w.callAs(
      w.member,
      `/api/projects/${p}/access-policies/people`,
      'PUT',
      null,
      body,
    )
    expect(denied.status).toBe(403)
    const n2 = (await auditRows(w, ns.id)).length - n0 - n1 - nSa
    expect(n2).toBe(1)
  })

  it('F2 Case 3: audits denied trash restore and empty with a read-only lease', async () => {
    const w = await mkWorld('f2c3')
    const p = await w.project('bound')
    const s = await w.secret(p, 'x')
    const ns = await w.owner.json(w.base, 'POST', w.appBody('example-org/f2c3', { projectId: p }))
    await w.owner.call('/api/secrets/delete', 'POST', [s])
    const l = await w.lease(ns.id, 'example-org/f2c3', 'read')
    const n0 = (await auditRows(w, ns.id)).length
    const a = await w.callAs(
      w.member,
      `/api/secrets/${w.orgId}/trash/restore`,
      'POST',
      l.body.leaseId,
      [s],
    )
    const b = await w.callAs(
      w.member,
      `/api/secrets/${w.orgId}/trash/empty`,
      'POST',
      l.body.leaseId,
      [s],
    )
    expect(a.status).toBe(403)
    expect(b.status).toBe(403)
    expect((await auditRows(w, ns.id)).length - n0).toBe(2)
  })

  it('F2 Case 4: audits sync, list, and export with a revoked lease as access_denied', async () => {
    const w = await mkWorld('f2c4')
    const p = await w.project('bound')
    await w.secret(p, 'x')
    const ns = await w.owner.json(w.base, 'POST', w.appBody('example-org/f2c4', { projectId: p }))
    const l = await w.lease(ns.id, 'example-org/f2c4', 'read')
    await w.owner.json(`${w.base}/${ns.id}/revoke`, 'POST', { reason: 'revoked' })
    const n0 = (await auditRows(w, ns.id)).length
    for (const u of [
      `/api/organizations/${w.orgId}/secrets/sync`,
      `/api/organizations/${w.orgId}/secrets`,
      `/api/sm/${w.orgId}/export`,
    ]) {
      const r = await w.callAs(w.member, u, 'GET', l.body.leaseId)
      expect(r.status).toBe(200)
      const j = await r.json()
      expect(JSON.stringify(j)).not.toContain(enc('x'))
    }
    const rows = await auditRows(w, ns.id)
    expect(rows.length - n0).toBe(3)
    expect(
      rows.slice(0, 3).every((r) => r.action === 'access_denied' && r.outcome === 'denied'),
    ).toBe(true)
  })

  it('F2 Case 5: audits lease holder without base project policy before returning 404', async () => {
    const w = await mkWorld('f2c5')
    const p = await w.project('bound')
    const s = await w.secret(p, 'x')
    await w.owner.call(`/api/projects/${p}/access-policies/people`, 'PUT', {
      userAccessPolicyRequests: [],
      groupAccessPolicyRequests: [],
    })
    const ns = await w.owner.json(w.base, 'POST', w.appBody('example-org/f2c5', { projectId: p }))
    const l = await w.lease(ns.id, 'example-org/f2c5', 'read')
    const n0 = (await auditRows(w, ns.id)).length
    const r = await w.callAs(w.member, `/api/secrets/${s}`, 'GET', l.body.leaseId)
    expect(r.status).toBe(404)
    const rows = await auditRows(w, ns.id)
    expect(rows.length - n0).toBe(1)
    expect(rows[0].action).toBe('access_denied')
    expect(rows[0].reason).toBe('base_policy_missing')
  })

  it('F2 Case 6: audits unlink attempt (projectIds: []) before returning 403', async () => {
    const w = await mkWorld('f2c6')
    const p = await w.project('bound')
    const s = await w.secret(p, 'x')
    const ns = await w.owner.json(w.base, 'POST', w.appBody('example-org/f2c6', { projectId: p }))
    const l = await w.lease(ns.id, 'example-org/f2c6', 'write')
    const n0 = (await auditRows(w, ns.id)).length
    const r = await w.callAs(w.member, `/api/secrets/${s}`, 'PUT', l.body.leaseId, {
      key: enc('K'),
      value: enc('y'),
      projectIds: [],
    })
    expect(r.status).toBe(403)
    const rows = await auditRows(w, ns.id)
    expect(rows.length - n0).toBe(1)
    expect(rows[0].action).toBe('access_denied')
    expect(rows[0].reason).toBe('secret_project_move_forbidden')
  })

  it('F2 Case 7: audits admin reads and writes using a valid namespace lease', async () => {
    const w = await mkWorld('f2c7')
    const p = await w.project('bound')
    const s = await w.secret(p, 'x')
    const ns = await w.owner.json(w.base, 'POST', w.appBody('example-org/f2c7', { projectId: p }))
    const iat = nowSec()
    const readTok = await signBrokerProvenanceToken(
      {
        iss: DEFAULT_BROKER_ISSUER,
        aud: DEFAULT_BROKER_AUDIENCE,
        sub: w.owner.uuid,
        organizationId: w.orgId,
        principal: 'orchestrator:example-org/f2c7',
        orchestratorProject: 'example-org/f2c7',
        threadChain: ['thread-orch-admin'],
        grantGeneration: 1,
        iat,
        exp: iat + 300,
      },
      BROKER_SECRET,
    )
    const readLease = (await (
      await w.owner.call(`${w.base}/${ns.id}/leases`, 'POST', {
        operation: 'read',
        provenanceToken: readTok,
      })
    ).json()) as any
    const writeLease = (await (
      await w.owner.call(`${w.base}/${ns.id}/leases`, 'POST', {
        operation: 'update',
        provenanceToken: readTok,
      })
    ).json()) as any

    const n0 = (await auditRows(w, ns.id)).length
    expect((await w.callAs(w.owner, `/api/secrets/${s}`, 'GET', readLease.leaseId)).status).toBe(
      200,
    )
    expect(
      (
        await w.callAs(w.owner, `/api/secrets/${s}`, 'PUT', writeLease.leaseId, {
          key: enc('K'),
          value: enc('x2'),
        })
      ).status,
    ).toBe(200)
    expect((await auditRows(w, ns.id)).length - n0).toBe(2)
  })

  it('F3 & target_app_id: denies proxy_only secrets without proxy_operation + explicit targetAppId', async () => {
    const w = await mkWorld('f3proxy')
    const p = await w.project('proxy-proj')
    const p2 = await w.project('key-proj')
    const proxyNsSecret = await w.secret(p, 'RAW-P8-IN-PROXY-NS', { key: enc('CERT_DATA') })
    const ascKeySecret = await w.secret(p2, 'RAW-P8-BY-KEY', {
      key: 'APP_ASC_API_KEY_P8_BASE64',
    })

    const proxyNs = await w.owner.json(
      w.base,
      'POST',
      w.appBody('example-org/f3proxy', { projectId: p, custodyMode: 'proxy_only' }),
    )
    expect(proxyNs.custodyMode).toBe('proxy_only')

    const keyNs = await w.owner.json(
      w.base,
      'POST',
      w.appBody('example-org/f3key', { projectId: p2 }),
    )

    // Omitted targetAppId on ordinary read lease does NOT fall back to orchestratorProject
    const readLease = await w.lease(proxyNs.id, 'example-org/f3proxy', 'read')
    expect(readLease.status).toBe(201)
    expect(readLease.body.target_app_id).toBeNull()

    // (a) Ordinary read lease denied with 403 + access_denied audit on proxy_only namespace
    const n0 = (await auditRows(w, proxyNs.id)).length
    const deniedNsRes = await w.callAs(
      w.member,
      `/api/secrets/${proxyNsSecret}`,
      'GET',
      readLease.body.leaseId,
    )
    expect(deniedNsRes.status).toBe(403)
    const nsAuditAfterDeny = await auditRows(w, proxyNs.id)
    expect(nsAuditAfterDeny.length - n0).toBe(1)
    expect(nsAuditAfterDeny[0].action).toBe('access_denied')
    expect(nsAuditAfterDeny[0].reason).toBe('proxy_only_operation_required')

    // (a) Ordinary read lease denied with 403 + access_denied audit on *_ASC_API_KEY_P8_BASE64 key
    const keyReadLease = await w.lease(keyNs.id, 'example-org/f3key', 'read')
    const nk0 = (await auditRows(w, keyNs.id)).length
    const deniedKeyRes = await w.callAs(
      w.member,
      `/api/secrets/${ascKeySecret}`,
      'GET',
      keyReadLease.body.leaseId,
    )
    expect(deniedKeyRes.status).toBe(403)
    const keyAuditAfterDeny = await auditRows(w, keyNs.id)
    expect(keyAuditAfterDeny.length - nk0).toBe(1)
    expect(keyAuditAfterDeny[0].action).toBe('access_denied')
    expect(keyAuditAfterDeny[0].reason).toBe('proxy_only_operation_required')

    // (c) proxy_operation lease missing targetAppId is denied with 403
    const missingTarget = await w.lease(proxyNs.id, 'example-org/f3proxy', 'proxy_operation')
    expect(missingTarget.status).toBe(403)

    // (b) proxy_operation lease with explicit verified targetAppId succeeds and records target_app_id
    const proxyOpLease = await w.lease(proxyNs.id, 'example-org/f3proxy', 'proxy_operation', {
      targetAppId: 'app:example-org/f3proxy',
    })
    expect(proxyOpLease.status).toBe(201)
    expect(proxyOpLease.body.target_app_id).toBe('app:example-org/f3proxy')
    const allowedRes = await w.callAs(
      w.member,
      `/api/secrets/${proxyNsSecret}`,
      'GET',
      proxyOpLease.body.leaseId,
    )
    expect(allowedRes.status).toBe(200)
    const afterAllow = await auditRows(w, proxyNs.id)
    expect(afterAllow[0].action).toBe('secret_read')
    expect(afterAllow[0].target_app_id).toBe('app:example-org/f3proxy')
  })

  it('Polish: ETag changes when namespace lease changes or is revoked', async () => {
    const w = await mkWorld('etagns')
    const p = await w.project('bound')
    await w.secret(p, 'etag-val')
    const ns = await w.owner.json(w.base, 'POST', w.appBody('example-org/etagns', { projectId: p }))
    const l = await w.lease(ns.id, 'example-org/etagns', 'read')

    const { default: app } = await import('../src/index')
    const { env } = await import('cloudflare:workers')
    const { BASE } = await import('./helpers')
    const getList = (leaseId: string | null, ifNoneMatch?: string) =>
      app.fetch(
        new Request(`${BASE}/api/organizations/${w.orgId}/secrets`, {
          method: 'GET',
          headers: {
            Authorization: `Bearer ${w.member.token}`,
            ...(leaseId ? { [NAMESPACE_LEASE_HEADER]: leaseId } : {}),
            ...(ifNoneMatch ? { 'If-None-Match': ifNoneMatch } : {}),
          },
        }),
        { ...env, ...brokerEnv },
      )

    const rNoLease = await getList(null)
    expect(rNoLease.status).toBe(200)
    const etagNoLease = rNoLease.headers.get('ETag')
    expect(etagNoLease).toBeTruthy()

    const rWithLease = await getList(l.body.leaseId, etagNoLease ?? undefined)
    expect(rWithLease.status).toBe(200)
    const etagWithLease = rWithLease.headers.get('ETag')
    expect(etagWithLease).toBeTruthy()
    expect(etagWithLease).not.toBe(etagNoLease)

    await w.owner.json(`${w.base}/${ns.id}/revoke`, 'POST', { reason: 'revoked' })
    const rAfterRevoke = await getList(l.body.leaseId, etagWithLease ?? undefined)
    expect(rAfterRevoke.status).toBe(200)
  })

  it('F3 (Round 5): server-visible proxyOnly flag, rename immutability, restore block, and custodyMode preservation on reactivate', async () => {
    const w = await mkWorld('f3r5')
    const p = await w.project('std-proj')
    const pProxy = await w.project('proxy-proj')
    const ns = await w.owner.json(w.base, 'POST', w.appBody('example-org/f3r5', { projectId: p }))
    const proxyNs = await w.owner.json(
      w.base,
      'POST',
      w.appBody('example-org/f3r5proxy', { projectId: pProxy, custodyMode: 'proxy_only' }),
    )

    // 1. Encrypted key with server-visible proxyOnly: true inside a short_lived_lease namespace
    const created = await w.owner.json(`/api/organizations/${w.orgId}/secrets`, 'POST', {
      key: enc('OPAQUE_ENCRYPTED_KEY'),
      value: enc('v1-secret-p8'),
      projectIds: [p],
      proxyOnly: true,
    })
    const sid = created.id as string

    const readLease = await w.lease(ns.id, 'example-org/f3r5', 'read')
    const writeLease = await w.lease(ns.id, 'example-org/f3r5', 'write')
    const proxyOpLease = await w.lease(ns.id, 'example-org/f3r5', 'proxy_operation', {
      targetAppId: 'app:example-org/f3r5',
    })

    // Ordinary read lease denied even though key is encrypted ciphertext
    expect(
      (await w.callAs(w.member, `/api/secrets/${sid}`, 'GET', readLease.body.leaseId)).status,
    ).toBe(403)
    expect(
      (await w.callAs(w.member, `/api/secrets/${sid}`, 'GET', proxyOpLease.body.leaseId)).status,
    ).toBe(200)

    // Non-admin cannot clear proxyOnly: false
    const downgradeRes = await w.callAs(
      w.member,
      `/api/secrets/${sid}`,
      'PUT',
      writeLease.body.leaseId,
      {
        key: enc('RENAMED_KEY'),
        value: enc('v2-secret-p8'),
        proxyOnly: false,
      },
    )
    expect(downgradeRes.status).toBe(403)

    // Renaming key via PUT keeps proxyOnly: true so GET /versions still blocks ordinary read lease
    const renameRes = await w.callAs(
      w.member,
      `/api/secrets/${sid}`,
      'PUT',
      writeLease.body.leaseId,
      {
        key: enc('RENAMED_KEY'),
        value: enc('v2-secret-p8'),
      },
    )
    expect(renameRes.status).toBe(200)
    const renameBody = (await renameRes.json()) as {
      proxyOnly: boolean
      value: string
      note: string
    }
    expect(renameBody.proxyOnly).toBe(true)
    expect(renameBody.value).toBe('')
    expect(renameBody.note).toBe('')
    expect(
      (await w.callAs(w.member, `/api/secrets/${sid}/versions`, 'GET', readLease.body.leaseId))
        .status,
    ).toBe(403)

    // Restoring a version with a write lease (not proxy_operation) is blocked with 403
    const versions = (await w.owner.json(`/api/secrets/${sid}/versions`, 'GET')).data as any[]
    expect(versions.length).toBeGreaterThanOrEqual(1)
    const restoreRes = await w.callAs(
      w.member,
      `/api/secrets/${sid}/versions/restore`,
      'PUT',
      writeLease.body.leaseId,
      { versionId: versions[0].id },
    )
    expect(restoreRes.status).toBe(403)

    // 2. Reactivating a revoked proxy_only namespace without custodyMode preserves proxy_only
    await w.owner.json(`${w.base}/${proxyNs.id}/revoke`, 'POST', { reason: 'rotate' })
    const reactivated = await w.owner.json(
      w.base,
      'POST',
      w.appBody('example-org/f3r5proxy', { projectId: pProxy }),
    )
    expect(reactivated.custodyMode).toBe('proxy_only')
  })

  it('F2 (Round 5): audits granted-policies, sync early-return, machine ETag 304, missing base policies, and proxy_only filtering', async () => {
    const w = await mkWorld('f2r5')
    const p = await w.project('bound-proj')
    const s = await w.secret(p, 'val-1')
    const ns = await w.owner.json(w.base, 'POST', w.appBody('example-org/f2r5', { projectId: p }))

    // Create a service account that member can manage
    const sa = await w.owner.json(`/api/organizations/${w.orgId}/service-accounts`, 'POST', {
      name: 'sa-f2r5',
    })
    await w.owner.json(`/api/service-accounts/${sa.id}/access-policies/people`, 'PUT', {
      userAccessPolicyRequests: [{ granteeId: w.mid, read: true, write: true }],
      groupAccessPolicyRequests: [],
    })

    // Case 2: PUT /api/service-accounts/:id/granted-policies without lease -> 403 + access_denied
    const n0 = (await auditRows(w, ns.id)).length
    const noLeaseGp = await w.callAs(
      w.member,
      `/api/service-accounts/${sa.id}/granted-policies`,
      'PUT',
      undefined,
      { projectGrantedPolicyRequests: [{ grantedId: p, read: true, write: false }] },
    )
    expect(noLeaseGp.status).toBe(403)
    expect((await auditRows(w, ns.id)).length - n0).toBe(1)

    // Case 2: with write lease -> 200 + secret_write audit
    const writeLease = await w.lease(ns.id, 'example-org/f2r5', 'write')
    const n1 = (await auditRows(w, ns.id)).length
    const withLeaseGp = await w.callAs(
      w.member,
      `/api/service-accounts/${sa.id}/granted-policies`,
      'PUT',
      writeLease.body.leaseId,
      { projectGrantedPolicyRequests: [{ grantedId: p, read: true, write: false }] },
    )
    expect(withLeaseGp.status).toBe(200)
    const afterGp = await auditRows(w, ns.id)
    expect(afterGp.length - n1).toBe(1)
    expect(afterGp[0].reason).toBe('service_account_policies_updated')

    // Case 5: Missing base policy with a valid lease audits access_denied (base_policy_missing)
    // Remove member's base policy on project p
    await w.owner.json(`/api/projects/${p}/access-policies/people`, 'PUT', {
      userAccessPolicyRequests: [],
      groupAccessPolicyRequests: [],
    })
    const readLease = await w.lease(ns.id, 'example-org/f2r5', 'read')
    const delLease = await w.lease(ns.id, 'example-org/f2r5', 'delete')
    const n5 = (await auditRows(w, ns.id)).length
    expect(
      (await w.callAs(w.member, `/api/projects/${p}`, 'GET', readLease.body.leaseId)).status,
    ).toBe(404)
    expect(
      (await w.callAs(w.member, `/api/projects/${p}/secrets`, 'GET', readLease.body.leaseId))
        .status,
    ).toBe(404)
    expect(
      (
        await w.callAs(w.member, '/api/secrets/get-by-ids', 'POST', readLease.body.leaseId, {
          ids: [s],
        })
      ).status,
    ).toBe(404)
    expect(
      (
        await w.callAs(w.member, `/api/secrets/${s}`, 'PUT', writeLease.body.leaseId, {
          key: enc('K'),
          value: enc('v2'),
        })
      ).status,
    ).toBe(404)
    await w.callAs(w.member, '/api/secrets/delete', 'POST', delLease.body.leaseId, [s])
    const afterCase5 = await auditRows(w, ns.id)
    expect(afterCase5.length - n5).toBeGreaterThanOrEqual(5)
    expect(afterCase5.slice(0, 5).every((r: any) => r.action === 'access_denied')).toBe(true)

    // Case 4b: sync with revoked lease + future lastSyncedDate skips early return (F3 mo-vnxekk),
    // returns no bound secrets, and still audits access_denied
    await w.owner.json(`${w.base}/${ns.id}/revoke`, 'POST', { reason: 'revoked' })
    const n4b = (await auditRows(w, ns.id)).length
    const futureIso = encodeURIComponent(new Date(Date.now() + 86_400_000).toISOString())
    const syncRes = await w.callAs(
      w.member,
      `/api/organizations/${w.orgId}/secrets/sync?lastSyncedDate=${futureIso}`,
      'GET',
      readLease.body.leaseId,
    )
    expect(syncRes.status).toBe(200)
    const syncBody = (await syncRes.json()) as {
      hasChanges: boolean
      secrets: { data: Array<{ id: string }> }
    }
    expect(syncBody.hasChanges).toBe(true)
    expect(syncBody.secrets.data).toEqual([])
    expect((await auditRows(w, ns.id)).length - n4b).toBeGreaterThanOrEqual(1)
  })

  it('Polish (Round 5): machine account ETag varies by namespace lease and audits revoked lease on If-None-Match', async () => {
    const w = await mkWorld('machetag')
    const p = await w.project('mach-bound')
    await w.secret(p, 'mach-val')
    const ns = await w.owner.json(
      w.base,
      'POST',
      w.appBody('example-org/machetag', { projectId: p }),
    )
    const sa = await w.owner.json(`/api/organizations/${w.orgId}/service-accounts`, 'POST', {
      name: enc('mach-ci'),
    })
    await w.owner.call(`/api/service-accounts/${sa.id}/granted-policies`, 'PUT', {
      projectGrantedPolicyRequests: [{ grantedId: p, read: true, write: false }],
    })
    const tok = await w.owner.json(`/api/service-accounts/${sa.id}/access-tokens`, 'POST', {
      name: enc('mach-tok'),
      encryptedPayload: enc('mach-payload'),
      key: enc('mach-key'),
      expireAt: null,
    })

    const { default: app } = await import('../src/index')
    const { env } = await import('cloudflare:workers')
    const { BASE, form } = await import('./helpers')
    const loginRes = await form('/identity/connect/token', {
      grant_type: 'client_credentials',
      scope: 'api.secrets',
      client_id: tok.id,
      client_secret: tok.clientSecret,
    })
    expect(loginRes.status).toBe(200)
    const machineAccessToken = ((await loginRes.json()) as { access_token: string }).access_token

    const getMachList = (leaseId: string | null, ifNoneMatch?: string) =>
      app.fetch(
        new Request(`${BASE}/api/organizations/${w.orgId}/secrets`, {
          method: 'GET',
          headers: {
            Authorization: `Bearer ${machineAccessToken}`,
            ...(leaseId ? { [NAMESPACE_LEASE_HEADER]: leaseId } : {}),
            ...(ifNoneMatch ? { 'If-None-Match': ifNoneMatch } : {}),
          },
        }),
        { ...env, ...brokerEnv },
      )

    const machLease = async (operation: string) => {
      const iat = nowSec()
      const provTok = await signBrokerProvenanceToken(
        {
          iss: DEFAULT_BROKER_ISSUER,
          aud: DEFAULT_BROKER_AUDIENCE,
          sub: sa.id,
          organizationId: w.orgId,
          principal: 'worker:example-org/machetag',
          orchestratorProject: 'example-org/machetag',
          threadChain: ['thread-mach-01'],
          grantGeneration: ns.grantGeneration,
          iat,
          exp: iat + 300,
        },
        BROKER_SECRET,
      )
      const res = await app.fetch(
        new Request(`${BASE}${w.base}/${ns.id}/leases`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${machineAccessToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ operation, provenanceToken: provTok }),
        }),
        { ...env, ...brokerEnv },
      )
      expect(res.status).toBe(201)
      return (await res.json()) as { leaseId: string }
    }

    const rNoLease = await getMachList(null)
    expect(rNoLease.status).toBe(200)
    const etagNoLease = rNoLease.headers.get('ETag')
    expect(etagNoLease).toBeTruthy()

    const l1 = await machLease('read')
    const rWithLease = await getMachList(l1.leaseId, etagNoLease ?? undefined)
    expect(rWithLease.status).toBe(200)
    const etagWithLease = rWithLease.headers.get('ETag')
    expect(etagWithLease).toBeTruthy()
    expect(etagWithLease).not.toBe(etagNoLease)

    const r304 = await getMachList(l1.leaseId, etagWithLease ?? undefined)
    expect(r304.status).toBe(304)

    const l2 = await machLease('read')
    const rLease2 = await getMachList(l2.leaseId, etagWithLease ?? undefined)
    expect(rLease2.status).toBe(200)
    const etagLease2 = rLease2.headers.get('ETag')
    expect(etagLease2).not.toBe(etagWithLease)

    await w.owner.json(`${w.base}/${ns.id}/revoke`, 'POST', { reason: 'revoked' })
    const rAfterRevoke = await getMachList(l2.leaseId, etagLease2 ?? undefined)
    expect(rAfterRevoke.status).toBe(200)
    const etagRevoked = rAfterRevoke.headers.get('ETag')
    const beforeDenied = (await auditRows(w, ns.id)).length
    const rRevoked304 = await getMachList(l2.leaseId, etagRevoked ?? undefined)
    expect(rRevoked304.status).toBe(304)
    const afterDenied = await auditRows(w, ns.id)
    expect(afterDenied.length - beforeDenied).toBeGreaterThanOrEqual(1)
    expect(afterDenied[0].action).toBe('access_denied')
  })

  it('B1 (Round 6): GitHub sync refuses proxy_only secrets even outside a bound namespace and export/import preserves proxyOnly', async () => {
    const w = await mkWorld('b1ghsync')
    const unboundProj = await w.project('unbound-proj')
    const proxyProj = await w.project('proxy-proj')
    await w.owner.json(
      w.base,
      'POST',
      w.appBody('example-org/b1ghsync', { projectId: proxyProj, custodyMode: 'proxy_only' }),
    )

    // Helper to encrypt Type 2 EncString with a 64-byte orgKey
    const orgKey = crypto.getRandomValues(new Uint8Array(64))
    const enc2 = async (plain: string) => {
      const iv = crypto.getRandomValues(new Uint8Array(16))
      const eKey = await crypto.subtle.importKey(
        'raw',
        orgKey.slice(0, 32),
        { name: 'AES-CBC' },
        false,
        ['encrypt'],
      )
      const mKey = await crypto.subtle.importKey(
        'raw',
        orgKey.slice(32, 64),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign'],
      )
      const ct = new Uint8Array(
        await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, eKey, new TextEncoder().encode(plain)),
      )
      const macIn = new Uint8Array(iv.length + ct.length)
      macIn.set(iv, 0)
      macIn.set(ct, iv.length)
      const mac = new Uint8Array(await crypto.subtle.sign('HMAC', mKey, macIn))
      const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u))
      return `2.${b64(iv)}|${b64(ct)}|${b64(mac)}`
    }

    // Scenario 1: proxyOnly: true secret in an unbound project
    const sFlaggedUnbound = await w.owner.json(`/api/organizations/${w.orgId}/secrets`, 'POST', {
      key: await enc2('FLAGGED_IN_UNBOUND'),
      value: await enc2('SECRET_P8_A'),
      projectIds: [unboundProj],
      proxyOnly: true,
    })

    // Scenario 2: secret created in a proxy_only namespace, then moved by admin to an unbound project
    const sMovedFromProxy = await w.owner.json(`/api/organizations/${w.orgId}/secrets`, 'POST', {
      key: await enc2('MOVED_FROM_PROXY_NS'),
      value: await enc2('SECRET_P8_B'),
      projectIds: [proxyProj],
    })
    expect(sMovedFromProxy.proxyOnly).toBe(true)
    const moved = await w.owner.json(`/api/secrets/${sMovedFromProxy.id}`, 'PUT', {
      key: await enc2('MOVED_FROM_PROXY_NS'),
      value: await enc2('SECRET_P8_B'),
      projectIds: [unboundProj],
    })
    expect(moved.proxyOnly).toBe(true)

    // Control: ordinary non-proxyOnly secret in the same unbound project
    const sNormal = await w.owner.json(`/api/organizations/${w.orgId}/secrets`, 'POST', {
      key: await enc2('NORMAL_SECRET'),
      value: await enc2('OK_VALUE'),
      projectIds: [unboundProj],
    })

    // Grant a machine account ordinary read access on unboundProj
    const sa = await w.owner.json(`/api/organizations/${w.orgId}/service-accounts`, 'POST', {
      name: enc('gh-sync-sa'),
    })
    await w.owner.call(`/api/service-accounts/${sa.id}/granted-policies`, 'PUT', {
      projectGrantedPolicyRequests: [{ grantedId: unboundProj, read: true, write: false }],
    })
    const tok = await w.owner.json(`/api/service-accounts/${sa.id}/access-tokens`, 'POST', {
      name: enc('gh-sync-tok'),
      encryptedPayload: enc('payload'),
      key: enc('key'),
      expireAt: null,
    })

    const { env } = await import('cloudflare:workers')
    const { createDb } = await import('../src/db')
    const { resolveMappedSmSecrets } = await import('../src/github-sync/sm-decrypt')
    const db = createDb(env.DB)
    const session = {
      serviceAccountUuid: sa.id as string,
      accessTokenUuid: tok.id as string,
      organizationUuid: w.orgId,
      orgKey,
    }
    const resolved = await resolveMappedSmSecrets(db, w.orgId, session, [
      { secretId: sFlaggedUnbound.id, targetName: 'A', kind: 'secret' },
      { secretId: sMovedFromProxy.id, targetName: 'B', kind: 'secret' },
      { secretId: sNormal.id, targetName: 'C', kind: 'secret' },
    ])
    expect(resolved[0]?.secret).toBeUndefined()
    expect(resolved[0]?.error).toBeTruthy()
    expect(resolved[1]?.secret).toBeUndefined()
    expect(resolved[1]?.error).toBeTruthy()
    expect(resolved[2]?.error).toBeUndefined()
    expect(resolved[2]?.secret?.value).toBe('OK_VALUE')

    // Non-blocking #1: export and re-import preserves proxyOnly: true
    const exported = await w.owner.json(`/api/sm/${w.orgId}/export`, 'GET')
    const expFlagged = (exported.secrets as any[]).find((s) => s.id === sFlaggedUnbound.id)
    expect(expFlagged?.proxyOnly).toBe(true)
    const importRes = await w.owner.call(`/api/sm/${w.orgId}/import`, 'POST', {
      projects: [{ id: unboundProj, name: enc('reimported') }],
      secrets: [
        {
          id: sFlaggedUnbound.id,
          key: expFlagged.key,
          value: expFlagged.value,
          note: expFlagged.note,
          projectIds: [unboundProj],
          proxyOnly: expFlagged.proxyOnly,
        },
      ],
    })
    expect(importRes.status).toBe(200)
    const listedAfterImport = await w.owner.json(`/api/organizations/${w.orgId}/secrets`, 'GET')
    const matching = (listedAfterImport.secrets as any[]).filter(
      (s) => s.key === expFlagged.key && s.id !== sFlaggedUnbound.id,
    )
    expect(matching.length).toBe(1)
    expect(matching[0].proxyOnly).toBe(true)
  })

  it('denies proxy_operation lease from another app reading or moving a proxy_only secret in an unbound project, while allowing valid shared org: proxy leases', async () => {
    const w = await mkWorld('unboundproxy')

    // 1. Create a shared org: proxy_only namespace and an app-a proxy_only namespace referencing it.
    const orgCertProj = await w.project('org-shared-p8')
    const orgNs = await w.owner.json(
      `${w.base}/org`,
      'POST',
      w.orgBody('org:example-org/apple-distribution-cert', {
        projectId: orgCertProj,
        custodyMode: 'proxy_only',
      }),
    )
    const orgSecretId = await w.secret(orgCertProj, 'ORG_SHARED_P8_VALUE', {
      key: enc('ORG_P8_KEY'),
      proxyOnly: true,
    })

    const appAProj = await w.project('app-a')
    const nsA = await w.owner.json(
      w.base,
      'POST',
      w.appBody('example-org/unbound-app-a', {
        projectId: appAProj,
        custodyMode: 'proxy_only',
        sharedReadOnlyRefs: ['org:example-org/apple-distribution-cert'],
      }),
    )
    const leaseRes = await w.lease(nsA.id, 'example-org/unbound-app-a', 'proxy_operation', {
      targetAppId: 'app:example-org/unbound-app-a',
    })
    expect(leaseRes.status).toBe(201)
    const leaseId = leaseRes.body.leaseId as string

    // 2. Create an UNBOUND project (no namespace; w.project grants w.member read+write) with a proxyOnly secret.
    const unboundProj = await w.project('unbound-flagged')
    const flaggedSecret = await w.owner.json(`/api/organizations/${w.orgId}/secrets`, 'POST', {
      key: enc('ENCRYPTED_P8_KEY'),
      value: enc('SECRET_P8_UNBOUND'),
      note: enc(''),
      projectIds: [unboundProj],
      proxyOnly: true,
    })

    // 3. Non-admin member holding app-a's proxy_operation lease MUST NOT read the unbound flagged secret.
    const getRes = await w.callAs(w.member, `/api/secrets/${flaggedSecret.id}`, 'GET', leaseId)
    expect(getRes.status).toBe(403)

    const byIdsRes = await w.callAs(w.member, '/api/secrets/get-by-ids', 'POST', leaseId, {
      ids: [flaggedSecret.id],
    })
    expect(byIdsRes.status).toBe(403)

    const listRes = await w.callAs(
      w.member,
      `/api/organizations/${w.orgId}/secrets`,
      'GET',
      leaseId,
    )
    expect(listRes.status).toBe(200)
    const listBody = (await listRes.json()) as { secrets: Array<{ id: string }> }
    expect(listBody.secrets.some((s) => s.id === flaggedSecret.id)).toBe(false)

    // 4. Finding #1: non-admin with write access on unboundProj and appAProj MUST NOT move the
    //    proxy_only secret into appAProj using a write lease and then read /versions with a
    //    proxy_operation lease.
    const writeLease = await w.lease(nsA.id, 'example-org/unbound-app-a', 'write')
    expect(writeLease.status).toBe(201)
    const writeMoveRes = await w.callAs(
      w.member,
      `/api/secrets/${flaggedSecret.id}`,
      'PUT',
      writeLease.body.leaseId as string,
      {
        key: enc('ENCRYPTED_P8_KEY'),
        value: enc('OVERWRITE_ATTEMPT'),
        note: enc(''),
        projectIds: [appAProj],
      },
    )
    expect(writeMoveRes.status).toBe(403)
    expect(await writeMoveRes.text()).toContain('proxy_only custody')
    const versionsRes = await w.callAs(
      w.member,
      `/api/secrets/${flaggedSecret.id}/versions`,
      'GET',
      leaseId,
    )
    expect(versionsRes.status).toBe(403)

    // 5. Finding #2: valid shared org: proxy_operation lease MUST still return 200.
    const sharedLeaseRes = await w.lease(
      nsA.id,
      'example-org/unbound-app-a',
      'proxy_operation',
      { targetAppId: 'app:example-org/unbound-app-a' },
      { sharedRef: 'org:example-org/apple-distribution-cert' },
    )
    expect(sharedLeaseRes.status).toBe(201)
    expect(orgNs.id).toBeTruthy()
    const sharedReadRes = await w.callAs(
      w.member,
      `/api/secrets/${orgSecretId}`,
      'GET',
      sharedLeaseRes.body.leaseId as string,
    )
    expect(sharedReadRes.status).toBe(200)

    // 6. Org admin without a lease can still read the unbound flagged secret.
    const adminRes = await w.owner.call(`/api/secrets/${flaggedSecret.id}`, 'GET')
    expect(adminRes.status).toBe(200)
  })

  // ===== Post-merge audit findings F1, F2, F3 (mo-vnxekk) =====

  it('F1: namespace mutations invalidate ETags and incremental sync (mo-vnxekk)', async () => {
    const w = await mkWorld('f1etag')
    const p = await w.project('etag-proj')
    const s = await w.secret(p, 'etag-val')

    // Prime ETags and lastSyncedDate for non-admin member before binding any namespace.
    const projRes1 = await w.callAs(w.member, `/api/organizations/${w.orgId}/projects`)
    expect(projRes1.status).toBe(200)
    const projEtag = projRes1.headers.get('etag')
    expect(projEtag).toBeTruthy()

    const secRes1 = await w.callAs(w.member, `/api/organizations/${w.orgId}/secrets`)
    expect(secRes1.status).toBe(200)
    const secEtag = secRes1.headers.get('etag')
    expect(secEtag).toBeTruthy()

    const countsRes1 = await w.callAs(w.member, `/api/organizations/${w.orgId}/sm-counts`)
    expect(countsRes1.status).toBe(200)
    const countsEtag = countsRes1.headers.get('etag')
    expect(countsEtag).toBeTruthy()

    // Confirm 304 before namespace mutation.
    expect(
      (
        await w.callAs(w.member, `/api/organizations/${w.orgId}/projects`, 'GET', null, undefined, {
          'If-None-Match': projEtag as string,
        })
      ).status,
    ).toBe(304)
    expect(
      (
        await w.callAs(w.member, `/api/organizations/${w.orgId}/secrets`, 'GET', null, undefined, {
          'If-None-Match': secEtag as string,
        })
      ).status,
    ).toBe(304)
    expect(
      (
        await w.callAs(
          w.member,
          `/api/organizations/${w.orgId}/sm-counts`,
          'GET',
          null,
          undefined,
          { 'If-None-Match': countsEtag as string },
        )
      ).status,
    ).toBe(304)

    const syncCursor = new Date(Date.now() + 1).toISOString()
    await new Promise((r) => setTimeout(r, 5))
    const syncBefore = (await (
      await w.callAs(
        w.member,
        `/api/organizations/${w.orgId}/secrets/sync?lastSyncedDate=${syncCursor}`,
      )
    ).json()) as { hasChanges: boolean }
    expect(syncBefore.hasChanges).toBe(false)

    // Bind project to an app namespace: must bump secretsRevisionDate.
    const ns = await w.owner.json(w.base, 'POST', w.appBody('example-org/f1etag', { projectId: p }))

    // All three ETags must now return 200 (not stale 304) and reflect the newly hidden project/secret.
    const projRes2 = await w.callAs(
      w.member,
      `/api/organizations/${w.orgId}/projects`,
      'GET',
      null,
      undefined,
      { 'If-None-Match': projEtag as string },
    )
    expect(projRes2.status).toBe(200)
    const projBody2 = (await projRes2.json()) as { data: Array<{ id: string }> }
    expect(projBody2.data.some((row) => row.id === p)).toBe(false)
    const projEtag2 = projRes2.headers.get('etag') as string

    const secRes2 = await w.callAs(
      w.member,
      `/api/organizations/${w.orgId}/secrets`,
      'GET',
      null,
      undefined,
      { 'If-None-Match': secEtag as string },
    )
    expect(secRes2.status).toBe(200)
    const secBody2 = (await secRes2.json()) as { secrets: Array<{ id: string }> }
    expect(secBody2.secrets.some((row) => row.id === s)).toBe(false)

    const countsRes2 = await w.callAs(
      w.member,
      `/api/organizations/${w.orgId}/sm-counts`,
      'GET',
      null,
      undefined,
      { 'If-None-Match': countsEtag as string },
    )
    expect(countsRes2.status).toBe(200)

    const syncAfter = (await (
      await w.callAs(
        w.member,
        `/api/organizations/${w.orgId}/secrets/sync?lastSyncedDate=${syncCursor}`,
      )
    ).json()) as { hasChanges: boolean; secrets: { data: Array<{ id: string }> } }
    expect(syncAfter.hasChanges).toBe(true)
    expect(syncAfter.secrets.data.some((row) => row.id === s)).toBe(false)

    // Bump-generation and revoke also invalidate the refreshed ETag.
    await w.owner.json(`${w.base}/${ns.id}/bump-generation`, 'POST', {})
    const projRes3 = await w.callAs(
      w.member,
      `/api/organizations/${w.orgId}/projects`,
      'GET',
      null,
      undefined,
      { 'If-None-Match': projEtag2 },
    )
    expect(projRes3.status).toBe(200)
    const projEtag3 = projRes3.headers.get('etag') as string

    await w.owner.json(`${w.base}/${ns.id}/revoke`, 'POST', { reason: 'audit_test' })
    const projRes4 = await w.callAs(
      w.member,
      `/api/organizations/${w.orgId}/projects`,
      'GET',
      null,
      undefined,
      { 'If-None-Match': projEtag3 },
    )
    expect(projRes4.status).toBe(200)
  })

  it('F2: 304 Not Modified still records namespace secret_read and proxy_only denial audits (mo-vnxekk)', async () => {
    const w = await mkWorld('f2notmod')
    const p = await w.project('audit-304-proj')
    await w.secret(p, 'normal-val')
    await w.secret(p, 'proxy-val', { key: enc('PROXY_ONLY_KEY'), proxyOnly: true })
    const ns = await w.owner.json(
      w.base,
      'POST',
      w.appBody('example-org/f2notmod', { projectId: p }),
    )
    const l = await w.lease(ns.id, 'example-org/f2notmod', 'read')
    const leaseId = l.body.leaseId as string

    // Org secret list: 200 -> 304 must record both secret_read and proxy_only access_denied.
    const orgList1 = await w.callAs(
      w.member,
      `/api/organizations/${w.orgId}/secrets`,
      'GET',
      leaseId,
    )
    expect(orgList1.status).toBe(200)
    const orgEtag = orgList1.headers.get('etag') as string
    expect(orgEtag).toBeTruthy()

    const n0 = (await auditRows(w, ns.id)).length
    const orgList304 = await w.callAs(
      w.member,
      `/api/organizations/${w.orgId}/secrets`,
      'GET',
      leaseId,
      undefined,
      { 'If-None-Match': orgEtag },
    )
    expect(orgList304.status).toBe(304)
    const afterOrg = await auditRows(w, ns.id)
    const addedOrg = afterOrg.slice(0, afterOrg.length - n0)
    expect(
      addedOrg.some(
        (r) =>
          r.action === 'secret_read' && r.outcome === 'allowed' && r.reason === 'secrets_listed',
      ),
    ).toBe(true)
    expect(
      addedOrg.some(
        (r) =>
          r.action === 'access_denied' &&
          r.outcome === 'denied' &&
          r.reason === 'proxy_only_operation_required',
      ),
    ).toBe(true)

    // Project secret list: 200 -> 304 must record both secret_read and proxy_only access_denied.
    const projList1 = await w.callAs(w.member, `/api/projects/${p}/secrets`, 'GET', leaseId)
    expect(projList1.status).toBe(200)
    const projEtag = projList1.headers.get('etag') as string
    expect(projEtag).toBeTruthy()

    const n1 = (await auditRows(w, ns.id)).length
    const projList304 = await w.callAs(
      w.member,
      `/api/projects/${p}/secrets`,
      'GET',
      leaseId,
      undefined,
      { 'If-None-Match': projEtag },
    )
    expect(projList304.status).toBe(304)
    const afterProj = await auditRows(w, ns.id)
    const addedProj = afterProj.slice(0, afterProj.length - n1)
    expect(
      addedProj.some(
        (r) =>
          r.action === 'secret_read' &&
          r.outcome === 'allowed' &&
          r.reason === 'project_secrets_listed',
      ),
    ).toBe(true)
    expect(
      addedProj.some(
        (r) =>
          r.action === 'access_denied' &&
          r.outcome === 'denied' &&
          r.reason === 'proxy_only_operation_required',
      ),
    ).toBe(true)
  })

  it('F3: incremental secrets/sync?lastSyncedDate= returns leased secrets when a lease header is present (mo-vnxekk)', async () => {
    const w = await mkWorld('f3sync')
    const p = await w.project('sync-lease-proj')
    const s = await w.secret(p, 'leased-val')
    const ns = await w.owner.json(w.base, 'POST', w.appBody('example-org/f3sync', { projectId: p }))

    // Future cursor strictly after current secretsRevisionDate.
    const futureCursor = new Date(Date.now() + 60_000).toISOString()

    // Without a lease header, incremental sync still takes the early return and audits access_denied.
    const n0 = (await auditRows(w, ns.id)).length
    const unleased = (await (
      await w.callAs(
        w.member,
        `/api/organizations/${w.orgId}/secrets/sync?lastSyncedDate=${futureCursor}`,
      )
    ).json()) as { hasChanges: boolean; secrets: unknown }
    expect(unleased).toEqual({ object: 'secretsSync', hasChanges: false, secrets: null })
    expect((await auditRows(w, ns.id)).length - n0).toBeGreaterThanOrEqual(1)

    // Acquire a read lease (does not bump secretsRevisionDate) and sync with the same cursor.
    const l = await w.lease(ns.id, 'example-org/f3sync', 'read')
    const leasedRes = await w.callAs(
      w.member,
      `/api/organizations/${w.orgId}/secrets/sync?lastSyncedDate=${futureCursor}`,
      'GET',
      l.body.leaseId as string,
    )
    expect(leasedRes.status).toBe(200)
    const leasedBody = (await leasedRes.json()) as {
      hasChanges: boolean
      secrets: { data: Array<{ id: string; value: string }> }
    }
    expect(leasedBody.hasChanges).toBe(true)
    expect(
      leasedBody.secrets.data.some((row) => row.id === s && row.value === enc('leased-val')),
    ).toBe(true)
  })

  it('F2 review regression: org secret list 304 audits proxy_only in unreadable bound projects and scales past 100 bound projects (mo-vnxekk)', async () => {
    const w = await mkWorld('f2scale')
    const pA = await w.project('scale-proj-a')
    const pB = await w.project('scale-proj-b')
    await w.secret(pA, 'a-val')
    await w.secret(pB, 'b-proxy-val', { key: enc('UNREADABLE_PROXY_KEY'), proxyOnly: true })
    const nsA = await w.owner.json(
      w.base,
      'POST',
      w.appBody('example-org/f2scale-a', { projectId: pA }),
    )
    const nsB = await w.owner.json(
      w.base,
      'POST',
      w.appBody('example-org/f2scale-b', { projectId: pB }),
    )

    // Member holds a read lease on nsA only; nsB is unreadable and contains a proxy_only secret.
    const lA = await w.lease(nsA.id, 'example-org/f2scale-a', 'read')
    const leaseA = lA.body.leaseId as string
    const list1 = await w.callAs(w.member, `/api/organizations/${w.orgId}/secrets`, 'GET', leaseA)
    expect(list1.status).toBe(200)
    const memberEtag = list1.headers.get('etag') as string
    expect(memberEtag).toBeTruthy()

    const nB0 = (await auditRows(w, nsB.id)).length
    const list304 = await w.callAs(
      w.member,
      `/api/organizations/${w.orgId}/secrets`,
      'GET',
      leaseA,
      undefined,
      { 'If-None-Match': memberEtag },
    )
    expect(list304.status).toBe(304)
    const afterB = await auditRows(w, nsB.id)
    const addedB = afterB.slice(0, afterB.length - nB0)
    expect(
      addedB.some(
        (r) =>
          r.action === 'access_denied' &&
          r.outcome === 'denied' &&
          r.reason === 'lease_namespace_mismatch',
      ),
    ).toBe(true)
    expect(
      addedB.some(
        (r) =>
          r.action === 'access_denied' &&
          r.outcome === 'denied' &&
          r.reason === 'proxy_only_operation_required',
      ),
    ).toBe(true)

    // Seed 103 more bound projects directly in D1 (105 total > D1's 100-parameter limit).
    const { env } = await import('cloudflare:workers')
    const { createDb } = await import('../src/db')
    const schema = await import('../src/db/schema')
    const db = createDb(env.DB)
    const now = Date.now()
    const extraProjects: Array<typeof schema.smProjects.$inferInsert> = []
    const extraNamespaces: Array<typeof schema.smProjectNamespaces.$inferInsert> = []
    for (let i = 0; i < 103; i++) {
      const pUuid = crypto.randomUUID()
      extraProjects.push({
        uuid: pUuid,
        organizationUuid: w.orgId,
        name: enc(`extra-bound-${i}`),
        createdAt: now,
        updatedAt: now,
      })
      extraNamespaces.push({
        uuid: crypto.randomUUID(),
        organizationUuid: w.orgId,
        projectUuid: pUuid,
        namespace: `app:example-org/f2scale-extra-${i}`,
        kind: 'app',
        repository: `example-org/f2scale-extra-${i}`,
        accessPolicy: 'bootstrap_once_standing_project_access',
        orchestratorProject: `example-org/f2scale-extra-${i}`,
        inheritToDelegatedWorkers: true,
        maxDelegationDepth: 2,
        grantGeneration: 1,
        bootstrapApprovalId: `moq-scale-${i}`,
        status: 'active',
        custodyMode: 'short_lived_lease',
        createdAt: now,
        updatedAt: now,
      })
    }
    for (let i = 0; i < extraProjects.length; i += 5) {
      await db.insert(schema.smProjects).values(extraProjects.slice(i, i + 5))
    }
    for (let i = 0; i < extraNamespaces.length; i += 5) {
      await db.insert(schema.smProjectNamespaces).values(extraNamespaces.slice(i, i + 5))
    }

    // Owner mints a valid read lease for nsA and has read access to all 105 bound projects; 304 must not 500.
    const ownerIat = nowSec()
    const ownerProv = await signBrokerProvenanceToken(
      {
        iss: DEFAULT_BROKER_ISSUER,
        aud: DEFAULT_BROKER_AUDIENCE,
        sub: w.owner.uuid,
        organizationId: w.orgId,
        principal: 'orchestrator:example-org/f2scale-a',
        orchestratorProject: 'example-org/f2scale-a',
        threadChain: ['thread-orch-scale'],
        grantGeneration: 1,
        iat: ownerIat,
        exp: ownerIat + 300,
      },
      BROKER_SECRET,
    )
    const ownerLeaseRes = await w.owner.call(`${w.base}/${nsA.id}/leases`, 'POST', {
      operation: 'read',
      provenanceToken: ownerProv,
    })
    expect(ownerLeaseRes.status).toBe(201)
    const ownerLeaseId = ((await ownerLeaseRes.json()) as { leaseId: string }).leaseId

    const ownerRes1 = await w.callAs(
      w.owner,
      `/api/organizations/${w.orgId}/secrets`,
      'GET',
      ownerLeaseId,
    )
    expect(ownerRes1.status).toBe(200)
    const ownerEtag = ownerRes1.headers.get('etag') as string
    expect(ownerEtag).toBeTruthy()

    const nA0 = (await auditRows(w, nsA.id)).length
    const ownerRes304 = await w.callAs(
      w.owner,
      `/api/organizations/${w.orgId}/secrets`,
      'GET',
      ownerLeaseId,
      undefined,
      { 'If-None-Match': ownerEtag },
    )
    expect(ownerRes304.status).toBe(304)
    const afterA = await auditRows(w, nsA.id)
    const addedA = afterA.slice(0, afterA.length - nA0)
    expect(
      addedA.some(
        (r) =>
          r.action === 'secret_read' && r.outcome === 'allowed' && r.reason === 'secrets_listed',
      ),
    ).toBe(true)
  })
})
