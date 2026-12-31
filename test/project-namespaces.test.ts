// Project-scoped secret namespaces, signed broker provenance, real-time lease enforcement,
// shared read-only org cert bindings, instant revocation, and audit logging (mo-955iys).
import { beforeAll, describe, expect, it } from 'vitest'
import {
  type BrokerProvenanceClaims,
  DEFAULT_BROKER_AUDIENCE,
  DEFAULT_BROKER_ISSUER,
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
