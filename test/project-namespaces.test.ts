// Project-scoped secret namespaces, standing orchestrator/worker RBAC, shared read-only org cert
// bindings, instant revocation, and audit logging (mo-955iys).
import { beforeAll, describe, expect, it } from 'vitest'
import {
  evaluateNamespaceAccess,
  PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION,
} from '../src/sm/project-namespace'
import { type Actor, actor, addMember, createOrg } from './org-helpers'

const enc = (label: string) =>
  `2.${btoa(`${label}-iv`)}|${btoa(`${label}-ct`)}|${btoa(`${label}-mac`)}`

const REPO = 'example-org/example-app'
const OTHER_REPO = 'example-org/other-app'
const NS = `app:${REPO}`
const DIST_CERT_REF = 'org:example-org/apple-distribution-cert'
const DEV_ID_REF = 'org:example-org/apple-developer-id-cert'
const UNBOUND_REF = 'org:example-org/unbound-cert'

let owner: Actor
let member: Actor
let outsider: Actor
let orgId: string
let projectId: string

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

const provenance = (overrides: Record<string, unknown> = {}) => ({
  principal: 'orchestrator:example-app',
  orchestratorProject: REPO,
  threadId: 'thread-orch-001',
  parentThreadId: null,
  delegationDepth: 0,
  expiresAt: Date.now() + 300_000,
  grantGeneration: 1,
  ...overrides,
})

beforeAll(async () => {
  owner = await actor('ns-owner@example.com')
  member = await actor('ns-member@example.com')
  outsider = await actor('ns-outsider@example.com')
  orgId = (await createOrg(owner, 'Namespace Test Org')).id
  const memberUser = await addMember(owner, orgId, member)
  await owner.json(`/api/organizations/${orgId}/users/enable-secrets-manager`, 'PUT', {
    ids: [memberUser],
  })
  projectId = (
    await owner.json(`/api/organizations/${orgId}/projects`, 'POST', { name: enc('example-app') })
  ).id
})

describe('evaluateNamespaceAccess unit rules', () => {
  const ns = {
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

  it('allows matching orchestrator and delegated worker up to maxDelegationDepth', () => {
    const orch = evaluateNamespaceAccess(
      ns,
      [DIST_CERT_REF],
      {
        principal: 'orch-1',
        orchestratorProject: REPO,
        threadId: 't-root',
        delegationDepth: 0,
        expiresAt: now + 60_000,
        grantGeneration: 3,
      },
      'write',
      null,
      now,
    )
    expect(orch).toEqual({
      allowed: true,
      status: 200,
      reason: 'allowed',
      targetNamespace: NS,
      accessMode: 'read_write',
    })

    const worker = evaluateNamespaceAccess(
      ns,
      [DIST_CERT_REF],
      {
        principal: 'worker-2',
        orchestratorProject: REPO,
        threadId: 't-child-2',
        parentThreadId: 't-child-1',
        delegationDepth: 2,
        expiresAt: now + 60_000,
        grantGeneration: 3,
      },
      'sign',
      DIST_CERT_REF,
      now,
    )
    expect(worker).toEqual({
      allowed: true,
      status: 200,
      reason: 'allowed',
      targetNamespace: DIST_CERT_REF,
      accessMode: 'read_only',
    })
  })

  it('fails closed with 403 on missing, expired, mismatched, deep, stale, or revoked access', () => {
    expect(evaluateNamespaceAccess(ns, [], null, 'read', null, now).status).toBe(403)
    expect(
      evaluateNamespaceAccess(
        ns,
        [],
        {
          principal: 'orch-1',
          orchestratorProject: REPO,
          threadId: 't-root',
          delegationDepth: 0,
          expiresAt: now - 1,
        },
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
          principal: 'other-orch',
          orchestratorProject: OTHER_REPO,
          threadId: 't-other',
          delegationDepth: 0,
          expiresAt: now + 60_000,
        },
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
          principal: 'worker-3',
          orchestratorProject: REPO,
          threadId: 't-child-3',
          parentThreadId: 't-child-2',
          delegationDepth: 3,
          expiresAt: now + 60_000,
        },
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
          principal: 'worker-no-parent',
          orchestratorProject: REPO,
          threadId: 't-child-1',
          delegationDepth: 1,
          expiresAt: now + 60_000,
        },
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
          principal: 'stale-orch',
          orchestratorProject: REPO,
          threadId: 't-root',
          delegationDepth: 0,
          expiresAt: now + 60_000,
          grantGeneration: 2,
        },
        'read',
        null,
        now,
      ).status,
    ).toBe(403)
    expect(
      evaluateNamespaceAccess(
        { ...ns, status: 'revoked' },
        [],
        {
          principal: 'orch-1',
          orchestratorProject: REPO,
          threadId: 't-root',
          delegationDepth: 0,
          expiresAt: now + 60_000,
          grantGeneration: 3,
        },
        'read',
        null,
        now,
      ).status,
    ).toBe(403)
  })

  it('denies all mutating operations on shared org signing namespaces with 403', () => {
    for (const op of ['write', 'update', 'delete', 'rotate'] as const) {
      const res = evaluateNamespaceAccess(
        ns,
        [DIST_CERT_REF],
        {
          principal: 'orch-1',
          orchestratorProject: REPO,
          threadId: 't-root',
          delegationDepth: 0,
          expiresAt: now + 60_000,
        },
        op,
        DIST_CERT_REF,
        now,
      )
      expect(res.allowed).toBe(false)
      expect(res.status).toBe(403)
    }
  })
})

describe('project-namespaces API integration', () => {
  it('creates a bootstrap grant, rejects mismatched namespaces and duplicates', async () => {
    const base = `/api/organizations/${orgId}/project-namespaces`

    const mismatch = await owner.call(
      base,
      'POST',
      bootstrapPayload({ namespace: `app:${OTHER_REPO}` }),
    )
    expect(mismatch.status).toBe(400)

    const nonAdmin = await member.call(base, 'POST', bootstrapPayload())
    expect(nonAdmin.status).toBe(403)

    const outsiderRes = await outsider.call(base, 'POST', bootstrapPayload())
    expect(outsiderRes.status).toBe(404)

    const createdRes = await owner.call(base, 'POST', bootstrapPayload())
    expect(createdRes.status).toBe(201)
    const created = (await createdRes.json()) as any
    expect(created).toMatchObject({
      schemaVersion: PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION,
      namespace: NS,
      repository: REPO,
      accessPolicy: 'bootstrap_once_standing_project_access',
      allowedPrincipals: {
        orchestratorProject: REPO,
        inheritToDelegatedWorkers: true,
        maxDelegationDepth: 2,
      },
      sharedReadOnlyRefs: [DEV_ID_REF, DIST_CERT_REF],
      grantGeneration: 1,
      bootstrapApprovalId: 'moq-bootstrap-0001',
      status: 'active',
    })

    const dup = await owner.call(base, 'POST', bootstrapPayload())
    expect(dup.status).toBe(409)

    const listed = await owner.json(base)
    expect(listed.data.some((row: any) => row.id === created.id)).toBe(true)
  })

  it('allows orchestrator and delegated worker leases, blocks cross-project and org cert writes', async () => {
    const base = `/api/organizations/${orgId}/project-namespaces`
    const repo = 'example-org/release-app'
    const ns = `app:${repo}`
    const createdRes = await owner.call(
      base,
      'POST',
      bootstrapPayload({
        namespace: ns,
        repository: repo,
        allowedPrincipals: {
          orchestratorProject: repo,
          inheritToDelegatedWorkers: true,
          maxDelegationDepth: 2,
        },
      }),
    )
    expect(createdRes.status).toBe(201)
    const created = (await createdRes.json()) as { id: string }

    // Orchestrator standing lease
    const orchRes = await member.call(`${base}/${created.id}/leases`, 'POST', {
      operation: 'read',
      provenance: provenance({
        principal: 'orchestrator:release-app',
        orchestratorProject: repo,
        threadId: 'thread-orch-10',
        delegationDepth: 0,
      }),
    })
    expect(orchRes.status).toBe(201)
    const orchLease = (await orchRes.json()) as any
    expect(orchLease).toMatchObject({
      object: 'namespaceLease',
      namespace: ns,
      targetNamespace: ns,
      repository: repo,
      accessMode: 'read_write',
      principal: 'orchestrator:release-app',
      thread_id: 'thread-orch-10',
      grant_generation: 1,
    })

    // Delegated child worker lease (depth 1) on shared org cert (read/sign)
    const workerRes = await member.call(`${base}/${created.id}/leases`, 'POST', {
      operation: 'sign',
      sharedRef: DIST_CERT_REF,
      provenance: provenance({
        principal: 'worker:ios-build',
        orchestratorProject: repo,
        threadId: 'thread-worker-11',
        parentThreadId: 'thread-orch-10',
        delegationDepth: 1,
      }),
    })
    expect(workerRes.status).toBe(201)
    const workerLease = (await workerRes.json()) as any
    expect(workerLease).toMatchObject({
      namespace: ns,
      targetNamespace: DIST_CERT_REF,
      sharedRef: DIST_CERT_REF,
      accessMode: 'read_only',
      parent_thread_id: 'thread-orch-10',
      delegation_depth: 1,
    })

    // Unbound shared ref -> 403
    const unboundRes = await member.call(`${base}/${created.id}/leases`, 'POST', {
      operation: 'read',
      sharedRef: UNBOUND_REF,
      provenance: provenance({ orchestratorProject: repo }),
    })
    expect(unboundRes.status).toBe(403)

    // Mutating operations on shared read-only org cert -> 403
    for (const op of ['write', 'update', 'delete', 'rotate'] as const) {
      const writeCertRes = await member.call(`${base}/${created.id}/leases`, 'POST', {
        operation: op,
        sharedRef: DIST_CERT_REF,
        provenance: provenance({ orchestratorProject: repo }),
      })
      expect(writeCertRes.status).toBe(403)
    }

    // Cross-project caller -> 403
    const crossRes = await member.call(`${base}/${created.id}/leases`, 'POST', {
      operation: 'read',
      provenance: provenance({
        principal: 'orchestrator:other-app',
        orchestratorProject: OTHER_REPO,
        threadId: 'thread-other-99',
      }),
    })
    expect(crossRes.status).toBe(403)

    // Missing provenance -> 403
    const missingRes = await member.call(`${base}/${created.id}/leases`, 'POST', {
      operation: 'read',
    })
    expect(missingRes.status).toBe(403)

    // Expired provenance -> 403
    const expiredRes = await member.call(`${base}/${created.id}/leases`, 'POST', {
      operation: 'read',
      provenance: provenance({
        orchestratorProject: repo,
        expiresAt: Date.now() - 1_000,
      }),
    })
    expect(expiredRes.status).toBe(403)

    // Delegation depth exceeded -> 403
    const tooDeepRes = await member.call(`${base}/${created.id}/leases`, 'POST', {
      operation: 'read',
      provenance: provenance({
        principal: 'worker:too-deep',
        orchestratorProject: repo,
        threadId: 'thread-worker-deep',
        parentThreadId: 'thread-worker-11',
        delegationDepth: 3,
      }),
    })
    expect(tooDeepRes.status).toBe(403)

    // Audit log contains structured lease entries and zero secret values
    const audit = await owner.json(`${base}/${created.id}/audit`)
    const issued = audit.data.filter((e: any) => e.action === 'lease_issued')
    expect(issued).toHaveLength(2)
    for (const entry of issued) {
      expect(entry.namespace).toBe(ns)
      expect(entry.repository).toBe(repo)
      expect(entry.principal).toBeTruthy()
      expect(entry.thread_id).toBeTruthy()
      expect(entry.grant_generation).toBe(1)
      expect(Date.parse(entry.timestamp)).toBeGreaterThan(0)
      expect(entry).not.toHaveProperty('value')
      expect(entry).not.toHaveProperty('secret')
    }
    const denied = audit.data.filter((e: any) => e.action === 'access_denied')
    expect(denied.length).toBeGreaterThanOrEqual(8)
  })

  it('immediately invalidates stale grants on generation bump and revocation', async () => {
    const base = `/api/organizations/${orgId}/project-namespaces`
    const repo = 'example-org/revoke-app'
    const createdRes = await owner.call(
      base,
      'POST',
      bootstrapPayload({
        namespace: `app:${repo}`,
        repository: repo,
        allowedPrincipals: {
          orchestratorProject: repo,
          inheritToDelegatedWorkers: true,
          maxDelegationDepth: 2,
        },
      }),
    )
    const created = (await createdRes.json()) as { id: string }

    // Generation bump increments grantGeneration from 1 -> 2
    const bumped = await owner.json(`${base}/${created.id}/bump-generation`, 'POST')
    expect(bumped.grantGeneration).toBe(2)

    // Stale generation 1 provenance fails closed with 403
    const staleRes = await member.call(`${base}/${created.id}/leases`, 'POST', {
      operation: 'read',
      provenance: provenance({ orchestratorProject: repo, grantGeneration: 1 }),
    })
    expect(staleRes.status).toBe(403)

    // Fresh generation 2 provenance succeeds
    const freshRes = await member.call(`${base}/${created.id}/leases`, 'POST', {
      operation: 'read',
      provenance: provenance({ orchestratorProject: repo, grantGeneration: 2 }),
    })
    expect(freshRes.status).toBe(201)

    // Revoke grant -> increments generation to 3 and blocks all leases immediately
    const revoked = await owner.json(`${base}/${created.id}/revoke`, 'POST', {
      reason: 'Owner revoked standing access',
    })
    expect(revoked.status).toBe('revoked')
    expect(revoked.grantGeneration).toBe(3)
    expect(revoked.revocationReason).toBe('Owner revoked standing access')

    const afterRevoke = await member.call(`${base}/${created.id}/leases`, 'POST', {
      operation: 'read',
      provenance: provenance({ orchestratorProject: repo, grantGeneration: 3 }),
    })
    expect(afterRevoke.status).toBe(403)
  })
})
