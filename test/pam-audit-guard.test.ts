import { env } from 'cloudflare:workers'
import { eq } from 'drizzle-orm'
import { expect, it } from 'vitest'
import { createDb, schema } from '../src/db'
import { LeaseStatus, RequestStatus, Verdict } from '../src/pam/constants'
import { dbWithRace, withEnv } from './helpers'
import { actor, addMember, createOrg, loginCipher } from './org-helpers'

async function auditCount(orgId: string, kind: string): Promise<number> {
  const row = await env.DB.prepare(
    'SELECT COUNT(*) AS n FROM pam_audit WHERE organization_uuid = ?1 AND kind = ?2',
  )
    .bind(orgId, kind)
    .first<{ n: number }>()
  return row?.n ?? 0
}

it('writes no PAM audit rows when guarded lease revoke, request revoke, extension or activate races and changes 0 rows', async () => {
  const suffix = crypto.randomUUID().slice(0, 8)
  const owner = await actor(`pam-f35-owner-${suffix}@example.com`)
  const member = await actor(`pam-f35-member-${suffix}@example.com`)
  const org = await createOrg(owner, 'PAM Audit Guard Org')
  const memberId = await addMember(owner, org.id, member, { type: 2 })
  expect(
    (
      await owner.call(`/api/organizations/${org.id}/users/enable-pam`, 'PUT', {
        ids: [memberId],
      })
    ).status,
  ).toBe(200)
  const col = await owner.json(`/api/organizations/${org.id}/collections`, 'POST', {
    name: '2.guarded',
    users: [{ id: memberId, readOnly: true, hidePasswords: false, manage: false }],
    groups: [],
  })
  const cipher = await owner.json('/api/ciphers/create', 'POST', {
    cipher: loginCipher('2.secret', { organizationId: org.id }),
    collectionIds: [col.id],
  })

  // 1) Human-approval rule for testing request revoke and activation races
  const humanRuleRes = await owner.call(`/api/organizations/${org.id}/access-rules`, 'POST', {
    name: 'Human Rule',
    enabled: true,
    conditions: { approvalMode: 'Human' },
    singleActiveLease: false,
    defaultLeaseDurationSeconds: 1800,
    maxLeaseDurationSeconds: 7200,
    allowsExtensions: true,
    maxExtensionDurationSeconds: 1800,
    collections: [col.id],
  })
  expect(humanRuleRes.status).toBe(200)
  const humanRule = (await humanRuleRes.json()) as { id: string }

  // 1a) Request revoke race (src/routes/pam-leases.ts:815)
  const req1Res = await member.json(`/api/leases/ciphers/${cipher.id}`, 'POST', {
    durationSeconds: 1800,
    reason: 'need access',
  })
  const req1 = req1Res.request
  expect(req1.id).toBeTruthy()
  const cancelBefore = await auditCount(org.id, 'access_request_cancelled')
  const raceDb1 = dbWithRace(env.DB, /update "pam_access_requests"/i, async () => {
    await createDb(env.DB)
      .update(schema.pamAccessRequests)
      .set({ status: RequestStatus.Cancelled, resolvedAt: Date.now() })
      .where(eq(schema.pamAccessRequests.uuid, req1.id))
  })
  const revokeReqRes = await withEnv({ DB: raceDb1 }, `/api/access-requests/${req1.id}/revoke`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${member.token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ reason: 'withdrawn' }),
  })
  expect(revokeReqRes.status).toBe(409)
  expect(await auditCount(org.id, 'access_request_cancelled')).toBe(cancelBefore)

  // 1b) Request activate race (src/routes/pam-leases.ts:714)
  const req2Res = await member.json(`/api/leases/ciphers/${cipher.id}`, 'POST', {
    durationSeconds: 1800,
    reason: 'activate race',
  })
  const req2 = req2Res.request
  expect(
    (
      await owner.call(`/api/access-requests/${req2.id}/decision`, 'POST', {
        verdict: Verdict.Approve,
      })
    ).status,
  ).toBe(200)
  const actBefore = await auditCount(org.id, 'lease_activated')
  const raceDb2 = dbWithRace(env.DB, /insert into "pam_leases"/i, async () => {
    await createDb(env.DB)
      .update(schema.pamAccessRequests)
      .set({ status: RequestStatus.Cancelled, resolvedAt: Date.now() })
      .where(eq(schema.pamAccessRequests.uuid, req2.id))
  })
  const actRes = await withEnv({ DB: raceDb2 }, `/api/access-requests/${req2.id}/activate`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${member.token}` },
  })
  expect(actRes.status).toBe(409)
  expect(await auditCount(org.id, 'lease_activated')).toBe(actBefore)

  // Switch rule to Automatic to test extension race and lease revoke race
  expect(
    (
      await owner.call(`/api/organizations/${org.id}/access-rules/${humanRule.id}`, 'PUT', {
        name: 'Auto Rule',
        enabled: true,
        conditions: { approvalMode: 'Automatic' },
        singleActiveLease: false,
        defaultLeaseDurationSeconds: 1800,
        maxLeaseDurationSeconds: 7200,
        allowsExtensions: true,
        maxExtensionDurationSeconds: 1800,
        collections: [col.id],
      })
    ).status,
  ).toBe(200)

  const req3Res = await member.json(`/api/leases/ciphers/${cipher.id}`, 'POST', {
    durationSeconds: 1800,
    reason: 'auto lease',
  })
  const leaseId = req3Res.request.producedLeaseId as string
  expect(leaseId).toBeTruthy()

  // 2) Extension race (src/routes/pam-leases.ts:931)
  const extBefore = await auditCount(org.id, 'lease_extension_requested')
  const raceDb3 = dbWithRace(env.DB, /update "pam_leases"/i, async () => {
    await createDb(env.DB)
      .update(schema.pamLeases)
      .set({ status: LeaseStatus.Revoked, revokedAt: Date.now() })
      .where(eq(schema.pamLeases.uuid, leaseId))
  })
  const extRes = await withEnv({ DB: raceDb3 }, `/api/leases/${leaseId}/extend`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${member.token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ durationSeconds: 600, reason: 'more time' }),
  })
  expect(extRes.status).toBe(409)
  expect(await auditCount(org.id, 'lease_extension_requested')).toBe(extBefore)

  // 3) Lease revoke race (src/routes/pam-leases.ts:763)
  // Re-activate lease status for the revoke race test
  await createDb(env.DB)
    .update(schema.pamLeases)
    .set({ status: LeaseStatus.Active, revokedAt: null })
    .where(eq(schema.pamLeases.uuid, leaseId))
  const leaseCancelBefore = await auditCount(org.id, 'lease_cancelled')
  const raceDb4 = dbWithRace(env.DB, /update "pam_leases"/i, async () => {
    await createDb(env.DB)
      .update(schema.pamLeases)
      .set({ status: LeaseStatus.Revoked, revokedAt: Date.now() })
      .where(eq(schema.pamLeases.uuid, leaseId))
  })
  const revokeLeaseRes = await withEnv({ DB: raceDb4 }, `/api/leases/${leaseId}/revoke`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${member.token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ reason: 'done' }),
  })
  expect(revokeLeaseRes.status).toBe(409)
  expect(await auditCount(org.id, 'lease_cancelled')).toBe(leaseCancelBefore)
})
