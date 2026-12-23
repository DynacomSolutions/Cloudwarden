import { env } from 'cloudflare:workers'
import { and, eq } from 'drizzle-orm'
import { describe, expect, it } from 'vitest'
import { createDb, schema } from '../src/db'
import { acceptFederatedInvite } from '../src/federation/hosting'
import { STAND_IN_HASH_PREFIX } from '../src/federation/standin'
import { EventType, PolicyType, Role, Status } from '../src/orgs/constants'
import { bearer, orgApiKey, orgToken, raw } from './org-api-helpers'
import {
  type Actor,
  actor,
  addMember,
  createOrg,
  linkParams,
  loginCipher,
  mailbox,
} from './org-helpers'
import { callback, configureOidc, startIdp, startSso } from './sso-helpers'

const uid = (p: string) => `${p}-${crypto.randomUUID().slice(0, 8)}`

async function setPolicy(owner: Actor, orgId: string, type: number, enabled: boolean) {
  const res = await owner.call(`/api/organizations/${orgId}/policies/${type}`, 'PUT', {
    enabled,
    data: null,
  })
  expect(res.status, `set policy ${type}=${enabled}`).toBe(200)
}

async function enableTotp(userUuid: string) {
  const db = createDb(env.DB)
  await db.insert(schema.twofactor).values({
    uuid: crypto.randomUUID(),
    userUuid,
    atype: 0,
    enabled: true,
    data: 'JBSWY3DPEHPK3PXP',
    lastUsed: 0,
  })
}

async function setupPublicApi(owner: Actor, orgId: string) {
  const key = await orgApiKey(owner, orgId)
  const tok = await orgToken(orgId, key)
  expect(tok.status).toBe(200)
  const token = tok.body.access_token as string
  return async (path: string, method = 'GET', body?: unknown) => {
    const res = await raw(`/public${path}`, { method, headers: bearer(token), body })
    const text = await res.text()
    return { status: res.status, body: text ? JSON.parse(text) : null }
  }
}

async function setupScim(owner: Actor, orgId: string) {
  const scimKey = await orgApiKey(owner, orgId, 2)
  const cfg = await owner.call(`/api/organizations/${orgId}/scim-config`, 'PUT', {
    enabled: true,
    provider: 1,
  })
  expect(cfg.status).toBe(200)
  return async (path: string, method = 'GET', body?: unknown) => {
    const res = await raw(`/scim/v2/${orgId}${path}`, {
      method,
      headers: {
        ...bearer(scimKey),
        ...(body === undefined ? {} : { 'Content-Type': 'application/scim+json' }),
      },
      body,
    })
    const text = await res.text()
    return { status: res.status, body: text ? JSON.parse(text) : null }
  }
}

async function inviteMember(
  owner: Actor,
  orgId: string,
  email: string,
  mb: ReturnType<typeof mailbox>,
  type: number = Role.User,
) {
  const before = mb.sent.length
  const inv = await owner.call(`/api/organizations/${orgId}/users/invite`, 'POST', {
    emails: [email],
    type,
    accessAll: false,
    collections: [],
    groups: [],
  })
  expect(inv.status).toBe(200)
  const inviteMail = mb.sent.slice(before).find((m) => m.to === email)
  const params = linkParams(inviteMail)
  return {
    id: params.get('organizationUserId') as string,
    token: params.get('token') as string,
  }
}

describe('Audit Wave 2 regressions', () => {
  describe('F-04: Single organisation policy enforcement', () => {
    it('blocks accepting a normal invitation in both directions', async () => {
      const mb = mailbox()
      const ownerA = await actor(`${uid('f04-oa')}@example.com`, mb)
      const ownerB = await actor(`${uid('f04-ob')}@example.com`, mb)
      const memberA = await actor(`${uid('f04-ma')}@example.com`, mb)
      const memberB = await actor(`${uid('f04-mb')}@example.com`, mb)

      const orgA = await createOrg(ownerA, 'SingleA')
      const orgB = await createOrg(ownerB, 'OtherB')
      await setPolicy(ownerA, orgA.id, PolicyType.SingleOrg, true)

      // Direction 1: member of A (SingleOrg) tries to accept invite to B.
      await addMember(ownerA, orgA.id, memberA, { type: Role.User }, mb)
      const invB = await inviteMember(ownerB, orgB.id, memberA.email, mb)
      const accB = await memberA.call(
        `/api/organizations/${orgB.id}/users/${invB.id}/accept`,
        'POST',
        {
          token: invB.token,
        },
      )
      expect(accB.status).toBe(400)

      // Direction 2: member of B tries to accept invite to A (SingleOrg).
      await addMember(ownerB, orgB.id, memberB, { type: Role.User }, mb)
      const invA = await inviteMember(ownerA, orgA.id, memberB.email, mb)
      const accA = await memberB.call(
        `/api/organizations/${orgA.id}/users/${invA.id}/accept`,
        'POST',
        {
          token: invA.token,
        },
      )
      expect(accA.status).toBe(400)
    })

    it('blocks confirm when SingleOrg policy is violated after accept', async () => {
      const mb = mailbox()
      const ownerA = await actor(`${uid('f04c-oa')}@example.com`, mb)
      const ownerB = await actor(`${uid('f04c-ob')}@example.com`, mb)
      const user = await actor(`${uid('f04c-u')}@example.com`, mb)

      const orgA = await createOrg(ownerA, 'ConfA')
      const orgB = await createOrg(ownerB, 'ConfB')

      // User accepts invite to B before SingleOrg is turned on in A.
      const invB = await inviteMember(ownerB, orgB.id, user.email, mb)
      expect(
        (
          await user.call(`/api/organizations/${orgB.id}/users/${invB.id}/accept`, 'POST', {
            token: invB.token,
          })
        ).status,
      ).toBe(200)

      // User joins A, then A turns on SingleOrg.
      const invA = await inviteMember(ownerA, orgA.id, user.email, mb)
      expect(
        (
          await user.call(`/api/organizations/${orgA.id}/users/${invA.id}/accept`, 'POST', {
            token: invA.token,
          })
        ).status,
      ).toBe(200)
      expect(
        (
          await ownerA.call(`/api/organizations/${orgA.id}/users/${invA.id}/confirm`, 'POST', {
            key: '4.keyA',
          })
        ).status,
      ).toBe(200)
      await setPolicy(ownerA, orgA.id, PolicyType.SingleOrg, true)

      const confB = await ownerB.call(
        `/api/organizations/${orgB.id}/users/${invB.id}/confirm`,
        'POST',
        { key: '4.memberKey' },
      )
      expect(confB.status).toBe(400)
    })

    it('blocks restore via web, Public API, and SCIM when SingleOrg policy forbids it', async () => {
      const mb = mailbox()
      const ownerA = await actor(`${uid('f04r-oa')}@example.com`, mb)
      const ownerB = await actor(`${uid('f04r-ob')}@example.com`, mb)
      const user = await actor(`${uid('f04r-u')}@example.com`, mb)

      const orgA = await createOrg(ownerA, 'RestA')
      const orgB = await createOrg(ownerB, 'RestB')
      const memberB = await addMember(ownerB, orgB.id, user, { type: Role.User }, mb)
      expect(
        (await ownerB.call(`/api/organizations/${orgB.id}/users/${memberB}/revoke`, 'PUT')).status,
      ).toBe(200)

      // While revoked from B, user joins A which enforces SingleOrg.
      await setPolicy(ownerA, orgA.id, PolicyType.SingleOrg, true)
      await addMember(ownerA, orgA.id, user, { type: Role.User }, mb)

      // Web restore must fail.
      const webRes = await ownerB.call(
        `/api/organizations/${orgB.id}/users/${memberB}/restore`,
        'PUT',
      )
      expect(webRes.status).toBe(400)

      // Public API restore must fail.
      const pub = await setupPublicApi(ownerB, orgB.id)
      const pubRes = await pub(`/members/${memberB}/restore`, 'POST')
      expect(pubRes.status).toBe(400)

      // SCIM restore must fail.
      const scim = await setupScim(ownerB, orgB.id)
      const scimRes = await scim(`/Users/${memberB}`, 'PATCH', {
        schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
        Operations: [{ op: 'replace', path: 'active', value: true }],
      })
      expect(scimRes.status).toBe(400)
    })

    it('blocks accept-init for a non-admin member of a SingleOrg organisation', async () => {
      const mb = mailbox()
      const ownerA = await actor(`${uid('f04i-oa')}@example.com`, mb)
      const creatorB = await actor(`${uid('f04i-cb')}@example.com`, mb)
      const user = await actor(`${uid('f04i-u')}@example.com`, mb)

      const orgA = await createOrg(ownerA, 'InitA')
      await setPolicy(ownerA, orgA.id, PolicyType.SingleOrg, true)
      await addMember(ownerA, orgA.id, user, { type: Role.User }, mb)

      // Create an uninitialized organisation B (no keys) and invite user as owner.
      const db = createDb(env.DB)
      const orgB = await createOrg(creatorB, 'InitB')
      await db
        .update(schema.organizations)
        .set({ publicKey: null, privateKey: null })
        .where(eq(schema.organizations.uuid, orgB.id))

      const inv = await inviteMember(creatorB, orgB.id, user.email, mb, Role.Owner)
      const initRes = await user.call(
        `/api/organizations/${orgB.id}/users/${inv.id}/accept-init`,
        'POST',
        {
          token: inv.token,
          key: '4.ownerKey',
          keys: { publicKey: 'newPub', encryptedPrivateKey: '2.newPriv' },
          collectionName: '2.default',
        },
      )
      expect(initRes.status).toBe(400)
    })

    it('blocks creating a new organisation for a non-admin member of a SingleOrg org, but allows owners', async () => {
      const mb = mailbox()
      const ownerA = await actor(`${uid('f04o-oa')}@example.com`, mb)
      const memberA = await actor(`${uid('f04o-ma')}@example.com`, mb)

      const orgA = await createOrg(ownerA, 'CreateA')
      await setPolicy(ownerA, orgA.id, PolicyType.SingleOrg, true)
      await addMember(ownerA, orgA.id, memberA, { type: Role.User }, mb)

      const denied = await memberA.call('/api/organizations', 'POST', {
        name: 'ForbiddenOrg',
        billingEmail: 'billing@example.com',
        key: '4.k',
        keys: { publicKey: 'pub', encryptedPrivateKey: '2.priv' },
        collectionName: '2.def',
        planType: 0,
      })
      expect(denied.status).toBe(400)

      // Owners of orgA are exempt from SingleOrg and may still create another org.
      const allowed = await ownerA.call('/api/organizations', 'POST', {
        name: 'AllowedOrg',
        billingEmail: 'billing@example.com',
        key: '4.k2',
        keys: { publicKey: 'pub2', encryptedPrivateKey: '2.priv2' },
        collectionName: '2.def2',
        planType: 0,
      })
      expect(allowed.status).toBe(200)
    })

    it('blocks SSO linking/accepting an invite when SingleOrg policy forbids it', async () => {
      const mb = mailbox()
      const idp = await startIdp()
      const ownerA = await actor(`${uid('f04s-oa')}@example.com`, mb)
      const ownerB = await actor(`${uid('f04s-ob')}@example.com`, mb)
      const member = await actor(`${uid('f04s-m')}@example.com`, mb)

      const orgA = await createOrg(ownerA, 'SsoSingleA')
      await setPolicy(ownerA, orgA.id, PolicyType.SingleOrg, true)
      await addMember(ownerA, orgA.id, member, { type: Role.User }, mb)

      const orgB = await createOrg(ownerB, 'SsoTargetB')
      const identifier = uid('sso-b')
      await configureOidc(ownerB, orgB.id, identifier, idp, {}, false)
      await inviteMember(ownerB, orgB.id, member.email, mb)

      const userIdentifier = await (await member.call('/api/accounts/sso/user-identifier')).text()
      const s = await startSso({ identifier, userIdentifier })
      expect(s.res.status).toBe(302)
      const back = await callback(
        idp.authorize(s.location, { sub: uid('sub'), email: member.email }),
        s.cookie,
      )
      expect(back.status).toBe(400)
      expect(await back.text()).toMatch(/another organization|all other organization/i)

      // Ensure no dangling sso_users link was created and status remained Invited.
      const db = createDb(env.DB)
      const links = await db
        .select()
        .from(schema.ssoUsers)
        .where(
          and(
            eq(schema.ssoUsers.organizationUuid, orgB.id),
            eq(schema.ssoUsers.userUuid, member.uuid),
          ),
        )
      expect(links).toHaveLength(0)
    })
  })

  describe('F-05: Two-step login policy enforced on Public API and SCIM restore', () => {
    it('refuses Public API and SCIM restore until the member enables two-step login', async () => {
      const mb = mailbox()
      const owner = await actor(`${uid('f05-o')}@example.com`, mb)
      const member = await actor(`${uid('f05-m')}@example.com`, mb)
      const org = await createOrg(owner, 'TwoFaOrg')
      const memberId = await addMember(owner, org.id, member, { type: Role.User }, mb)

      // Turn on TwoFactorAuthentication policy (revokes non-compliant member).
      await setPolicy(owner, org.id, PolicyType.TwoFactorAuthentication, true)

      const pub = await setupPublicApi(owner, org.id)
      const scim = await setupScim(owner, org.id)

      // Both Public API and SCIM restore must refuse with 400.
      expect((await pub(`/members/${memberId}/restore`, 'POST')).status).toBe(400)
      expect(
        (
          await scim(`/Users/${memberId}`, 'PATCH', {
            schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
            Operations: [{ op: 'replace', path: 'active', value: true }],
          })
        ).status,
      ).toBe(400)

      // Verify member is still Revoked.
      expect((await pub(`/members/${memberId}`)).body.status).toBe(Status.Revoked)

      // Enable 2FA on the member: now Public API restore succeeds.
      await enableTotp(member.uuid)
      expect((await pub(`/members/${memberId}/restore`, 'POST')).status).toBe(200)
      expect((await pub(`/members/${memberId}`)).body.status).toBe(Status.Confirmed)

      // Revoke and restore via SCIM now also succeeds.
      expect(
        (
          await scim(`/Users/${memberId}`, 'PATCH', {
            schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
            Operations: [{ op: 'replace', path: 'active', value: false }],
          })
        ).status,
      ).toBe(200)
      expect(
        (
          await scim(`/Users/${memberId}`, 'PATCH', {
            schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
            Operations: [{ op: 'replace', path: 'active', value: true }],
          })
        ).status,
      ).toBe(200)
      expect((await pub(`/members/${memberId}`)).body.status).toBe(Status.Confirmed)
    })
  })

  describe('F-06: Atomic last-owner invariant on bulk remove', () => {
    it('prevents bulk DELETE /users from deleting every confirmed owner', async () => {
      const mb = mailbox()
      const owner1 = await actor(`${uid('f06-o1')}@example.com`, mb)
      const owner2 = await actor(`${uid('f06-o2')}@example.com`, mb)
      const org = await createOrg(owner1, 'OwnersOrg')
      const owner2Id = await addMember(owner1, org.id, owner2, { type: Role.Owner }, mb)

      const list = await owner1.json(`/api/organizations/${org.id}/users`)
      const owner1Id = list.data.find((u: any) => u.userId === owner1.uuid).id as string

      const res = await owner1.call(`/api/organizations/${org.id}/users`, 'DELETE', {
        ids: [owner2Id, owner1Id],
      })
      expect(res.status).toBe(200)
      const body = (await res.json()) as { data: { id: string; error: string | null }[] }

      // First owner removed, second owner rejected so one confirmed owner remains.
      expect(body.data.find((r) => r.id === owner2Id)?.error).toBeNull()
      expect(body.data.find((r) => r.id === owner1Id)?.error).toMatch(
        /at least one confirmed owner/i,
      )

      const db = createDb(env.DB)
      const remaining = await db
        .select()
        .from(schema.usersOrganizations)
        .where(
          and(
            eq(schema.usersOrganizations.organizationUuid, org.id),
            eq(schema.usersOrganizations.atype, Role.Owner),
            eq(schema.usersOrganizations.status, Status.Confirmed),
          ),
        )
      expect(remaining).toHaveLength(1)
      expect(remaining[0]?.uuid).toBe(owner1Id)
    })

    it('guards against concurrent single owner deletes leaving zero owners', async () => {
      const mb = mailbox()
      const owner1 = await actor(`${uid('f06c-o1')}@example.com`, mb)
      const owner2 = await actor(`${uid('f06c-o2')}@example.com`, mb)
      const org = await createOrg(owner1, 'RaceOwners')
      const owner2Id = await addMember(owner1, org.id, owner2, { type: Role.Owner }, mb)

      const list = await owner1.json(`/api/organizations/${org.id}/users`)
      const owner1Id = list.data.find((u: any) => u.userId === owner1.uuid).id as string

      const [r1, r2] = await Promise.all([
        owner1.call(`/api/organizations/${org.id}/users/${owner2Id}`, 'DELETE'),
        owner2.call(`/api/organizations/${org.id}/users/${owner1Id}`, 'DELETE'),
      ])
      const statuses = [r1.status, r2.status].sort()
      expect(statuses).toEqual([200, 400])

      const db = createDb(env.DB)
      const remaining = await db
        .select()
        .from(schema.usersOrganizations)
        .where(
          and(
            eq(schema.usersOrganizations.organizationUuid, org.id),
            eq(schema.usersOrganizations.atype, Role.Owner),
            eq(schema.usersOrganizations.status, Status.Confirmed),
          ),
        )
      expect(remaining).toHaveLength(1)
    })
  })

  describe('F-23: Federated member cannot be promoted to Owner', () => {
    it('refuses promoting a federated member via PUT, POST, and Public API', async () => {
      const mb = mailbox()
      const owner = await actor(`${uid('f23-o')}@example.com`, mb)
      const standIn = await actor(`${uid('f23-fed')}@example.com`, mb)
      const org = await createOrg(owner, 'FedOrg')
      const memberId = await addMember(owner, org.id, standIn, { type: Role.User }, mb)

      const db = createDb(env.DB)
      const now = Date.now()
      const peerId = crypto.randomUUID()
      await db.insert(schema.federationPeers).values({
        uuid: peerId,
        instanceId: crypto.randomUUID(),
        domain: `${uid('peer')}.example.com`,
        publicKey: 'peer-public-key',
        fingerprint: 'peer-fingerprint',
        protocolVersion: 1,
        status: 'active',
        createdAt: now,
        updatedAt: now,
      })
      await db.insert(schema.federationShadowUsers).values({
        userUuid: standIn.uuid,
        peerUuid: peerId,
        remoteEmail: standIn.email,
        createdAt: now,
      })
      await db.insert(schema.federationMembers).values({
        organizationUserUuid: memberId,
        peerUuid: peerId,
        remoteEmail: standIn.email,
        remoteUserUuid: crypto.randomUUID(),
        createdAt: now,
      })

      // Web PUT promote to Owner must fail with 400.
      const putRes = await owner.call(`/api/organizations/${org.id}/users/${memberId}`, 'PUT', {
        type: Role.Owner,
        accessAll: true,
        collections: [],
        groups: [],
      })
      expect(putRes.status).toBe(400)

      // Web POST promote to Owner must also fail with 400.
      const postRes = await owner.call(`/api/organizations/${org.id}/users/${memberId}`, 'POST', {
        type: Role.Owner,
        accessAll: true,
        collections: [],
        groups: [],
      })
      expect(postRes.status).toBe(400)

      // Public API PUT promote to Owner must fail.
      const pub = await setupPublicApi(owner, org.id)
      const pubRes = await pub(`/members/${memberId}`, 'PUT', {
        type: Role.Owner,
        collections: [],
        groups: [],
      })
      expect(pubRes.status).toBeGreaterThanOrEqual(400)

      // Role must remain Role.User.
      const after = await owner.json(`/api/organizations/${org.id}/users/${memberId}`)
      expect(after.type).toBe(Role.User)

      // Also test stand-in hash check alone (even without federation_members row).
      const standIn2 = await actor(`${uid('f23-fed2')}@example.com`, mb)
      const memberId2 = await addMember(owner, org.id, standIn2, { type: Role.User }, mb)
      await db
        .update(schema.users)
        .set({ passwordHash: `${STAND_IN_HASH_PREFIX}${crypto.randomUUID()}` })
        .where(eq(schema.users.uuid, standIn2.uuid))
      const put2 = await owner.call(`/api/organizations/${org.id}/users/${memberId2}`, 'PUT', {
        type: Role.Owner,
        accessAll: true,
        collections: [],
        groups: [],
      })
      expect(put2.status).toBe(400)
    })
  })

  describe('F-26: Restore enforces seat limits and preserves Invited status', () => {
    it('enforces seat limits on web single, web bulk, Public API, and SCIM restore', async () => {
      const mb = mailbox()
      const owner = await actor(`${uid('f26s-o')}@example.com`, mb)
      const m1 = await actor(`${uid('f26s-m1')}@example.com`, mb)
      const m2 = await actor(`${uid('f26s-m2')}@example.com`, mb)
      const org = await createOrg(owner, 'SeatsOrg')
      const m1Id = await addMember(owner, org.id, m1, { type: Role.User }, mb)
      const m2Id = await addMember(owner, org.id, m2, { type: Role.User }, mb)

      // Revoke both members so only owner occupies 1 seat.
      expect(
        (await owner.call(`/api/organizations/${org.id}/users/${m1Id}/revoke`, 'PUT')).status,
      ).toBe(200)
      expect(
        (await owner.call(`/api/organizations/${org.id}/users/${m2Id}/revoke`, 'PUT')).status,
      ).toBe(200)

      // Cap seats at 1 (occupied by owner).
      const pub = await setupPublicApi(owner, org.id)
      const scim = await setupScim(owner, org.id)
      expect(
        (await pub('/organization/subscription', 'PUT', { passwordManager: { seats: 1 } })).status,
      ).toBe(200)

      // All three restore paths must refuse with 400.
      expect(
        (await owner.call(`/api/organizations/${org.id}/users/${m1Id}/restore`, 'PUT')).status,
      ).toBe(400)
      expect((await pub(`/members/${m1Id}/restore`, 'POST')).status).toBe(400)
      expect(
        (
          await scim(`/Users/${m1Id}`, 'PATCH', {
            schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
            Operations: [{ op: 'replace', path: 'active', value: true }],
          })
        ).status,
      ).toBe(400)

      // Raise seats to 2: bulk restore of [m1Id, m2Id] must restore only m1 and error m2.
      expect(
        (await pub('/organization/subscription', 'PUT', { passwordManager: { seats: 2 } })).status,
      ).toBe(200)

      const bulk = await owner.call(`/api/organizations/${org.id}/users/restore`, 'PUT', {
        ids: [m1Id, m2Id],
      })
      expect(bulk.status).toBe(200)
      const body = (await bulk.json()) as { data: { id: string; error: string | null }[] }
      expect(body.data.find((r) => r.id === m1Id)?.error).toBeNull()
      expect(body.data.find((r) => r.id === m2Id)?.error).toMatch(/maximum number of users/i)
    })

    it('keeps Invited status after revoke and restore for an existing user who never accepted', async () => {
      const mb = mailbox()
      const owner = await actor(`${uid('f26i-o')}@example.com`, mb)
      const existing = await actor(`${uid('f26i-u')}@example.com`, mb)
      const existing2 = await actor(`${uid('f26i-u2')}@example.com`, mb)
      const org = await createOrg(owner, 'InvStateOrg')

      const pub = await setupPublicApi(owner, org.id)
      const scim = await setupScim(owner, org.id)

      // Path 1: invited via web, revoked & restored via Public API.
      const inv1 = await inviteMember(owner, org.id, existing.email, mb)
      expect((await pub(`/members/${inv1.id}/revoke`, 'POST')).status).toBe(200)
      expect((await pub(`/members/${inv1.id}/restore`, 'POST')).status).toBe(200)
      const after1 = await pub(`/members/${inv1.id}`)
      expect(after1.body.status).toBe(Status.Invited)
      // Must NOT be confirmable without acceptance.
      const conf1 = await owner.call(
        `/api/organizations/${org.id}/users/${inv1.id}/confirm`,
        'POST',
        { key: '4.key' },
      )
      expect(conf1.status).toBe(400)

      // Path 2: invited via SCIM for an existing user, deactivated & reactivated via SCIM.
      const created = await scim('/Users', 'POST', {
        schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
        userName: existing2.email,
        emails: [{ value: existing2.email, primary: true }],
        active: true,
      })
      expect(created.status).toBe(201)
      const scimId = created.body.id as string
      expect(
        (
          await scim(`/Users/${scimId}`, 'PATCH', {
            schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
            Operations: [{ op: 'replace', path: 'active', value: false }],
          })
        ).status,
      ).toBe(200)
      expect(
        (
          await scim(`/Users/${scimId}`, 'PATCH', {
            schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
            Operations: [{ op: 'replace', path: 'active', value: true }],
          })
        ).status,
      ).toBe(200)
      const after2 = await owner.json(`/api/organizations/${org.id}/users/${scimId}`)
      expect(after2.status).toBe(Status.Invited)
      const conf2 = await owner.call(
        `/api/organizations/${org.id}/users/${scimId}/confirm`,
        'POST',
        { key: '4.key' },
      )
      expect(conf2.status).toBe(400)
    })
  })

  describe('F-27: Public API and SCIM removal clean up member folder and favourite rows', () => {
    it('deletes org cipher_user_state and folders_ciphers on Public API and SCIM removal', async () => {
      const mb = mailbox()
      const owner = await actor(`${uid('f27-o')}@example.com`, mb)
      const mPub = await actor(`${uid('f27-pub')}@example.com`, mb)
      const mScim = await actor(`${uid('f27-scim')}@example.com`, mb)
      const org = await createOrg(owner, 'CleanupOrg')
      const pubId = await addMember(owner, org.id, mPub, { type: Role.User, accessAll: true }, mb)
      const scimId = await addMember(owner, org.id, mScim, { type: Role.User, accessAll: true }, mb)

      // Create one org cipher.
      const orgCipherRes = await owner.call('/api/ciphers/create', 'POST', {
        cipher: loginCipher('2.orgItem', { organizationId: org.id }),
        collectionIds: [org.defaultCollectionId],
      })
      expect(orgCipherRes.status).toBe(200)
      const orgCipherId = ((await orgCipherRes.json()) as { id: string }).id

      const db = createDb(env.DB)

      async function seedMemberState(member: Actor) {
        const folderRes = await member.call('/api/folders', 'POST', { name: '2.myFolder' })
        expect(folderRes.status).toBe(200)
        const folderId = ((await folderRes.json()) as { id: string }).id

        const personalRes = await member.call('/api/ciphers', 'POST', {
          ...loginCipher('2.personal'),
          folderId,
          favorite: true,
        })
        expect(personalRes.status).toBe(200)
        const personalId = ((await personalRes.json()) as { id: string }).id

        // Put org cipher into member's folder and mark favourite.
        await db.insert(schema.cipherUserState).values({
          userUuid: member.uuid,
          cipherUuid: orgCipherId,
          favorite: true,
          archivedAt: null,
        })
        await db.insert(schema.foldersCiphers).values({
          cipherUuid: orgCipherId,
          folderUuid: folderId,
        })
        return { folderId, personalId }
      }

      const pubState = await seedMemberState(mPub)
      const scimState = await seedMemberState(mScim)

      // Remove mPub via Public API.
      const pub = await setupPublicApi(owner, org.id)
      expect((await pub(`/members/${pubId}`, 'DELETE')).status).toBe(200)

      // Remove mScim via SCIM.
      const scim = await setupScim(owner, org.id)
      expect((await scim(`/Users/${scimId}`, 'DELETE')).status).toBe(204)

      for (const [member, state] of [
        [mPub, pubState],
        [mScim, scimState],
      ] as const) {
        // Org cipher state and folder link must be gone.
        const orgFav = await db
          .select()
          .from(schema.cipherUserState)
          .where(
            and(
              eq(schema.cipherUserState.userUuid, member.uuid),
              eq(schema.cipherUserState.cipherUuid, orgCipherId),
            ),
          )
        expect(orgFav).toHaveLength(0)

        const orgLink = await db
          .select()
          .from(schema.foldersCiphers)
          .where(
            and(
              eq(schema.foldersCiphers.cipherUuid, orgCipherId),
              eq(schema.foldersCiphers.folderUuid, state.folderId),
            ),
          )
        expect(orgLink).toHaveLength(0)

        // Personal cipher state and folder link must remain intact.
        const personalLink = await db
          .select()
          .from(schema.foldersCiphers)
          .where(
            and(
              eq(schema.foldersCiphers.cipherUuid, state.personalId),
              eq(schema.foldersCiphers.folderUuid, state.folderId),
            ),
          )
        expect(personalLink).toHaveLength(1)
      }
    })
  })

  describe('F-34: Guarded confirm write prevents overwriting concurrent revoke', () => {
    it('does not overwrite Revoked status or emit a confirm event when revoked before write', async () => {
      const mb = mailbox()
      const owner = await actor(`${uid('f34-o')}@example.com`, mb)
      const member = await actor(`${uid('f34-m')}@example.com`, mb)
      const org = await createOrg(owner, 'ConfirmRace')

      const inv = await inviteMember(owner, org.id, member.email, mb)
      expect(
        (
          await member.call(`/api/organizations/${org.id}/users/${inv.id}/accept`, 'POST', {
            token: inv.token,
          })
        ).status,
      ).toBe(200)

      // Wrap env.DB so right before the confirm batch executes, a concurrent revoke runs.
      const realDb = env.DB
      let revokedMidFlight = false
      const racingDb = new Proxy(realDb, {
        get(target, prop, receiver) {
          if (prop === 'batch') {
            return async (stmts: D1PreparedStatement[]) => {
              if (!revokedMidFlight) {
                revokedMidFlight = true
                await realDb
                  .prepare('UPDATE users_organizations SET status = ?1 WHERE uuid = ?2')
                  .bind(Status.Revoked, inv.id)
                  .run()
              }
              return target.batch(stmts)
            }
          }
          const value = Reflect.get(target, prop, receiver)
          return typeof value === 'function' ? value.bind(target) : value
        },
      })

      const { default: app } = await import('../src/index')
      const res = await app.fetch(
        new Request(`https://example.com/api/organizations/${org.id}/users/${inv.id}/confirm`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${owner.token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ key: '4.confirmKey' }),
        }),
        { ...env, DB: racingDb, EMAIL: mb.EMAIL, MAIL_FROM: mb.MAIL_FROM },
      )
      expect([400, 409]).toContain(res.status)

      const db = createDb(realDb)
      const [row] = await db
        .select()
        .from(schema.usersOrganizations)
        .where(eq(schema.usersOrganizations.uuid, inv.id))
      expect(row?.status).toBe(Status.Revoked)
      expect(row?.akey).toBe('')

      const events = await db
        .select()
        .from(schema.events)
        .where(
          and(
            eq(schema.events.organizationUserUuid, inv.id),
            eq(schema.events.eventType, EventType.OrganizationUserConfirmed),
          ),
        )
      expect(events).toHaveLength(0)
    })
  })

  describe('Security review regressions (PR #153)', () => {
    function withBatchRace(realDb: D1Database, beforeBatch: () => Promise<void>) {
      let ran = false
      return new Proxy(realDb, {
        get(target, prop, receiver) {
          if (prop === 'batch') {
            return async (stmts: D1PreparedStatement[]) => {
              if (!ran) {
                ran = true
                await beforeBatch()
              }
              return target.batch(stmts)
            }
          }
          const value = Reflect.get(target, prop, receiver)
          return typeof value === 'function' ? value.bind(target) : value
        },
      })
    }

    it('blocks revoked and pending invitees (userUuid null) from joining via invite link', async () => {
      const mb = mailbox()
      const owner = await actor(`${uid('sr1-o')}@example.com`, mb)
      const revokedInvitee = await actor(`${uid('sr1-rev')}@example.com`, mb)
      const pendingInvitee = await actor(`${uid('sr1-pen')}@example.com`, mb)
      const org = await createOrg(owner, 'InviteLinkGuard')

      const link = await owner.json(`/api/organizations/${org.id}/invite-link`, 'POST', {
        allowedDomains: ['example.com'],
        invite: 'opaque',
        supportsConfirmation: false,
      })
      const code = link.code as string

      // Invite and revoke via Public API while still Invited (userUuid stays null).
      const revInv = await inviteMember(owner, org.id, revokedInvitee.email, mb)
      const pub = await setupPublicApi(owner, org.id)
      expect((await pub(`/members/${revInv.id}/revoke`, 'POST')).status).toBe(200)

      // Invite pendingInvitee and leave as Invited (userUuid is null).
      const penInv = await inviteMember(owner, org.id, pendingInvitee.email, mb)

      const revJoin = await revokedInvitee.call(
        '/api/organizations/users/invite-link/accept',
        'POST',
        { organizationId: org.id, code },
      )
      expect(revJoin.status).toBe(400)
      expect(JSON.stringify(await revJoin.json())).toContain('revoked')

      const penJoin = await pendingInvitee.call(
        '/api/organizations/users/invite-link/accept',
        'POST',
        { organizationId: org.id, code },
      )
      expect(penJoin.status).toBe(400)

      // Verify neither created a duplicate membership row.
      const db = createDb(env.DB)
      const revRows = await db
        .select()
        .from(schema.usersOrganizations)
        .where(
          and(
            eq(schema.usersOrganizations.organizationUuid, org.id),
            eq(schema.usersOrganizations.email, revokedInvitee.email),
          ),
        )
      expect(revRows).toHaveLength(1)
      expect(revRows[0]?.uuid).toBe(revInv.id)
      expect(revRows[0]?.status).toBe(Status.Revoked)

      const penRows = await db
        .select()
        .from(schema.usersOrganizations)
        .where(
          and(
            eq(schema.usersOrganizations.organizationUuid, org.id),
            eq(schema.usersOrganizations.email, pendingInvitee.email),
          ),
        )
      expect(penRows).toHaveLength(1)
      expect(penRows[0]?.uuid).toBe(penInv.id)
      expect(penRows[0]?.status).toBe(Status.Invited)
    })

    it('guards concurrent revoke, revoke-self, leave, and demotion of the last confirmed owner', async () => {
      const mb = mailbox()
      const { default: app } = await import('../src/index')
      const realDb = env.DB
      const db = createDb(realDb)

      // 1. Concurrent revoke: ownerA revokes ownerB while ownerA is revoked mid-flight.
      {
        const ownerA = await actor(`${uid('sr2-ra')}@example.com`, mb)
        const ownerB = await actor(`${uid('sr2-rb')}@example.com`, mb)
        const org = await createOrg(ownerA, 'RaceRevoke')
        const ownerBId = await addMember(ownerA, org.id, ownerB, { type: Role.Owner }, mb)

        const racingDb = withBatchRace(realDb, async () => {
          await realDb
            .prepare(
              'UPDATE users_organizations SET status = ?1 WHERE organization_uuid = ?2 AND user_uuid = ?3',
            )
            .bind(Status.Revoked, org.id, ownerA.uuid)
            .run()
        })
        const res = await app.fetch(
          new Request(`https://example.com/api/organizations/${org.id}/users/${ownerBId}/revoke`, {
            method: 'PUT',
            headers: { Authorization: `Bearer ${ownerA.token}` },
          }),
          { ...env, DB: racingDb, EMAIL: mb.EMAIL, MAIL_FROM: mb.MAIL_FROM },
        )
        expect(res.status).toBe(400)
        const [rowB] = await db
          .select()
          .from(schema.usersOrganizations)
          .where(eq(schema.usersOrganizations.uuid, ownerBId))
        expect(rowB?.status).toBe(Status.Confirmed)
        const revEvents = await db
          .select()
          .from(schema.events)
          .where(
            and(
              eq(schema.events.organizationUserUuid, ownerBId),
              eq(schema.events.eventType, EventType.OrganizationUserRevoked),
            ),
          )
        expect(revEvents).toHaveLength(0)
      }

      // 2. Concurrent revoke-self: ownerB revokes self while ownerA is revoked mid-flight.
      {
        const ownerA = await actor(`${uid('sr2-sa')}@example.com`, mb)
        const ownerB = await actor(`${uid('sr2-sb')}@example.com`, mb)
        const org = await createOrg(ownerA, 'RaceRevokeSelf')
        const ownerBId = await addMember(ownerA, org.id, ownerB, { type: Role.Owner }, mb)

        const racingDb = withBatchRace(realDb, async () => {
          await realDb
            .prepare(
              'UPDATE users_organizations SET status = ?1 WHERE organization_uuid = ?2 AND user_uuid = ?3',
            )
            .bind(Status.Revoked, org.id, ownerA.uuid)
            .run()
        })
        const res = await app.fetch(
          new Request(`https://example.com/api/organizations/${org.id}/users/revoke-self`, {
            method: 'PUT',
            headers: { Authorization: `Bearer ${ownerB.token}` },
          }),
          { ...env, DB: racingDb, EMAIL: mb.EMAIL, MAIL_FROM: mb.MAIL_FROM },
        )
        expect(res.status).toBe(400)
        const [rowB] = await db
          .select()
          .from(schema.usersOrganizations)
          .where(eq(schema.usersOrganizations.uuid, ownerBId))
        expect(rowB?.status).toBe(Status.Confirmed)
        const selfEvents = await db
          .select()
          .from(schema.events)
          .where(
            and(
              eq(schema.events.organizationUserUuid, ownerBId),
              eq(schema.events.eventType, EventType.OrganizationUserSelfRevoked),
            ),
          )
        expect(selfEvents).toHaveLength(0)
      }

      // 3. Concurrent leave: ownerB leaves while ownerA is deleted mid-flight.
      {
        const ownerA = await actor(`${uid('sr2-la')}@example.com`, mb)
        const ownerB = await actor(`${uid('sr2-lb')}@example.com`, mb)
        const org = await createOrg(ownerA, 'RaceLeave')
        const ownerBId = await addMember(ownerA, org.id, ownerB, { type: Role.Owner }, mb)

        const racingDb = withBatchRace(realDb, async () => {
          await realDb
            .prepare(
              'DELETE FROM users_organizations WHERE organization_uuid = ?1 AND user_uuid = ?2',
            )
            .bind(org.id, ownerA.uuid)
            .run()
        })
        const res = await app.fetch(
          new Request(`https://example.com/api/organizations/${org.id}/leave`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${ownerB.token}` },
          }),
          { ...env, DB: racingDb, EMAIL: mb.EMAIL, MAIL_FROM: mb.MAIL_FROM },
        )
        expect(res.status).toBe(400)
        const [rowB] = await db
          .select()
          .from(schema.usersOrganizations)
          .where(eq(schema.usersOrganizations.uuid, ownerBId))
        expect(rowB?.status).toBe(Status.Confirmed)
        const leaveEvents = await db
          .select()
          .from(schema.events)
          .where(
            and(
              eq(schema.events.organizationUserUuid, ownerBId),
              eq(schema.events.eventType, EventType.OrganizationUserLeft),
            ),
          )
        expect(leaveEvents).toHaveLength(0)
      }

      // 4. Concurrent demotion: ownerA demotes ownerB while ownerA is demoted mid-flight.
      {
        const ownerA = await actor(`${uid('sr2-da')}@example.com`, mb)
        const ownerB = await actor(`${uid('sr2-db')}@example.com`, mb)
        const org = await createOrg(ownerA, 'RaceDemote')
        const ownerBId = await addMember(ownerA, org.id, ownerB, { type: Role.Owner }, mb)

        const racingDb = withBatchRace(realDb, async () => {
          await realDb
            .prepare(
              'UPDATE users_organizations SET atype = ?1 WHERE organization_uuid = ?2 AND user_uuid = ?3',
            )
            .bind(Role.User, org.id, ownerA.uuid)
            .run()
        })
        const res = await app.fetch(
          new Request(`https://example.com/api/organizations/${org.id}/users/${ownerBId}`, {
            method: 'PUT',
            headers: {
              Authorization: `Bearer ${ownerA.token}`,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({ type: Role.User, accessAll: false }),
          }),
          { ...env, DB: racingDb, EMAIL: mb.EMAIL, MAIL_FROM: mb.MAIL_FROM },
        )
        expect(res.status).toBe(400)
        const [rowB] = await db
          .select()
          .from(schema.usersOrganizations)
          .where(eq(schema.usersOrganizations.uuid, ownerBId))
        expect(rowB?.atype).toBe(Role.Owner)
        const updEvents = await db
          .select()
          .from(schema.events)
          .where(
            and(
              eq(schema.events.organizationUserUuid, ownerBId),
              eq(schema.events.eventType, EventType.OrganizationUserUpdated),
            ),
          )
        expect(updEvents).toHaveLength(0)
      }
    })

    it('rejects federated or stand-in accounts on Owner accept and confirm', async () => {
      const mb = mailbox()
      const owner = await actor(`${uid('sr3-o')}@example.com`, mb)
      const fedUser = await actor(`${uid('sr3-s')}@example.com`, mb)
      const org = await createOrg(owner, 'FedOwnerAcceptConfirm')
      const db = createDb(env.DB)
      const now = Date.now()
      const peerUuid = crypto.randomUUID()

      await db.insert(schema.federationPeers).values({
        uuid: peerUuid,
        instanceId: `inst-${peerUuid}`,
        domain: `${uid('peer-own')}.example.com`,
        publicKey: 'peer-pub-key',
        fingerprint: '1'.repeat(64),
        protocolVersion: 1,
        status: 'active',
        localApproved: true,
        remoteApproved: true,
        createdAt: now,
        updatedAt: now,
      })

      // Invite fedUser as Owner and link the membership row as a federated member.
      const inv = await inviteMember(owner, org.id, fedUser.email, mb, Role.Owner)
      await db.insert(schema.federationMembers).values({
        organizationUserUuid: inv.id,
        peerUuid,
        remoteEmail: fedUser.email,
        remoteUserUuid: null,
        createdViaShare: false,
        createdAt: now,
      })

      const acc = await fedUser.call(
        `/api/organizations/${org.id}/users/${inv.id}/accept`,
        'POST',
        {
          token: inv.token,
        },
      )
      expect(acc.status).toBe(400)
      expect(JSON.stringify(await acc.json())).toContain('another server')

      // Even if a federated member is somehow already Accepted as Owner, confirm rejects it.
      await db
        .update(schema.usersOrganizations)
        .set({ userUuid: fedUser.uuid, status: Status.Accepted })
        .where(eq(schema.usersOrganizations.uuid, inv.id))
      const conf = await owner.call(
        `/api/organizations/${org.id}/users/${inv.id}/confirm`,
        'POST',
        { key: '4.ownerKey' },
      )
      expect(conf.status).toBe(400)
      expect(JSON.stringify(await conf.json())).toContain('another server')
    })

    it('enforces single-organisation policy in acceptFederatedInvite', async () => {
      const mb = mailbox()
      const ownerA = await actor(`${uid('sr4-oa')}@example.com`, mb)
      const ownerB = await actor(`${uid('sr4-ob')}@example.com`, mb)
      const orgA = await createOrg(ownerA, 'FedSingleA')
      const orgB = await createOrg(ownerB, 'FedSingleB')
      await setPolicy(ownerA, orgA.id, PolicyType.SingleOrg, true)

      const db = createDb(env.DB)
      const now = Date.now()
      const peerUuid = crypto.randomUUID()
      const remoteEmail = `${uid('sr4-fed')}@peer.example.com`
      const shadowUserUuid = crypto.randomUUID()
      const memberAUuid = crypto.randomUUID()
      const memberBUuid = crypto.randomUUID()

      await db.insert(schema.federationPeers).values({
        uuid: peerUuid,
        instanceId: `inst-${peerUuid}`,
        domain: `${uid('peer')}.example.com`,
        publicKey: 'peer-pub-key',
        fingerprint: '0'.repeat(64),
        protocolVersion: 1,
        status: 'active',
        localApproved: true,
        remoteApproved: true,
        createdAt: now,
        updatedAt: now,
      })
      await db.insert(schema.users).values({
        uuid: shadowUserUuid,
        email: remoteEmail,
        name: 'Shadow User',
        passwordHash: `${STAND_IN_HASH_PREFIX}shadow`,
        salt: 'salt',
        passwordIterations: 100_000,
        akey: '',
        publicKey: 'remote-public-key-1234567890',
        securityStamp: crypto.randomUUID(),
        verifiedAt: now,
        verifyDevices: false,
        createdAt: now,
        updatedAt: now,
      })
      await db.insert(schema.federationShadowUsers).values({
        userUuid: shadowUserUuid,
        peerUuid,
        remoteEmail,
        createdAt: now,
      })
      await db.insert(schema.usersOrganizations).values([
        {
          uuid: memberAUuid,
          userUuid: shadowUserUuid,
          organizationUuid: orgA.id,
          email: remoteEmail,
          akey: '4.orgAKey',
          status: Status.Confirmed,
          atype: Role.User,
          accessAll: false,
          createdAt: now,
          updatedAt: now,
        },
        {
          uuid: memberBUuid,
          userUuid: null,
          organizationUuid: orgB.id,
          email: remoteEmail,
          akey: '',
          status: Status.Invited,
          atype: Role.User,
          accessAll: false,
          createdAt: now,
          updatedAt: now,
        },
      ])
      await db.insert(schema.federationMembers).values({
        organizationUserUuid: memberBUuid,
        peerUuid,
        remoteEmail,
        remoteUserUuid: null,
        createdViaShare: false,
        createdAt: now,
      })

      const [peer] = await db
        .select()
        .from(schema.federationPeers)
        .where(eq(schema.federationPeers.uuid, peerUuid))
      expect(peer).toBeDefined()
      if (!peer) return
      await expect(
        acceptFederatedInvite(env, peer, memberBUuid, {
          userId: shadowUserUuid,
          email: remoteEmail,
          name: 'Shadow User',
          publicKey: 'remote-public-key-1234567890',
        }),
      ).rejects.toThrow(/another organization which forbids it/i)
    })

    it('guards restore writes and restored audit events across Web, Public API, and SCIM', async () => {
      const mb = mailbox()
      const { default: app } = await import('../src/index')
      const owner = await actor(`${uid('sr5-o')}@example.com`, mb)
      const org = await createOrg(owner, 'RestoreRace')
      const realDb = env.DB
      const db = createDb(realDb)

      // 1. Web restore race
      {
        const member = await actor(`${uid('sr5-w')}@example.com`, mb)
        const mId = await addMember(owner, org.id, member, { type: Role.User }, mb)
        expect(
          (await owner.call(`/api/organizations/${org.id}/users/${mId}/revoke`, 'PUT')).status,
        ).toBe(200)

        const racingDb = withBatchRace(realDb, async () => {
          await realDb
            .prepare('UPDATE users_organizations SET status = ?1 WHERE uuid = ?2')
            .bind(Status.Confirmed, mId)
            .run()
        })
        const res = await app.fetch(
          new Request(`https://example.com/api/organizations/${org.id}/users/${mId}/restore`, {
            method: 'PUT',
            headers: { Authorization: `Bearer ${owner.token}` },
          }),
          { ...env, DB: racingDb, EMAIL: mb.EMAIL, MAIL_FROM: mb.MAIL_FROM },
        )
        expect(res.status).toBe(400)
        const restoredEvents = await db
          .select()
          .from(schema.events)
          .where(
            and(
              eq(schema.events.organizationUserUuid, mId),
              eq(schema.events.eventType, EventType.OrganizationUserRestored),
            ),
          )
        expect(restoredEvents).toHaveLength(0)
      }

      // 2. Public API restore race
      {
        const member = await actor(`${uid('sr5-p')}@example.com`, mb)
        const mId = await addMember(owner, org.id, member, { type: Role.User }, mb)
        expect(
          (await owner.call(`/api/organizations/${org.id}/users/${mId}/revoke`, 'PUT')).status,
        ).toBe(200)

        const key = await orgApiKey(owner, org.id)
        const tok = await orgToken(org.id, key)
        const apiToken = tok.body.access_token as string
        const racingDb = withBatchRace(realDb, async () => {
          await realDb
            .prepare('UPDATE users_organizations SET status = ?1 WHERE uuid = ?2')
            .bind(Status.Confirmed, mId)
            .run()
        })
        const res = await app.fetch(
          new Request(`https://example.com/public/members/${mId}/restore`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${apiToken}` },
          }),
          { ...env, DB: racingDb, EMAIL: mb.EMAIL, MAIL_FROM: mb.MAIL_FROM },
        )
        expect(res.status).toBe(400)
        const restoredEvents = await db
          .select()
          .from(schema.events)
          .where(
            and(
              eq(schema.events.organizationUserUuid, mId),
              eq(schema.events.eventType, EventType.OrganizationUserRestored),
            ),
          )
        expect(restoredEvents).toHaveLength(0)
      }

      // 3. SCIM restore race
      {
        const member = await actor(`${uid('sr5-s')}@example.com`, mb)
        const mId = await addMember(owner, org.id, member, { type: Role.User }, mb)
        expect(
          (await owner.call(`/api/organizations/${org.id}/users/${mId}/revoke`, 'PUT')).status,
        ).toBe(200)

        const scimKey = await orgApiKey(owner, org.id, 2)
        expect(
          (
            await owner.call(`/api/organizations/${org.id}/scim-config`, 'PUT', {
              enabled: true,
              provider: 1,
            })
          ).status,
        ).toBe(200)
        const racingDb = withBatchRace(realDb, async () => {
          await realDb
            .prepare('UPDATE users_organizations SET status = ?1, external_id = ?2 WHERE uuid = ?3')
            .bind(Status.Confirmed, 'already-restored', mId)
            .run()
        })
        const res = await app.fetch(
          new Request(`https://example.com/scim/v2/${org.id}/Users/${mId}`, {
            method: 'PATCH',
            headers: {
              Authorization: `Bearer ${scimKey}`,
              'Content-Type': 'application/scim+json',
            },
            body: JSON.stringify({
              schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
              Operations: [{ op: 'replace', path: 'active', value: true }],
            }),
          }),
          { ...env, DB: racingDb, EMAIL: mb.EMAIL, MAIL_FROM: mb.MAIL_FROM },
        )
        expect(res.status).toBe(200)
        const [row] = await db
          .select()
          .from(schema.usersOrganizations)
          .where(eq(schema.usersOrganizations.uuid, mId))
        expect(row?.externalId).toBe('already-restored')
        const restoredEvents = await db
          .select()
          .from(schema.events)
          .where(
            and(
              eq(schema.events.organizationUserUuid, mId),
              eq(schema.events.eventType, EventType.OrganizationUserRestored),
            ),
          )
        expect(restoredEvents).toHaveLength(0)
      }
    })

    it('rolls back role change, access, and audit events when group insert fails in updateMember', async () => {
      const mb = mailbox()
      const { default: app } = await import('../src/index')
      const owner = await actor(`${uid('sr6-o')}@example.com`, mb)
      const coOwner = await actor(`${uid('sr6-co')}@example.com`, mb)
      const org = await createOrg(owner, 'UpdateMemberAtomic')
      const realDb = env.DB
      const db = createDb(realDb)

      const mId = await addMember(owner, org.id, coOwner, { type: Role.Owner }, mb)

      const makeCollection = async (name: string) => {
        const res = await owner.call(`/api/organizations/${org.id}/collections`, 'POST', {
          name: `2.${name}`,
        })
        expect(res.status).toBe(200)
        return ((await res.json()) as { id: string }).id
      }
      const makeGroup = async (name: string) => {
        const res = await owner.call(`/api/organizations/${org.id}/groups`, 'POST', {
          name,
          accessAll: false,
          collections: [],
        })
        expect(res.status).toBe(200)
        return ((await res.json()) as { id: string }).id
      }

      const oldCol = await makeCollection('OldCol')
      const newCol = await makeCollection('NewCol')
      const oldGroup = await makeGroup('OldGroup')
      const newGroup = await makeGroup('NewGroup')

      await db.insert(schema.usersCollections).values({
        organizationUserUuid: mId,
        collectionUuid: oldCol,
        readOnly: false,
        hidePasswords: false,
        manage: false,
      })
      await db.insert(schema.groupsUsers).values({
        groupUuid: oldGroup,
        organizationUserUuid: mId,
      })

      const eventsBefore = await db
        .select()
        .from(schema.events)
        .where(eq(schema.events.organizationUserUuid, mId))

      const racingDb = withBatchRace(realDb, async () => {
        await realDb.prepare('DELETE FROM groups WHERE uuid = ?1').bind(newGroup).run()
      })

      const res = await app.fetch(
        new Request(`https://example.com/api/organizations/${org.id}/users/${mId}`, {
          method: 'PUT',
          headers: {
            Authorization: `Bearer ${owner.token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            type: Role.Admin,
            accessAll: false,
            collections: [{ id: newCol, readOnly: false, hidePasswords: false, manage: false }],
            groups: [newGroup],
          }),
        }),
        { ...env, DB: racingDb, EMAIL: mb.EMAIL, MAIL_FROM: mb.MAIL_FROM },
      )
      expect(res.status).toBeGreaterThanOrEqual(400)

      const [memberAfter] = await db
        .select()
        .from(schema.usersOrganizations)
        .where(eq(schema.usersOrganizations.uuid, mId))
      expect(memberAfter?.atype).toBe(Role.Owner)

      const colsAfter = await db
        .select()
        .from(schema.usersCollections)
        .where(eq(schema.usersCollections.organizationUserUuid, mId))
      expect(colsAfter.map((c) => c.collectionUuid)).toEqual([oldCol])

      const groupsAfter = await db
        .select()
        .from(schema.groupsUsers)
        .where(eq(schema.groupsUsers.organizationUserUuid, mId))
      expect(groupsAfter.map((g) => g.groupUuid)).toEqual([oldGroup])

      const eventsAfter = await db
        .select()
        .from(schema.events)
        .where(eq(schema.events.organizationUserUuid, mId))
      expect(eventsAfter).toHaveLength(eventsBefore.length)
      expect(
        eventsAfter.filter(
          (e) =>
            e.eventType === EventType.OrganizationUserUpdated ||
            e.eventType === EventType.OrganizationUserUpdatedGroups,
        ),
      ).toHaveLength(0)
    })
  })
})
