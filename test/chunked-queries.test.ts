// Regression tests for D1 100-parameter limit chunking (F-11 / mo-nyf1q4).
// Exercises every previously unchunked inArray path with 120 IDs so CI catches regressions.
import { env } from 'cloudflare:workers'
import { eq } from 'drizzle-orm'
import { beforeAll, describe, expect, it } from 'vitest'
import { createDb, runBatch, schema } from '../src/db'
import { expireWorkspaceRequests } from '../src/federation/peer-admin'
import { resolveMappedSmSecrets } from '../src/github-sync/sm-decrypt'
import { Role, Status } from '../src/orgs/constants'
import { encryptType2 } from '../src/sm/encstring'
import { bearer, orgApiKey, orgToken, raw } from './org-api-helpers'
import { type Actor, actor, createOrg, enableRecoveryPolicy } from './org-helpers'

const COUNT = 120
const ids = (n = COUNT) => Array.from({ length: n }, () => crypto.randomUUID())

let owner: Actor

beforeAll(async () => {
  owner = await actor('chunk-owner@example.com')
})

describe('chunked inArray queries over 100 IDs (F-11)', () => {
  it('lists >100 groups and collections via Public API and SCIM', async () => {
    const db = createDb(env.DB)
    const org = await createOrg(owner, 'Chunk Public SCIM')
    const now = Date.now()

    const groupIds = ids(COUNT)
    const colIds = ids(COUNT)
    await runBatch(
      db,
      groupIds.map((uuid, i) =>
        db.insert(schema.groups).values({
          uuid,
          organizationUuid: org.id,
          name: `Group ${i}`,
          accessAll: false,
          createdAt: now,
          updatedAt: now,
        }),
      ),
    )
    await runBatch(
      db,
      colIds.map((uuid) =>
        db.insert(schema.collections).values({
          uuid,
          organizationUuid: org.id,
          name: '2.col',
          createdAt: now,
          updatedAt: now,
        }),
      ),
    )

    // Link collections to first and last group (across chunk boundary) and add owner to both.
    const [ownerMembership] = await db
      .select({ uuid: schema.usersOrganizations.uuid })
      .from(schema.usersOrganizations)
      .where(eq(schema.usersOrganizations.organizationUuid, org.id))
      .limit(1)
    await runBatch(db, [
      db.insert(schema.collectionsGroups).values({
        collectionUuid: colIds[0] as string,
        groupUuid: groupIds[0] as string,
      }),
      db.insert(schema.collectionsGroups).values({
        collectionUuid: colIds[COUNT - 1] as string,
        groupUuid: groupIds[COUNT - 1] as string,
      }),
      db.insert(schema.groupsUsers).values({
        groupUuid: groupIds[0] as string,
        organizationUserUuid: ownerMembership?.uuid as string,
      }),
      db.insert(schema.groupsUsers).values({
        groupUuid: groupIds[COUNT - 1] as string,
        organizationUserUuid: ownerMembership?.uuid as string,
      }),
    ])

    const pubKey = await orgApiKey(owner, org.id)
    const pubTok = (await orgToken(org.id, pubKey)).body.access_token as string
    await owner.json(`/api/organizations/${org.id}/scim-config`, 'PUT', { enabled: true })
    const scimKey = await orgApiKey(owner, org.id, 2)

    // public-api.ts:565
    const pubGroups = await raw('/public/groups', { headers: bearer(pubTok) })
    expect(pubGroups.status).toBe(200)
    const pubGroupsBody = (await pubGroups.json()) as {
      data: { id: string; collections: { id: string }[] }[]
    }
    expect(pubGroupsBody.data).toHaveLength(COUNT)
    expect(pubGroupsBody.data.find((g) => g.id === groupIds[0])?.collections).toHaveLength(1)
    expect(pubGroupsBody.data.find((g) => g.id === groupIds[COUNT - 1])?.collections).toHaveLength(
      1,
    )

    // public-api.ts:735
    const pubCols = await raw('/public/collections', { headers: bearer(pubTok) })
    expect(pubCols.status).toBe(200)
    const pubColsBody = (await pubCols.json()) as {
      data: { id: string; groups: { id: string }[] }[]
    }
    expect(pubColsBody.data.length).toBeGreaterThanOrEqual(COUNT)
    expect(pubColsBody.data.find((c) => c.id === colIds[0])?.groups).toHaveLength(1)
    expect(pubColsBody.data.find((c) => c.id === colIds[COUNT - 1])?.groups).toHaveLength(1)

    // scim/routes.ts:191
    const scimGroups = await raw(`/scim/v2/${org.id}/Groups`, { headers: bearer(scimKey) })
    expect(scimGroups.status).toBe(200)
    const scimBody = (await scimGroups.json()) as {
      Resources: { id: string; members: { value: string }[] }[]
    }
    expect(scimBody.Resources).toHaveLength(COUNT)
    expect(scimBody.Resources.find((g) => g.id === groupIds[0])?.members).toHaveLength(1)
    expect(scimBody.Resources.find((g) => g.id === groupIds[COUNT - 1])?.members).toHaveLength(1)
  })

  it('untrusts >100 devices in one call (devices.ts:264)', async () => {
    const db = createDb(env.DB)
    const now = Date.now()
    const devIds = ids(COUNT)
    await runBatch(
      db,
      devIds.map((uuid, i) =>
        db.insert(schema.devices).values({
          uuid,
          userUuid: owner.uuid,
          name: `Device ${i}`,
          type: 9,
          identifier: `chunk-dev-${uuid}`,
          refreshToken: '',
          encryptedUserKey: '2.uk',
          encryptedPublicKey: '2.pub',
          encryptedPrivateKey: '2.priv',
          createdAt: now,
          updatedAt: now,
        }),
      ),
    )

    const res = await owner.call('/api/devices/untrust', 'POST', { devices: devIds })
    expect(res.status).toBe(200)

    const remaining = await db
      .select({ uuid: schema.devices.uuid, uk: schema.devices.encryptedUserKey })
      .from(schema.devices)
      .where(eq(schema.devices.userUuid, owner.uuid))
    const byId = new Map(remaining.map((r) => [r.uuid, r.uk]))
    expect(byId.get(devIds[0] as string)).toBeNull()
    expect(byId.get(devIds[COUNT - 1] as string)).toBeNull()
  })

  it('denies >100 organisation auth requests (org-auth-requests.ts:65)', async () => {
    const db = createDb(env.DB)
    const org = await createOrg(owner, 'Chunk AuthReq')
    await enableRecoveryPolicy(owner, org.id)
    const member = await actor('chunk-authreq-member@example.com')
    const now = Date.now()
    await db.insert(schema.usersOrganizations).values({
      uuid: crypto.randomUUID(),
      userUuid: member.uuid,
      organizationUuid: org.id,
      atype: Role.User,
      status: Status.Confirmed,
      akey: '4.key',
      resetPasswordKey: '4.reset',
      createdAt: now,
      updatedAt: now,
    })

    const reqIds = ids(COUNT)
    // Put real pending auth requests at the start and end of the 120-ID list.
    for (const reqUuid of [reqIds[0] as string, reqIds[COUNT - 1] as string]) {
      await db.insert(schema.authRequests).values({
        uuid: reqUuid,
        userUuid: member.uuid,
        type: 2,
        publicKey: 'pub',
        accessCodeHash: 'hash',
        requestDeviceIdentifier: 'dev-1',
        requestDeviceType: 9,
        createdAt: now,
      })
    }

    const res = await owner.call(`/api/organizations/${org.id}/auth-requests/deny`, 'POST', {
      ids: reqIds,
    })
    expect(res.status).toBe(200)

    const [first] = await db
      .select({ approved: schema.authRequests.approved })
      .from(schema.authRequests)
      .where(eq(schema.authRequests.uuid, reqIds[0] as string))
    const [last] = await db
      .select({ approved: schema.authRequests.approved })
      .from(schema.authRequests)
      .where(eq(schema.authRequests.uuid, reqIds[COUNT - 1] as string))
    expect(first?.approved).toBe(false)
    expect(last?.approved).toBe(false)
  })

  it('updates bulk collections for >100 ciphers and >100 collections (org-ciphers.ts:739,761)', async () => {
    const db = createDb(env.DB)
    const org = await createOrg(owner, 'Chunk Bulk Ciphers')
    const now = Date.now()

    const [defaultCol] = await db
      .select({ uuid: schema.collections.uuid })
      .from(schema.collections)
      .where(eq(schema.collections.organizationUuid, org.id))
      .limit(1)
    const defaultColId = defaultCol?.uuid as string

    // 1. 120 ciphers added to and removed from a collection (hits line 761).
    const cipherIds = ids(COUNT)
    await runBatch(
      db,
      cipherIds.map((uuid) =>
        db.insert(schema.ciphers).values({
          uuid,
          organizationUuid: org.id,
          atype: 1,
          name: '2.name',
          data: '{}',
          createdAt: now,
          updatedAt: now,
        }),
      ),
    )

    const addRes = await owner.call('/api/ciphers/bulk-collections', 'POST', {
      organizationId: org.id,
      cipherIds,
      collectionIds: [defaultColId],
      removeCollections: false,
    })
    expect(addRes.status).toBe(200)

    const remCiphersRes = await owner.call('/api/ciphers/bulk-collections', 'POST', {
      organizationId: org.id,
      cipherIds,
      collectionIds: [defaultColId],
      removeCollections: true,
    })
    expect(remCiphersRes.status).toBe(200)

    // 2. 120 collections removed from one cipher (hits line 739).
    const colIds = ids(COUNT)
    await runBatch(
      db,
      colIds.map((uuid) =>
        db.insert(schema.collections).values({
          uuid,
          organizationUuid: org.id,
          name: '2.c',
          createdAt: now,
          updatedAt: now,
        }),
      ),
    )
    const targetCipher = cipherIds[0] as string
    await runBatch(
      db,
      colIds.map((collectionUuid) =>
        db.insert(schema.ciphersCollections).values({ cipherUuid: targetCipher, collectionUuid }),
      ),
    )
    const remColsRes = await owner.call('/api/ciphers/bulk-collections', 'POST', {
      organizationId: org.id,
      cipherIds: [targetCipher],
      collectionIds: colIds,
      removeCollections: true,
    })
    expect(remColsRes.status).toBe(200)
    const linksLeft = await db
      .select()
      .from(schema.ciphersCollections)
      .where(eq(schema.ciphersCollections.cipherUuid, targetCipher))
    expect(linksLeft).toHaveLength(0)
  })

  it('handles >100 IDs across Secrets Manager routes (secrets-manager.ts)', async () => {
    const db = createDb(env.DB)
    const org = await createOrg(owner, 'Chunk SM')
    const now = Date.now()

    // Create 120 service accounts, 120 projects, 120 groups and 120 SM-enabled members.
    const saIds = ids(COUNT)
    const projIds = ids(COUNT)
    const groupIds = ids(COUNT)
    const memberIds = ids(COUNT)
    const userIds = ids(COUNT)

    await runBatch(
      db,
      saIds.map((uuid) =>
        db.insert(schema.smServiceAccounts).values({
          uuid,
          organizationUuid: org.id,
          name: '2.sa',
          createdAt: now,
          updatedAt: now,
        }),
      ),
    )
    await runBatch(
      db,
      projIds.map((uuid) =>
        db.insert(schema.smProjects).values({
          uuid,
          organizationUuid: org.id,
          name: '2.proj',
          createdAt: now,
          updatedAt: now,
        }),
      ),
    )
    await runBatch(
      db,
      groupIds.map((uuid, i) =>
        db.insert(schema.groups).values({
          uuid,
          organizationUuid: org.id,
          name: `SM Group ${i}`,
          accessAll: false,
          createdAt: now,
          updatedAt: now,
        }),
      ),
    )
    await runBatch(
      db,
      userIds.map((uuid, i) =>
        db.insert(schema.users).values({
          uuid,
          email: `chunk-sm-${i}-${uuid}@example.com`,
          name: `SM User ${i}`,
          passwordHash: 'h',
          salt: 's',
          passwordIterations: 600000,
          akey: '2.key',
          securityStamp: uuid,
          createdAt: now,
          updatedAt: now,
        }),
      ),
    )
    await runBatch(
      db,
      memberIds.map((uuid, i) =>
        db.insert(schema.usersOrganizations).values({
          uuid,
          userUuid: userIds[i] as string,
          organizationUuid: org.id,
          atype: Role.User,
          status: Status.Confirmed,
          akey: '4.k',
          accessSecretsManager: true,
          createdAt: now,
          updatedAt: now,
        }),
      ),
    )

    // Add a secret in projIds[0] and grant saIds[0] and saIds[COUNT-1] read on projIds[0].
    const secret = await owner.json(`/api/organizations/${org.id}/secrets`, 'POST', {
      key: '2.k',
      value: '2.v',
      note: '',
      projectIds: [projIds[0] as string],
    })

    // 1. PUT /api/projects/:id/access-policies/people and /service-accounts with 120 users,
    //    120 groups, and 120 service accounts (hits validateGrantees lines 304, 315, 323).
    const grantPeopleRes = await owner.call(
      `/api/projects/${projIds[0]}/access-policies/people`,
      'PUT',
      {
        userAccessPolicyRequests: memberIds.map((granteeId) => ({
          granteeId,
          read: true,
          write: false,
        })),
        groupAccessPolicyRequests: groupIds.map((granteeId) => ({
          granteeId,
          read: true,
          write: false,
        })),
      },
    )
    expect(grantPeopleRes.status).toBe(200)

    const grantSaRes = await owner.call(
      `/api/projects/${projIds[0]}/access-policies/service-accounts`,
      'PUT',
      {
        serviceAccountAccessPolicyRequests: saIds.map((granteeId) => ({
          granteeId,
          read: true,
          write: false,
        })),
      },
    )
    expect(grantSaRes.status).toBe(200)

    // 2. GET /api/organizations/:orgId/service-accounts?includeAccessToSecrets=true
    //    (hits accessToSecrets line 723 with 120 service accounts).
    const saListRes = await owner.call(
      `/api/organizations/${org.id}/service-accounts?includeAccessToSecrets=true`,
    )
    expect(saListRes.status).toBe(200)
    const saListBody = (await saListRes.json()) as {
      data: { id: string; accessToSecrets: number }[]
    }
    expect(saListBody.data).toHaveLength(COUNT)
    expect(saListBody.data.find((x) => x.id === saIds[0])?.accessToSecrets).toBe(1)
    expect(saListBody.data.find((x) => x.id === saIds[COUNT - 1])?.accessToSecrets).toBe(1)

    // 3. Replace policies again when >100 existing policies must be deleted
    //    (hits replacePolicies delete at line 365).
    const clearPeopleRes = await owner.call(
      `/api/projects/${projIds[0]}/access-policies/people`,
      'PUT',
      { userAccessPolicyRequests: [], groupAccessPolicyRequests: [] },
    )
    expect(clearPeopleRes.status).toBe(200)
    const clearSaRes = await owner.call(
      `/api/projects/${projIds[0]}/access-policies/service-accounts`,
      'PUT',
      { serviceAccountAccessPolicyRequests: [] },
    )
    expect(clearSaRes.status).toBe(200)

    // 4. PUT /api/service-accounts/:id/granted-policies with 120 projects (hits line 1232).
    const saGrantedRes = await owner.call(
      `/api/service-accounts/${saIds[0]}/granted-policies`,
      'PUT',
      {
        projectGrantedPolicyRequests: projIds.map((grantedId) => ({
          grantedId,
          read: true,
          write: false,
        })),
      },
    )
    expect(saGrantedRes.status).toBe(200)

    // 5. POST /api/service-accounts/:id/access-tokens/revoke with 120 token IDs (hits line 956).
    const tokenIds = ids(COUNT)
    await runBatch(
      db,
      tokenIds.map((uuid) =>
        db.insert(schema.smAccessTokens).values({
          uuid,
          serviceAccountUuid: saIds[0] as string,
          name: '2.tok',
          clientSecretHash: 'hash',
          encryptedPayload: '2.payload',
          key: '2.k',
          createdAt: now,
          updatedAt: now,
        }),
      ),
    )
    const revokeRes = await owner.call(
      `/api/service-accounts/${saIds[0]}/access-tokens/revoke`,
      'POST',
      { ids: tokenIds },
    )
    expect(revokeRes.status).toBe(200)
    const tokensLeft = await db
      .select()
      .from(schema.smAccessTokens)
      .where(eq(schema.smAccessTokens.serviceAccountUuid, saIds[0] as string))
    expect(tokensLeft).toHaveLength(0)

    // 6. POST /api/secret-versions/delete with 120 version IDs (hits line 1670).
    const versionIds = ids(COUNT)
    await runBatch(
      db,
      versionIds.map((uuid, i) =>
        db.insert(schema.smSecretVersions).values({
          uuid,
          secretUuid: secret.id,
          value: `2.v${i}`,
          versionDate: now + i,
        }),
      ),
    )
    const delVerRes = await owner.call('/api/secret-versions/delete', 'POST', versionIds)
    expect(delVerRes.status).toBe(200)
    const versionsLeft = await db
      .select()
      .from(schema.smSecretVersions)
      .where(eq(schema.smSecretVersions.secretUuid, secret.id))
    expect(versionsLeft).toHaveLength(0)
  })

  it('resolves >100 mapped Secrets Manager secrets for GitHub sync (sm-decrypt.ts:276)', async () => {
    const db = createDb(env.DB)
    const org = await createOrg(owner, 'Chunk GH Decrypt')
    const now = Date.now()
    const orgKey = Uint8Array.from({ length: 64 }, (_, i) => (i + 1) & 0xff)

    const saId = crypto.randomUUID()
    const projId = crypto.randomUUID()
    const secretIds = ids(COUNT)

    await runBatch(db, [
      db.insert(schema.smServiceAccounts).values({
        uuid: saId,
        organizationUuid: org.id,
        name: '2.sa',
        createdAt: now,
        updatedAt: now,
      }),
      db.insert(schema.smProjects).values({
        uuid: projId,
        organizationUuid: org.id,
        name: '2.proj',
        createdAt: now,
        updatedAt: now,
      }),
      db.insert(schema.smAccessPolicies).values({
        uuid: crypto.randomUUID(),
        organizationUuid: org.id,
        serviceAccountUuid: saId,
        grantedProjectUuid: projId,
        read: true,
        write: false,
        createdAt: now,
        updatedAt: now,
      }),
    ])

    // Populate actual secrets for the first and last mapped IDs (across chunk boundary).
    for (const [idx, secretUuid] of [
      [0, secretIds[0] as string],
      [COUNT - 1, secretIds[COUNT - 1] as string],
    ] as const) {
      await runBatch(db, [
        db.insert(schema.smSecrets).values({
          uuid: secretUuid,
          organizationUuid: org.id,
          key: await encryptType2(`KEY_${idx}`, orgKey),
          value: await encryptType2(`VAL_${idx}`, orgKey),
          note: '',
          createdAt: now,
          updatedAt: now,
        }),
        db.insert(schema.smSecretsProjects).values({
          secretUuid,
          projectUuid: projId,
        }),
      ])
    }

    const mappings = secretIds.map((secretId, i) => ({
      kind: 'secret' as const,
      targetName: `S_${i}`,
      secretId,
    }))
    const resolved = await resolveMappedSmSecrets(
      db,
      org.id,
      { serviceAccountUuid: saId, accessTokenUuid: crypto.randomUUID(), orgKey },
      mappings,
    )
    expect(resolved).toHaveLength(COUNT)
    expect(resolved[0]).toMatchObject({ secret: { value: 'VAL_0' } })
    expect(resolved[COUNT - 1]).toMatchObject({ secret: { value: `VAL_${COUNT - 1}` } })
  })

  it('loads >100 enrolled members for account recovery (orgs/recovery.ts:115,131,192)', async () => {
    const db = createDb(env.DB)
    const org = await createOrg(owner, 'Chunk Recovery')
    const otherOrg = await createOrg(owner, 'Chunk Recovery Other')
    await enableRecoveryPolicy(owner, org.id)
    const now = Date.now()

    const userIds = ids(COUNT)
    const memberIds = ids(COUNT)
    await runBatch(
      db,
      userIds.map((uuid, i) =>
        db.insert(schema.users).values({
          uuid,
          email: `chunk-rec-${i}-${uuid}@example.com`,
          name: `Rec User ${i}`,
          passwordHash: 'h',
          salt: 's',
          passwordIterations: 600000,
          akey: '2.key',
          securityStamp: uuid,
          createdAt: now,
          updatedAt: now,
        }),
      ),
    )
    await runBatch(
      db,
      memberIds.map((uuid, i) =>
        db.insert(schema.usersOrganizations).values({
          uuid,
          userUuid: userIds[i] as string,
          organizationUuid: org.id,
          atype: Role.User,
          status: Status.Confirmed,
          akey: '4.k',
          resetPasswordKey: '4.reset',
          createdAt: now,
          updatedAt: now,
        }),
      ),
    )
    // Put the last user in a second org so unrecoverableMembers excludes them across the chunk boundary.
    await db.insert(schema.usersOrganizations).values({
      uuid: crypto.randomUUID(),
      userUuid: userIds[COUNT - 1] as string,
      organizationUuid: otherOrg.id,
      atype: Role.User,
      status: Status.Confirmed,
      akey: '4.k',
      createdAt: now,
      updatedAt: now,
    })

    const res = await owner.call(
      `/api/organizations/${org.id}/users/account-recovery-details`,
      'POST',
      { ids: memberIds },
    )
    expect(res.status).toBe(200)
    const body = (await res.json()) as { data: { organizationUserId: string }[] }
    expect(body.data).toHaveLength(COUNT - 1)
    expect(body.data.some((d) => d.organizationUserId === memberIds[COUNT - 1])).toBe(false)
  })

  it('expires >100 stale federation queued shares (federation/peer-admin.ts:86)', async () => {
    const db = createDb(env.DB)
    const org = await createOrg(owner, 'Chunk Federation')
    const now = Date.now()
    const staleAt = now - 10 * 24 * 3_600_000
    const peerUuid = crypto.randomUUID()
    const shareIds = ids(COUNT)

    const [orgCol] = await db
      .select({ uuid: schema.collections.uuid })
      .from(schema.collections)
      .where(eq(schema.collections.organizationUuid, org.id))
      .limit(1)

    await runBatch(
      db,
      shareIds.map((uuid, i) =>
        db.insert(schema.federationQueuedShares).values({
          uuid,
          peerUuid,
          peerDomain: 'peer.example.com',
          organizationUuid: org.id,
          collectionUuid: orgCol?.uuid as string,
          email: `queued-${i}-${uuid}@example.com`,
          requestedBy: owner.uuid,
          status: 'queued',
          createdAt: staleAt,
          updatedAt: staleAt,
        }),
      ),
    )

    await expireWorkspaceRequests(env, now)

    const rows = await db
      .select({
        uuid: schema.federationQueuedShares.uuid,
        status: schema.federationQueuedShares.status,
      })
      .from(schema.federationQueuedShares)
      .where(eq(schema.federationQueuedShares.peerUuid, peerUuid))
    expect(rows).toHaveLength(COUNT)
    expect(rows.every((r) => r.status === 'expired')).toBe(true)
  })
})
