import { env } from 'cloudflare:workers'
import { eq } from 'drizzle-orm'
import { expect, it } from 'vitest'
import { createDb, schema } from '../src/db'
import { notifyAdminsOfRequest } from '../src/federation/queued-shares'
import { resyncAll } from '../src/federation/replica'
import { listNotifications } from '../src/notifications/center'
import { orgApiKey } from './org-api-helpers'
import { actor, addMember, createOrg } from './org-helpers'

function spyDb(base: D1Database) {
  const queries: string[] = []
  const proxy = new Proxy(base, {
    get(target, prop, receiver) {
      if (prop === 'prepare') {
        return (sql: string) => {
          queries.push(sql)
          return target.prepare(sql)
        }
      }
      const value = Reflect.get(target, prop, receiver)
      return typeof value === 'function' ? value.bind(target) : value
    },
  })
  return { db: proxy, queries }
}

it('pushes notification read/deleted filters and pagination into SQL', async () => {
  const suffix = crypto.randomUUID().slice(0, 8)
  const user = await actor(`notif-f41-${suffix}@example.com`)
  const db = createDb(env.DB)
  const now = Date.now()
  const ids: string[] = []
  for (let i = 0; i < 5; i++) {
    const id = crypto.randomUUID()
    ids.push(id)
    await db.insert(schema.notifications).values({
      uuid: id,
      userUuid: user.uuid,
      organizationUuid: null,
      taskUuid: null,
      priority: 1,
      title: `n-${i}`,
      body: `body-${i}`,
      createdAt: now + i * 1000,
      updatedAt: now + i * 1000,
    })
  }
  // Mark one read and one deleted.
  await db.insert(schema.notificationStatus).values([
    { notificationUuid: ids[0] as string, userUuid: user.uuid, readAt: now, deletedAt: null },
    { notificationUuid: ids[1] as string, userUuid: user.uuid, readAt: null, deletedAt: now },
  ])

  const { db: spied, queries } = spyDb(env.DB)
  const page1 = await listNotifications(createDb(spied), user.uuid, {
    read: false,
    deleted: false,
    page: 1,
    pageSize: 2,
  })
  expect(page1.data).toHaveLength(2)
  expect(page1.continuationToken).toBe('2')

  const notifQuery = queries.find((q) => /from "notifications"/i.test(q))
  expect(notifQuery).toBeDefined()
  expect(notifQuery).toMatch(/\blimit\b/i)
  expect(notifQuery).toMatch(/read_at/i)
  expect(notifQuery).toMatch(/deleted_at/i)

  const { db: spied2, queries: queries2 } = spyDb(env.DB)
  const page2 = await listNotifications(createDb(spied2), user.uuid, {
    read: false,
    deleted: false,
    page: 2,
    pageSize: 2,
  })
  expect(page2.data).toHaveLength(1)
  expect(page2.continuationToken).toBeNull()
  const notifQuery2 = queries2.find((q) => /from "notifications"/i.test(q))
  expect(notifQuery2).toMatch(/\blimit\b/i)
  expect(notifQuery2).toMatch(/\boffset\b/i)

  // Oversized continuationToken outside Number.isSafeInteger returns empty 200 safely (no 500).
  const huge = await user.call('/api/notifications?continuationToken=99999999999999999999')
  expect(huge.status).toBe(200)
  expect(await huge.json()).toEqual({ object: 'list', data: [], continuationToken: null })
})

it('paginates SCIM Users and Groups in SQL and avoids loading all org users per group', async () => {
  const suffix = crypto.randomUUID().slice(0, 8)
  const owner = await actor(`scim-f41-owner-${suffix}@example.com`)
  const m1 = await actor(`scim-f41-m1-${suffix}@example.com`)
  const m2 = await actor(`scim-f41-m2-${suffix}@example.com`)
  const m3 = await actor(`scim-f41-m3-${suffix}@example.com`)
  const org = await createOrg(owner, 'SCIM F41 Org')
  const m1Id = await addMember(owner, org.id, m1, { type: 2 })
  await addMember(owner, org.id, m2, { type: 2 })
  await addMember(owner, org.id, m3, { type: 2 })

  const group1 = await owner.json(`/api/organizations/${org.id}/groups`, 'POST', {
    name: 'Alpha',
    accessAll: false,
    externalId: 'ext-alpha',
    collections: [],
    users: [m1Id],
  })
  await owner.json(`/api/organizations/${org.id}/groups`, 'POST', {
    name: 'Beta',
    accessAll: false,
    externalId: 'ext-beta',
    collections: [],
    users: [],
  })

  // Enable SCIM and obtain key
  const scimKey = await orgApiKey(owner, org.id, 2)
  await owner.json(`/api/organizations/${org.id}/scim-config`, 'PUT', {
    enabled: true,
    provider: 1,
  })
  expect(scimKey).toBeTruthy()

  // Spy DB on GET /scim/v2/Users?startIndex=2&count=2
  const { db: spiedUsers, queries: userQueries } = spyDb(env.DB)
  const { app } = await import('../src/index')
  const usersResp = await app.fetch(
    new Request(`http://localhost/scim/v2/${org.id}/Users?startIndex=2&count=2`, {
      headers: { Authorization: `Bearer ${scimKey}` },
    }),
    { ...env, DB: spiedUsers },
  )
  expect(usersResp.status).toBe(200)
  const usersBody = (await usersResp.json()) as {
    totalResults: number
    itemsPerPage: number
    Resources: unknown[]
  }
  expect(usersBody.totalResults).toBe(4)
  expect(usersBody.itemsPerPage).toBe(2)
  expect(usersBody.Resources).toHaveLength(2)
  expect(
    userQueries.some((q) => /from "users_organizations"/i.test(q) && /\blimit\b/i.test(q)),
  ).toBe(true)

  // Spy DB on GET /scim/v2/Groups/:id -> should NOT query all users_organizations for the org
  const { db: spiedGroup, queries: groupQueries } = spyDb(env.DB)
  const groupResp = await app.fetch(
    new Request(`http://localhost/scim/v2/${org.id}/Groups/${group1.id}`, {
      headers: { Authorization: `Bearer ${scimKey}` },
    }),
    { ...env, DB: spiedGroup },
  )
  expect(groupResp.status).toBe(200)
  const groupBody = (await groupResp.json()) as { members: { value: string }[] }
  expect(groupBody.members.map((m) => m.value)).toEqual([m1Id])
  // The users_organizations query must filter by the referenced member UUIDs (not unbounded org scan)
  const uoQuery = groupQueries.find((q) => /from "users_organizations"/i.test(q))
  expect(uoQuery).toBeDefined()
  expect(uoQuery).toMatch(/users_organizations"\."uuid" in/i)
})

it('filters instance admins in SQL when notifying about a workspace request', async () => {
  const { db: spied, queries } = spyDb(env.DB)
  const now = Date.now()
  await notifyAdminsOfRequest(
    { ...env, DB: spied, ADMIN_ENABLED: 'true', ADMIN_EMAILS: 'owner@example.com' },
    {
      uuid: crypto.randomUUID(),
      instanceId: crypto.randomUUID(),
      domain: 'peer.example.com',
      publicKey: 'k',
      fingerprint: '0'.repeat(64),
      protocolVersion: 1,
      status: 'pending',
      localApproved: false,
      remoteApproved: false,
      lastSeenAt: null,
      lastError: null,
      requestedBy: null,
      acceptedAutomatically: false,
      approvedBy: null,
      incoming: false,
      createdAt: now,
      updatedAt: now,
    },
    'requester@example.com',
  )
  const usersQuery = queries.find((q) => /from "users"/i.test(q))
  expect(usersQuery).toBeDefined()
  expect(usersQuery).toMatch(/\bwhere\b/i)
  expect(usersQuery).toMatch(/instance_role/i)
})

it('resumes federation resync from a stored cursor so tail users are not starved', async () => {
  const suffix = crypto.randomUUID().slice(0, 8)
  const u1 = await actor(`fed-f41-1-${suffix}@example.com`)
  const u2 = await actor(`fed-f41-2-${suffix}@example.com`)
  const u3 = await actor(`fed-f41-3-${suffix}@example.com`)
  const sortedUuids = [u1.uuid, u2.uuid, u3.uuid].sort()

  const db = createDb(env.DB)
  const now = Date.now()
  const peerId = crypto.randomUUID()
  await db.insert(schema.federationPeers).values({
    uuid: peerId,
    instanceId: crypto.randomUUID(),
    domain: `peer-${suffix}.example.com`,
    publicKey: 'k',
    fingerprint: 'a'.repeat(64),
    protocolVersion: 1,
    status: 'active',
    localApproved: true,
    remoteApproved: true,
    createdAt: now,
    updatedAt: now,
  })
  for (const uid of sortedUuids) {
    await db.insert(schema.federationReplicaOrgs).values({
      userUuid: uid,
      organizationUuid: crypto.randomUUID(),
      peerUuid: peerId,
      profileJson: '{}',
      collectionsJson: '[]',
      policiesJson: '[]',
      revisionDate: now,
      syncedAt: now,
    })
  }

  // Simulate a budget that allows only 1 user per run (each sync call fails quickly on fetch,
  // or takes ~0ms if we advance the clock). Verify cursor advances across runs!
  const visited: string[] = []
  const origNow = Date.now
  let fakeNow = origNow()
  Date.now = () => fakeNow

  const { db: spied, queries } = spyDb(env.DB)
  try {
    // Spy on user loads to see which users are visited and advance fake clock after each user load
    // so only 1 user fits in a 50ms budget per run.
    const timedDb = new Proxy(spied, {
      get(target, prop, receiver) {
        if (prop === 'prepare') {
          return (sql: string) => {
            const stmt = target.prepare(sql)
            if (/from "users" where "users"\."uuid" =/i.test(sql)) {
              const origBind = stmt.bind.bind(stmt)
              stmt.bind = (...args: unknown[]) => {
                if (typeof args[0] === 'string' && sortedUuids.includes(args[0])) {
                  visited.push(args[0])
                  fakeNow += 25_000
                }
                return origBind(...args)
              }
            }
            return stmt
          }
        }
        const value = Reflect.get(target, prop, receiver)
        return typeof value === 'function' ? value.bind(target) : value
      },
    })

    // Run 1, 2, 3 with tight 50ms budget: each run processes 1 user, advancing the cursor
    // so all 3 sorted users (including the tail user) are reached in 3 runs!
    for (let run = 0; run < 3; run++) {
      await resyncAll({ ...env, DB: timedDb }, 50)
    }
  } finally {
    Date.now = origNow
    await db.delete(schema.federationPeers).where(eq(schema.federationPeers.uuid, peerId))
  }

  expect(visited).toEqual(sortedUuids)
  expect(queries.length).toBeGreaterThan(0)
})
