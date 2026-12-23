import { env } from 'cloudflare:workers'
import { eq } from 'drizzle-orm'
import { expect, it } from 'vitest'
import { createDb, schema } from '../src/db'
import { scheduled } from '../src/scheduled'
import { purgeExpired } from '../src/vault/purge'
import { authed, createSession } from './helpers'

const DAY = 24 * 60 * 60 * 1000

async function createCipher(token: string, name: string): Promise<string> {
  const res = await authed('/api/ciphers', token, 'POST', {
    type: 1,
    name,
    login: { username: '2.u', password: '2.p' },
  })
  expect(res.status).toBe(200)
  return ((await res.json()) as { id: string }).id
}

async function attachBlob(token: string, cipherId: string): Promise<{ id: string; key: string }> {
  const slotRes = await authed(`/api/ciphers/${cipherId}/attachment/v2`, token, 'POST', {
    fileName: '2.file',
    fileSize: 4,
    key: '2.key',
  })
  expect(slotRes.status).toBe(200)
  const slot = (await slotRes.json()) as { attachmentId: string }
  const key = `attachments/${cipherId}/${slot.attachmentId}`
  await env.ATTACHMENTS.put(key, new Uint8Array([1, 2, 3, 4]))
  await createDb(env.DB)
    .update(schema.attachments)
    .set({ uploadedAt: Date.now() })
    .where(eq(schema.attachments.id, slot.attachmentId))
  return { id: slot.attachmentId, key }
}

it('permanently deletes trashed personal and org ciphers older than 30 days with attachments and R2 objects', async () => {
  const email = `trash-purge-${crypto.randomUUID().slice(0, 8)}@example.com`
  const s = await createSession(email)
  const db = createDb(env.DB)
  await db
    .update(schema.users)
    .set({ verifiedAt: Date.now(), instanceRole: 'admin' })
    .where(eq(schema.users.email, email))

  const oldId = await createCipher(s.access_token, '2.old-trashed')
  const recentId = await createCipher(s.access_token, '2.recent-trashed')
  const liveId = await createCipher(s.access_token, '2.live')

  const oldAtt = await attachBlob(s.access_token, oldId)
  const recentAtt = await attachBlob(s.access_token, recentId)
  const liveAtt = await attachBlob(s.access_token, liveId)

  // Soft-delete oldId and recentId
  expect(
    (await authed('/api/ciphers/delete', s.access_token, 'PUT', { ids: [oldId, recentId] })).status,
  ).toBe(200)

  const now = Date.now()
  // Backdate oldId to 31 days ago, recentId to 29 days ago
  await db
    .update(schema.ciphers)
    .set({ deletedAt: now - 31 * DAY })
    .where(eq(schema.ciphers.uuid, oldId))
  await db
    .update(schema.ciphers)
    .set({ deletedAt: now - 29 * DAY })
    .where(eq(schema.ciphers.uuid, recentId))

  const [beforeUser] = await db
    .select({ updatedAt: schema.users.updatedAt })
    .from(schema.users)
    .innerJoin(schema.ciphers, eq(schema.ciphers.userUuid, schema.users.uuid))
    .where(eq(schema.ciphers.uuid, oldId))

  const result = await purgeExpired(env, now)
  expect(result.ciphers).toBeGreaterThanOrEqual(1)

  // Expired trashed cipher, attachment row, and R2 blob are permanently gone
  expect(await db.select().from(schema.ciphers).where(eq(schema.ciphers.uuid, oldId))).toHaveLength(
    0,
  )
  expect(
    await db.select().from(schema.attachments).where(eq(schema.attachments.id, oldAtt.id)),
  ).toHaveLength(0)
  expect(await env.ATTACHMENTS.head(oldAtt.key)).toBeNull()

  // Recently trashed and live ciphers remain intact with their attachments and R2 blobs
  expect(
    await db.select().from(schema.ciphers).where(eq(schema.ciphers.uuid, recentId)),
  ).toHaveLength(1)
  expect(await env.ATTACHMENTS.head(recentAtt.key)).not.toBeNull()
  expect(
    await db.select().from(schema.ciphers).where(eq(schema.ciphers.uuid, liveId)),
  ).toHaveLength(1)
  expect(await env.ATTACHMENTS.head(liveAtt.key)).not.toBeNull()

  // User revision date was bumped so clients drop the purged item on next sync
  const [afterUser] = await db
    .select({ updatedAt: schema.users.updatedAt })
    .from(schema.users)
    .innerJoin(schema.ciphers, eq(schema.ciphers.userUuid, schema.users.uuid))
    .where(eq(schema.ciphers.uuid, liveId))
  expect(afterUser?.updatedAt).toBeGreaterThan(beforeUser?.updatedAt ?? 0)

  // Organisation cipher trashed > 30 days ago is also purged with its attachment and R2 blob
  const orgRes = await authed('/api/organizations', s.access_token, 'POST', {
    name: 'Trash Org',
    billingEmail: 'billing@example.com',
    key: '2.org-key',
    collectionName: '2.default',
    keys: { publicKey: 'pub', encryptedPrivateKey: '2.priv' },
  })
  expect(orgRes.status).toBe(200)
  const org = (await orgRes.json()) as { id: string }
  const colsRes = await authed(`/api/organizations/${org.id}/collections`, s.access_token)
  const cols = (await colsRes.json()) as { data: { id: string }[] }
  const firstCol = cols.data[0]
  if (!firstCol) throw new Error('expected default collection')
  const orgCipherRes = await authed('/api/ciphers/create', s.access_token, 'POST', {
    cipher: {
      type: 1,
      organizationId: org.id,
      name: '2.org-old-trashed',
      login: { username: '2.u', password: '2.p' },
    },
    collectionIds: [firstCol.id],
  })
  expect(orgCipherRes.status).toBe(200)
  const orgCipherId = ((await orgCipherRes.json()) as { id: string }).id
  const orgAtt = await attachBlob(s.access_token, orgCipherId)
  await db
    .update(schema.ciphers)
    .set({ deletedAt: now - 32 * DAY })
    .where(eq(schema.ciphers.uuid, orgCipherId))

  const orgResult = await purgeExpired(env, now)
  expect(orgResult.ciphers).toBeGreaterThanOrEqual(1)
  expect(
    await db.select().from(schema.ciphers).where(eq(schema.ciphers.uuid, orgCipherId)),
  ).toHaveLength(0)
  expect(
    await db.select().from(schema.attachments).where(eq(schema.attachments.id, orgAtt.id)),
  ).toHaveLength(0)
  expect(await env.ATTACHMENTS.head(orgAtt.key)).toBeNull()
})

it('runs trash purge on the hourly scheduled trigger', async () => {
  const s = await createSession(`trash-cron-${crypto.randomUUID().slice(0, 8)}@example.com`)
  const db = createDb(env.DB)
  const cipherId = await createCipher(s.access_token, '2.cron-old')
  await db
    .update(schema.ciphers)
    .set({ deletedAt: Date.now() - 35 * DAY })
    .where(eq(schema.ciphers.uuid, cipherId))

  await scheduled(
    { cron: '17 * * * *', scheduledTime: Date.now(), noRetry() {} } as ScheduledController,
    env,
    { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext,
  )

  expect(
    await db.select().from(schema.ciphers).where(eq(schema.ciphers.uuid, cipherId)),
  ).toHaveLength(0)
})
