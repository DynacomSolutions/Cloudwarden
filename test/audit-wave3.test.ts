import { SELF } from 'cloudflare:test'
import { env } from 'cloudflare:workers'
import { describe, expect, it } from 'vitest'
import { app } from '../src/index'
import { EventType } from '../src/orgs/constants'
import { STALE_MESSAGE } from '../src/vault/ciphers'
import { BASE, waitFor } from './helpers'
import { bearer, orgApiKey, raw } from './org-api-helpers'
import { type Actor, actor, addMember, createOrg, loginCipher } from './org-helpers'

const uploadMultipart = (
  url: string,
  token: string,
  bytes: Uint8Array,
  fields: Record<string, string> = {},
  fileName = '2.enc-name',
) => {
  const fd = new FormData()
  for (const [k, v] of Object.entries(fields)) fd.append(k, v)
  fd.append('data', new Blob([bytes]), fileName)
  return SELF.fetch(url, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
    body: fd,
  })
}

const reserveAttachment = async (who: Actor, cipherId: string, size: number, admin = false) => {
  const res = await who.call(`/api/ciphers/${cipherId}/attachment/v2`, 'POST', {
    fileName: '2.fname',
    key: '2.fkey',
    fileSize: size,
    adminRequest: admin,
  })
  return { status: res.status, body: (await res.json()) as Record<string, any> }
}

const createOrgItem = async (who: Actor, orgId: string, collectionId: string, name = '2.item') =>
  who.json('/api/ciphers/create', 'POST', {
    cipher: loginCipher(name, { organizationId: orgId }),
    collectionIds: [collectionId],
  })

describe('Audit Wave 3: F-08 strict admin access hardening', () => {
  it('allows only owners to change allowAdminAccessToAllCollectionItems and logs events', async () => {
    const owner = await actor('w3-f08-owner@example.com')
    const admin = await actor('w3-f08-admin@example.com')
    const { id: orgId } = await createOrg(owner)
    await addMember(owner, orgId, admin, { type: 1 })

    const base = {
      limitCollectionCreation: true,
      limitCollectionDeletion: true,
      limitItemDeletion: false,
      allowAdminAccessToAllCollectionItems: false,
    }

    // Owner can turn allowAdminAccessToAllCollectionItems off.
    const offRes = await owner.call(
      `/api/organizations/${orgId}/collection-management`,
      'PUT',
      base,
    )
    expect(offRes.status).toBe(200)

    const eventsAfterOff = await env.DB.prepare(
      'select event_type from events where organization_uuid = ?1',
    )
      .bind(orgId)
      .all<{ event_type: number }>()
    const typesAfterOff = eventsAfterOff.results.map((r) => r.event_type)
    expect(typesAfterOff).toContain(EventType.OrganizationCollectionManagementUpdated)
    expect(typesAfterOff).toContain(
      EventType.OrganizationAllowAdminAccessToAllCollectionItemsDisabled,
    )

    // Admin cannot turn allowAdminAccessToAllCollectionItems back on.
    const adminToggle = await admin.call(
      `/api/organizations/${orgId}/collection-management`,
      'PUT',
      {
        ...base,
        allowAdminAccessToAllCollectionItems: true,
      },
    )
    expect(adminToggle.status).toBe(403)
    const orgRow = await env.DB.prepare(
      'select allow_admin_access_all_items from organizations where uuid = ?1',
    )
      .bind(orgId)
      .first<{ allow_admin_access_all_items: number }>()
    expect(orgRow?.allow_admin_access_all_items).toBe(0)

    // Admin can still update the other settings when allowAdminAccessToAllCollectionItems is unchanged.
    const adminOther = await admin.call(
      `/api/organizations/${orgId}/collection-management`,
      'PUT',
      {
        ...base,
        limitCollectionCreation: false,
      },
    )
    expect(adminOther.status).toBe(200)

    // Owner can turn it back on and the enable event is logged.
    const onRes = await owner.call(`/api/organizations/${orgId}/collection-management`, 'PUT', {
      ...base,
      limitCollectionCreation: false,
      allowAdminAccessToAllCollectionItems: true,
    })
    expect(onRes.status).toBe(200)
    const eventsAfterOn = await env.DB.prepare(
      'select event_type from events where organization_uuid = ?1',
    )
      .bind(orgId)
      .all<{ event_type: number }>()
    expect(eventsAfterOn.results.map((r) => r.event_type)).toContain(
      EventType.OrganizationAllowAdminAccessToAllCollectionItemsEnabled,
    )
  })

  it('closes both attachment and collection self-grant bypasses when allowAdminAccessToAllCollectionItems is off', async () => {
    const owner = await actor('w3-f08b-owner@example.com')
    const admin = await actor('w3-f08b-admin@example.com')
    const { id: orgId, defaultCollectionId } = await createOrg(owner)
    const adminMemberId = await addMember(owner, orgId, admin, { type: 1 })
    const item = await createOrgItem(owner, orgId, defaultCollectionId, '2.secret-login')

    // Upload an attachment on the item as owner.
    const slot = await reserveAttachment(owner, item.id, 4)
    expect(slot.status).toBe(200)
    expect(
      (await uploadMultipart(slot.body.url, owner.token, new Uint8Array([1, 2, 3, 4]))).status,
    ).toBe(200)

    // Owner disables admin access to all collection items.
    expect(
      (
        await owner.call(`/api/organizations/${orgId}/collection-management`, 'PUT', {
          limitCollectionCreation: true,
          limitCollectionDeletion: true,
          limitItemDeletion: false,
          allowAdminAccessToAllCollectionItems: false,
        })
      ).status,
    ).toBe(200)

    // Baseline: admin cannot read the item directly or through admin route.
    expect((await admin.call(`/api/ciphers/${item.id}`)).status).toBe(404)
    expect((await admin.call(`/api/ciphers/${item.id}/admin`)).status).toBe(403)

    // Bypass 1 (attachments): v2 reserve, legacy upload, get, and delete must all be refused.
    expect((await reserveAttachment(admin, item.id, 4, false)).status).toBe(404)
    expect((await reserveAttachment(admin, item.id, 4, true)).status).toBe(403)
    expect(
      (
        await uploadMultipart(
          `${BASE}/api/ciphers/${item.id}/attachment`,
          admin.token,
          new Uint8Array([9, 9]),
          { key: '2.k' },
        )
      ).status,
    ).toBe(404)
    expect(
      (
        await uploadMultipart(
          `${BASE}/api/ciphers/${item.id}/attachment-admin`,
          admin.token,
          new Uint8Array([9, 9]),
          { key: '2.k' },
        )
      ).status,
    ).toBe(403)
    expect(
      (await admin.call(`/api/ciphers/${item.id}/attachment/${slot.body.attachmentId}`)).status,
    ).toBe(404)
    expect(
      (await admin.call(`/api/ciphers/${item.id}/attachment/${slot.body.attachmentId}/admin`))
        .status,
    ).toBe(403)
    expect(
      (await admin.call(`/api/ciphers/${item.id}/attachment/${slot.body.attachmentId}`, 'DELETE'))
        .status,
    ).toBe(404)
    expect(
      (
        await admin.call(
          `/api/ciphers/${item.id}/attachment/${slot.body.attachmentId}/admin`,
          'DELETE',
        )
      ).status,
    ).toBe(403)

    // Bypass 2 (collection self-grant): admin cannot grant themselves access via any collection route.
    const selfGrant = [{ id: adminMemberId, readOnly: false, hidePasswords: false, manage: true }]
    expect(
      (
        await admin.call(
          `/api/organizations/${orgId}/collections/${defaultCollectionId}/users`,
          'PUT',
          selfGrant,
        )
      ).status,
    ).toBe(404)
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/collections/${defaultCollectionId}`, 'PUT', {
          name: '2.hijacked',
          users: selfGrant,
        })
      ).status,
    ).toBe(404)
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/collections/bulk-access`, 'POST', {
          collectionIds: [defaultCollectionId],
          users: selfGrant,
        })
      ).status,
    ).toBe(404)
    // Item remains unreachable.
    expect((await admin.call(`/api/ciphers/${item.id}`)).status).toBe(404)

    // Owner updates collection users: succeeds and records a CollectionUpdated audit event.
    const beforeCount =
      (
        await env.DB.prepare(
          'select count(*) n from events where organization_uuid = ?1 and event_type = ?2 and collection_uuid = ?3',
        )
          .bind(orgId, EventType.CollectionUpdated, defaultCollectionId)
          .first<{ n: number }>()
      )?.n ?? 0

    expect(
      (
        await owner.call(
          `/api/organizations/${orgId}/collections/${defaultCollectionId}/users`,
          'PUT',
          [{ id: adminMemberId, readOnly: false, hidePasswords: false, manage: false }],
        )
      ).status,
    ).toBe(200)

    const afterCount =
      (
        await env.DB.prepare(
          'select count(*) n from events where organization_uuid = ?1 and event_type = ?2 and collection_uuid = ?3',
        )
          .bind(orgId, EventType.CollectionUpdated, defaultCollectionId)
          .first<{ n: number }>()
      )?.n ?? 0
    expect(afterCount).toBe(beforeCount + 1)

    // Admin with non-manage edit access still cannot upgrade themselves to Manage.
    expect(
      (
        await admin.call(
          `/api/organizations/${orgId}/collections/${defaultCollectionId}/users`,
          'PUT',
          selfGrant,
        )
      ).status,
    ).toBe(403)
  })

  it('blocks admin self-grant and escalation via groups, invites, member edits, restore, and directory import when allowAdminAccessToAllCollectionItems is off', async () => {
    const owner = await actor('w3-f08c-owner@example.com')
    const admin = await actor('w3-f08c-admin@example.com')
    const peer = await actor('w3-f08c-peer@example.com')
    const { id: orgId, defaultCollectionId } = await createOrg(owner)
    const adminMemberId = await addMember(owner, orgId, admin, { type: 1 })
    const peerMemberId = await addMember(owner, orgId, peer, { type: 2 })

    // A second collection where the admin holds explicit Manage access (positive control).
    const managedCol = await owner.json(`/api/organizations/${orgId}/collections`, 'POST', {
      name: '2.admin-managed',
      users: [{ id: adminMemberId, readOnly: false, hidePasswords: false, manage: true }],
    })

    // Existing groups created by owner before restricting admins.
    const roGroup = await owner.json(`/api/organizations/${orgId}/groups`, 'POST', {
      name: 'ro-default',
      externalId: 'ext-ro-group',
      collections: [
        { id: defaultCollectionId, readOnly: true, hidePasswords: true, manage: false },
      ],
    })
    const allGroup = await owner.json(`/api/organizations/${orgId}/groups`, 'POST', {
      name: 'all-access-group',
      accessAll: true,
    })

    // Revoked member holding a read-only grant on defaultCollectionId.
    const revokedUser = await actor('w3-f08c-revoked@example.com')
    const revokedMemberId = await addMember(owner, orgId, revokedUser, {
      type: 2,
      collections: [
        { id: defaultCollectionId, readOnly: true, hidePasswords: false, manage: false },
      ],
    })
    expect(
      (await owner.call(`/api/organizations/${orgId}/users/${revokedMemberId}/revoke`, 'PUT'))
        .status,
    ).toBe(200)

    // Owner turns off allowAdminAccessToAllCollectionItems.
    expect(
      (
        await owner.call(`/api/organizations/${orgId}/collection-management`, 'PUT', {
          limitCollectionCreation: true,
          limitCollectionDeletion: true,
          limitItemDeletion: false,
          allowAdminAccessToAllCollectionItems: false,
        })
      ).status,
    ).toBe(200)

    // 1. Group create: Admin cannot create group with Manage, read-only, or accessAll + self.
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/groups`, 'POST', {
          name: 'hijack-manage',
          collections: [
            { id: defaultCollectionId, readOnly: false, hidePasswords: false, manage: true },
          ],
          users: [adminMemberId],
        })
      ).status,
    ).toBe(403)
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/groups`, 'POST', {
          name: 'hijack-ro',
          collections: [
            { id: defaultCollectionId, readOnly: true, hidePasswords: true, manage: false },
          ],
          users: [adminMemberId],
        })
      ).status,
    ).toBe(403)
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/groups`, 'POST', {
          name: 'hijack-all',
          accessAll: true,
          users: [adminMemberId],
        })
      ).status,
    ).toBe(403)

    // 2. Group member add / update: Admin cannot add self to existing read-only or accessAll group.
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/groups/${roGroup.id}/users`, 'PUT', [
          adminMemberId,
        ])
      ).status,
    ).toBe(403)
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/groups/${allGroup.id}/users`, 'PUT', [
          adminMemberId,
        ])
      ).status,
    ).toBe(403)
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/groups/${roGroup.id}`, 'PUT', {
          name: 'ro-default',
          users: [adminMemberId],
        })
      ).status,
    ).toBe(403)
    // Escalating existing group's read-only grant to Manage or enabling accessAll is blocked.
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/groups/${roGroup.id}`, 'PUT', {
          name: 'ro-default',
          collections: [
            { id: defaultCollectionId, readOnly: false, hidePasswords: false, manage: true },
          ],
        })
      ).status,
    ).toBe(403)
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/groups/${roGroup.id}`, 'PUT', {
          name: 'ro-default',
          accessAll: true,
        })
      ).status,
    ).toBe(403)

    // 3. Member invite: Admin cannot invite with unassigned collection (read-only/Manage), accessAll, or group.
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/users/invite`, 'POST', {
          emails: ['w3-f08c-inv1@example.com'],
          type: 2,
          collections: [
            { id: defaultCollectionId, readOnly: true, hidePasswords: false, manage: false },
          ],
        })
      ).status,
    ).toBe(403)
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/users/invite`, 'POST', {
          emails: ['w3-f08c-inv2@example.com'],
          type: 2,
          accessAll: true,
        })
      ).status,
    ).toBe(403)
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/users/invite`, 'POST', {
          emails: ['w3-f08c-inv3@example.com'],
          type: 2,
          groups: [roGroup.id],
        })
      ).status,
    ).toBe(403)

    // 4. Member edit and groups: Admin cannot grant unassigned collection, accessAll, or group to peer.
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/users/${peerMemberId}`, 'PUT', {
          type: 2,
          accessAll: false,
          collections: [
            { id: defaultCollectionId, readOnly: true, hidePasswords: false, manage: false },
          ],
        })
      ).status,
    ).toBe(403)
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/users/${peerMemberId}`, 'PUT', {
          type: 2,
          accessAll: true,
        })
      ).status,
    ).toBe(403)
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/users/${peerMemberId}`, 'PUT', {
          type: 2,
          accessAll: false,
          groups: [roGroup.id],
        })
      ).status,
    ).toBe(403)
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/users/${peerMemberId}/groups`, 'PUT', {
          groupIds: [roGroup.id],
        })
      ).status,
    ).toBe(403)

    // 5. Member restore: Admin cannot restore a revoked member holding unassigned collection access.
    expect(
      (await admin.call(`/api/organizations/${orgId}/users/${revokedMemberId}/restore`, 'PUT'))
        .status,
    ).toBe(403)

    // 6. Directory import: Admin cannot add self to existing group holding unassigned collection.
    await env.DB.prepare('update users_organizations set external_id = ?1 where uuid = ?2')
      .bind('ext-admin', adminMemberId)
      .run()
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/import`, 'POST', {
          members: [
            { email: 'w3-f08c-admin@example.com', externalId: 'ext-admin', deleted: false },
          ],
          groups: [
            {
              name: 'ro-default',
              externalId: 'ext-ro-group',
              memberExternalIds: ['ext-admin'],
            },
          ],
          overwriteExisting: false,
        })
      ).status,
    ).toBe(403)

    // 7. Positive control: Admin WITH own Manage on managedCol CAN create a group and edit peer for managedCol.
    const okGroup = await admin.call(`/api/organizations/${orgId}/groups`, 'POST', {
      name: 'ok-managed-group',
      collections: [{ id: managedCol.id, readOnly: true, hidePasswords: false, manage: false }],
      users: [peerMemberId],
    })
    expect(okGroup.status).toBe(200)
    expect(
      (
        await admin.call(`/api/organizations/${orgId}/users/${peerMemberId}`, 'PUT', {
          type: 2,
          accessAll: false,
          collections: [{ id: managedCol.id, readOnly: true, hidePasswords: false, manage: false }],
        })
      ).status,
    ).toBe(200)
  })

  it('keeps collection metadata in collections/details, permits managed deletion under limitCollectionDeletion, and grants creator Manage for custom manageCiphers members', async () => {
    const owner = await actor('w3-f08d-owner@example.com')
    const admin = await actor('w3-f08d-admin@example.com')
    const custom = await actor('w3-f08d-custom@example.com')
    const { id: orgId, defaultCollectionId } = await createOrg(owner)
    const adminMemberId = await addMember(owner, orgId, admin, { type: 1 })
    await addMember(owner, orgId, custom, {
      type: 4,
      permissions: { createNewCollections: true, manageCiphers: true },
    })

    const adminCol = await owner.json(`/api/organizations/${orgId}/collections`, 'POST', {
      name: '2.admin-owned',
      users: [{ id: adminMemberId, readOnly: false, hidePasswords: false, manage: true }],
    })

    expect(
      (
        await owner.call(`/api/organizations/${orgId}/collection-management`, 'PUT', {
          limitCollectionCreation: true,
          limitCollectionDeletion: true,
          limitItemDeletion: false,
          allowAdminAccessToAllCollectionItems: false,
        })
      ).status,
    ).toBe(200)

    // Medium #2: Admin still sees all collection metadata in /collections/details.
    const details = await admin.json(`/api/organizations/${orgId}/collections/details`)
    const ids = (details.data as { id: string; assigned: boolean; manage: boolean }[]).map(
      (d) => d.id,
    )
    expect(ids).toContain(defaultCollectionId)
    expect(ids).toContain(adminCol.id)
    const unassignedRow = (
      details.data as { id: string; assigned: boolean; manage: boolean }[]
    ).find((d) => d.id === defaultCollectionId)
    expect(unassignedRow?.assigned).toBe(false)
    expect(unassignedRow?.manage).toBe(false)

    // Medium #3: Admin can delete the collection they manage even when limitCollectionDeletion is on.
    expect(
      (await admin.call(`/api/organizations/${orgId}/collections/${defaultCollectionId}`, 'DELETE'))
        .status,
    ).toBe(404)
    expect(
      (await admin.call(`/api/organizations/${orgId}/collections/${adminCol.id}`, 'DELETE')).status,
    ).toBe(200)

    // Medium #4: Custom member with createNewCollections + manageCiphers gets Manage on created collection.
    const created = await custom.json(`/api/organizations/${orgId}/collections`, 'POST', {
      name: '2.custom-created',
    })
    expect(created.id).toBeTruthy()
    expect(
      (
        await custom.call(`/api/organizations/${orgId}/collections/${created.id}`, 'PUT', {
          name: '2.custom-renamed',
        })
      ).status,
    ).toBe(200)
  })

  it('logs CollectionUpdated when updating federated external collection access', async () => {
    const owner = await actor('w3-f08e-owner@example.com')
    const { id: orgId, defaultCollectionId } = await createOrg(owner)
    const peerUuid = crypto.randomUUID()
    const fedMemberUuid = crypto.randomUUID()
    const now = Date.now()

    await env.DB.batch([
      env.DB.prepare(
        'insert into federation_peers (uuid, instance_id, domain, public_key, fingerprint, protocol_version, status, local_approved, remote_approved, created_at, updated_at) values (?1, ?2, ?3, ?4, ?5, 1, ?6, 1, 1, ?7, ?7)',
      ).bind(peerUuid, crypto.randomUUID(), 'partner.example', 'pk', 'fp', 'active', now),
      env.DB.prepare(
        'insert into users_organizations (uuid, user_uuid, organization_uuid, email, access_all, akey, status, atype, created_at, updated_at) values (?1, null, ?2, ?3, 0, ?4, 2, 2, ?5, ?5)',
      ).bind(fedMemberUuid, orgId, 'ext@partner.example', '', now),
      env.DB.prepare(
        'insert into federation_members (organization_user_uuid, peer_uuid, remote_email, remote_user_uuid, created_at) values (?1, ?2, ?3, ?4, ?5)',
      ).bind(fedMemberUuid, peerUuid, 'ext@partner.example', crypto.randomUUID(), now),
      env.DB.prepare(
        'insert into users_collections (organization_user_uuid, collection_uuid, read_only, hide_passwords, manage) values (?1, ?2, 1, 0, 0)',
      ).bind(fedMemberUuid, defaultCollectionId),
    ])

    const before =
      (
        await env.DB.prepare(
          'select count(*) n from events where organization_uuid = ?1 and event_type = ?2 and collection_uuid = ?3',
        )
          .bind(orgId, EventType.CollectionUpdated, defaultCollectionId)
          .first<{ n: number }>()
      )?.n ?? 0

    const res = await app.fetch(
      new Request(
        `${BASE}/api/cloudwarden/federation/organizations/${orgId}/collections/${defaultCollectionId}/external-access/${fedMemberUuid}`,
        {
          method: 'PUT',
          headers: {
            Authorization: `Bearer ${owner.token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ readOnly: false, hidePasswords: true }),
        },
      ),
      { ...env, FEDERATION_ENABLED: 'true' },
    )
    expect(res.status).toBe(200)

    const after =
      (
        await env.DB.prepare(
          'select count(*) n from events where organization_uuid = ?1 and event_type = ?2 and collection_uuid = ?3',
        )
          .bind(orgId, EventType.CollectionUpdated, defaultCollectionId)
          .first<{ n: number }>()
      )?.n ?? 0
    expect(after).toBe(before + 1)
  })
})

describe('Audit Wave 3: F-10 optimistic concurrency on shared item edits', () => {
  it('allows only one concurrent PUT on a shared item to succeed and rejects stale peers with 400', async () => {
    const owner = await actor('w3-f10-owner@example.com')
    const { id: orgId, defaultCollectionId } = await createOrg(owner)
    const item = await createOrgItem(owner, orgId, defaultCollectionId, '2.orig')

    const makePut = (label: string) =>
      owner.call(`/api/ciphers/${item.id}`, 'PUT', {
        ...loginCipher(label, { organizationId: orgId }),
        lastKnownRevisionDate: item.revisionDate,
      })

    const results = await Promise.all([
      makePut('2.v1'),
      makePut('2.v2'),
      makePut('2.v3'),
      makePut('2.v4'),
    ])
    const statuses = results.map((r) => r.status).sort()
    expect(statuses).toEqual([200, 400, 400, 400])

    for (const res of results) {
      if (res.status === 400) {
        const body = (await res.json()) as { message: string }
        expect(body.message).toBe(STALE_MESSAGE)
      }
    }

    // Same concurrency guard applies to the admin update route.
    const latest = await owner.json(`/api/ciphers/${item.id}`)
    const adminResults = await Promise.all([
      owner.call(`/api/ciphers/${item.id}/admin`, 'PUT', {
        ...loginCipher('2.a1', { organizationId: orgId }),
        lastKnownRevisionDate: latest.revisionDate,
      }),
      owner.call(`/api/ciphers/${item.id}/admin`, 'PUT', {
        ...loginCipher('2.a2', { organizationId: orgId }),
        lastKnownRevisionDate: latest.revisionDate,
      }),
    ])
    expect(adminResults.map((r) => r.status).sort()).toEqual([200, 400])
  })
})

describe('Audit Wave 3: F-16 streaming multipart upload and memory cap', () => {
  it('streams legacy upload with data before key and enforces size limit with 413', async () => {
    const owner = await actor('w3-f16@example.com')
    const cipher = await owner.json('/api/ciphers', 'POST', loginCipher('2.f16'))

    // Field order: data first, then key.
    const boundary = 'w3f16boundary'
    const payload = new Uint8Array([10, 20, 30, 40, 50])
    const head =
      `--${boundary}\r\n` +
      'Content-Disposition: form-data; name="data"; filename="2.data-first"\r\n' +
      'Content-Type: application/octet-stream\r\n\r\n'
    const tail =
      `\r\n--${boundary}\r\n` +
      'Content-Disposition: form-data; name="key"\r\n\r\n' +
      '2.reversed-key\r\n' +
      `--${boundary}--\r\n`
    const enc = new TextEncoder()
    const headBytes = enc.encode(head)
    const tailBytes = enc.encode(tail)
    const body = new Uint8Array(headBytes.length + payload.length + tailBytes.length)
    body.set(headBytes, 0)
    body.set(payload, headBytes.length)
    body.set(tailBytes, headBytes.length + payload.length)

    const res = await SELF.fetch(`${BASE}/api/ciphers/${cipher.id}/attachment`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${owner.token}`,
        'Content-Type': `multipart/form-data; boundary=${boundary}`,
        'Content-Length': String(body.byteLength),
      },
      body,
    })
    expect(res.status).toBe(200)
    const json = (await res.json()) as {
      attachments: { id: string; fileName: string; key: string; url: string }[]
    }
    expect(json.attachments).toHaveLength(1)
    const firstAtt = json.attachments[0]
    expect(firstAtt).toMatchObject({ fileName: '2.data-first', key: '2.reversed-key' })
    const dl = await SELF.fetch(firstAtt?.url ?? '')
    expect(new Uint8Array(await dl.arrayBuffer())).toEqual(payload)
  })

  it('streams multi-part R2 uploads via storeMultipartFormUpload and aborts on 413 without leaving blobs', async () => {
    const { storeMultipartFormUpload } = await import('../src/vault/blobs')
    const boundary = 'streamtest'
    const enc = new TextEncoder()
    const fileBytes = new Uint8Array(12_000).map((_, i) => (i * 31) % 256)
    const prefix = enc.encode(
      `--${boundary}\r\nContent-Disposition: form-data; name="key"\r\n\r\n2.k\r\n` +
        `--${boundary}\r\nContent-Disposition: form-data; name="data"; filename="2.big"\r\n\r\n`,
    )
    const suffix = enc.encode(`\r\n--${boundary}--\r\n`)
    const full = new Uint8Array(prefix.length + fileBytes.length + suffix.length)
    full.set(prefix, 0)
    full.set(fileBytes, prefix.length)
    full.set(suffix, prefix.length + fileBytes.length)

    // Deliver in tiny 37-byte chunks so boundaries split across chunks.
    const makeStream = (bytes: Uint8Array) =>
      new ReadableStream<Uint8Array>({
        start(controller) {
          for (let i = 0; i < bytes.length; i += 37) {
            controller.enqueue(bytes.subarray(i, Math.min(bytes.length, i + 37)))
          }
          controller.close()
        },
      })

    const fakeCtx = (bytes: Uint8Array, declaredLength = bytes.byteLength) =>
      ({
        env,
        req: {
          header: (name: string) => {
            const lower = name.toLowerCase()
            if (lower === 'content-type') return `multipart/form-data; boundary=${boundary}`
            if (lower === 'content-length') return String(declaredLength)
            return undefined
          },
          raw: { body: makeStream(bytes) },
        },
      }) as any

    const okKey = 'attachments/f16-test/ok'
    const res = await storeMultipartFormUpload(fakeCtx(full), okKey, { maxBytes: 20_000 })
    expect(res).toEqual({ fileName: '2.big', size: fileBytes.length, key: '2.k' })
    const stored = await env.ATTACHMENTS.get(okKey)
    expect(stored).not.toBeNull()
    expect(new Uint8Array(await (stored as R2ObjectBody).arrayBuffer())).toEqual(fileBytes)
    await env.ATTACHMENTS.delete(okKey)

    // Enforce maxBytes during streaming even if Content-Length claims a smaller size.
    const failKey = 'attachments/f16-test/over'
    await expect(
      storeMultipartFormUpload(fakeCtx(full, 100), failKey, { maxBytes: 5_000 }),
    ).rejects.toMatchObject({ status: 413 })
    expect(await env.ATTACHMENTS.head(failKey)).toBeNull()
  })
})

describe('Audit Wave 3: F-17 atomic R2 object swap on attachment share', () => {
  it('writes to a new R2 key, deletes the old blob on success, and keeps original intact if DB fails', async () => {
    const owner = await actor('w3-f17@example.com')
    const { id: orgId } = await createOrg(owner)
    const cipher = await owner.json('/api/ciphers', 'POST', loginCipher('2.f17'))

    const origBytes = new Uint8Array([1, 2, 3, 4])
    const slot = await reserveAttachment(owner, cipher.id, origBytes.length)
    expect(slot.status).toBe(200)
    expect((await uploadMultipart(slot.body.url, owner.token, origBytes)).status).toBe(200)

    const beforeRow = await env.DB.prepare('select r2_key, akey from attachments where id = ?1')
      .bind(slot.body.attachmentId)
      .first<{ r2_key: string; akey: string }>()
    expect(beforeRow).toBeTruthy()
    const oldR2Key = beforeRow?.r2_key ?? ''

    // Simulate a DB failure during the share batch via a SQLite trigger.
    await env.DB.exec(
      `CREATE TRIGGER w3_f17_fail BEFORE UPDATE ON attachments WHEN NEW.id = '${slot.body.attachmentId}' BEGIN SELECT RAISE(ABORT, 'simulated db failure'); END;`,
    )
    try {
      const failRes = await uploadMultipart(
        `${BASE}/api/ciphers/${cipher.id}/attachment/${slot.body.attachmentId}/share?organizationId=${orgId}`,
        owner.token,
        new Uint8Array([9, 9, 9, 9, 9]),
        { key: '4.newkey' },
      )
      expect(failRes.status).toBe(500)
    } finally {
      await env.DB.exec('DROP TRIGGER IF EXISTS w3_f17_fail;')
    }

    // DB row still points to old R2 key and old encryption key.
    const afterFailRow = await env.DB.prepare('select r2_key, akey from attachments where id = ?1')
      .bind(slot.body.attachmentId)
      .first<{ r2_key: string; akey: string }>()
    expect(afterFailRow).toEqual(beforeRow)

    // Original R2 object is untouched and still holds the original bytes.
    const stillThere = await env.ATTACHMENTS.get(oldR2Key)
    expect(stillThere).not.toBeNull()
    expect(new Uint8Array(await (stillThere as R2ObjectBody).arrayBuffer())).toEqual(origBytes)

    // No orphaned new R2 objects remain under this attachment's prefix.
    const listedAfterFail = await env.ATTACHMENTS.list({
      prefix: `attachments/${cipher.id}/${slot.body.attachmentId}`,
    })
    expect(listedAfterFail.objects.map((o) => o.key)).toEqual([oldR2Key])

    // Now succeed: must switch to a new R2 key and delete the old R2 object.
    const newBytes = new Uint8Array([7, 8, 9, 10, 11])
    const okRes = await uploadMultipart(
      `${BASE}/api/ciphers/${cipher.id}/attachment/${slot.body.attachmentId}/share?organizationId=${orgId}`,
      owner.token,
      newBytes,
      { key: '4.sharedkey' },
    )
    expect(okRes.status).toBe(200)

    const afterOkRow = await env.DB.prepare('select r2_key, akey from attachments where id = ?1')
      .bind(slot.body.attachmentId)
      .first<{ r2_key: string; akey: string }>()
    expect(afterOkRow?.akey).toBe('4.sharedkey')
    expect(afterOkRow?.r2_key).not.toBe(oldR2Key)

    const meta = await owner.json(`/api/ciphers/${cipher.id}/attachment/${slot.body.attachmentId}`)
    const dl = await SELF.fetch(meta.url)
    expect(new Uint8Array(await dl.arrayBuffer())).toEqual(newBytes)

    await waitFor(async () => (await env.ATTACHMENTS.head(oldR2Key)) === null, {
      message: 'old R2 object to be deleted after share',
    })
  })

  it('does not advance revision dates on 409 conflict during attachment share', async () => {
    const owner = await actor('w3-f17b@example.com')
    const { id: orgId } = await createOrg(owner)
    const cipher = await owner.json('/api/ciphers', 'POST', loginCipher('2.f17-409'))

    const origBytes = new Uint8Array([1, 2, 3, 4])
    const slot = await reserveAttachment(owner, cipher.id, origBytes.length)
    expect(slot.status).toBe(200)
    expect((await uploadMultipart(slot.body.url, owner.token, origBytes)).status).toBe(200)

    const beforeCipher = await env.DB.prepare('select updated_at from ciphers where uuid = ?1')
      .bind(cipher.id)
      .first<{ updated_at: number }>()
    const beforeUser = await env.DB.prepare('select updated_at from users where email = ?1')
      .bind('w3-f17b@example.com')
      .first<{ updated_at: number }>()

    // Intercept the share request right after the initial read by wrapping DB.batch so it first
    // mutates r2_key (simulating a concurrent share) before running the batch.
    const origBatch = env.DB.batch.bind(env.DB)
    const attId = slot.body.attachmentId as string
    const racingEnv = {
      ...env,
      DB: new Proxy(env.DB, {
        get(target, prop, receiver) {
          if (prop === 'batch') {
            return async (stmts: D1PreparedStatement[]) => {
              await target
                .prepare('update attachments set r2_key = ?1 where id = ?2')
                .bind(`attachments/${cipher.id}/${attId}/raced`, attId)
                .run()
              return origBatch(stmts)
            }
          }
          const v = Reflect.get(target, prop, receiver)
          return typeof v === 'function' ? v.bind(target) : v
        },
      }),
    }

    const boundary = '----f17conflictboundary'
    const payload =
      `--${boundary}\r\n` +
      'Content-Disposition: form-data; name="key"\r\n\r\n' +
      '4.newkey\r\n' +
      `--${boundary}\r\n` +
      'Content-Disposition: form-data; name="data"; filename="2.enc"\r\n' +
      'Content-Type: application/octet-stream\r\n\r\n' +
      'abc\r\n' +
      `--${boundary}--\r\n`
    const bytes = new TextEncoder().encode(payload)
    const req = new Request(
      `${BASE}/api/ciphers/${cipher.id}/attachment/${attId}/share?organizationId=${orgId}`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${owner.token}`,
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(bytes.byteLength),
        },
        body: bytes,
      },
    )
    const res = await app.fetch(req, racingEnv)
    expect(res.status).toBe(409)

    // Revision dates must not have advanced on the 409 conflict path.
    const afterCipher = await env.DB.prepare('select updated_at from ciphers where uuid = ?1')
      .bind(cipher.id)
      .first<{ updated_at: number }>()
    const afterUser = await env.DB.prepare('select updated_at from users where email = ?1')
      .bind('w3-f17b@example.com')
      .first<{ updated_at: number }>()
    expect(afterCipher?.updated_at).toBe(beforeCipher?.updated_at)
    expect(afterUser?.updated_at).toBe(beforeUser?.updated_at)
  })
})

describe('Audit Wave 3: F-18 shared item responses preserve attachment list', () => {
  it('returns attachments on GET, PUT, collections, restore, and share responses', async () => {
    const owner = await actor('w3-f18@example.com')
    const { id: orgId, defaultCollectionId } = await createOrg(owner)
    const item = await createOrgItem(owner, orgId, defaultCollectionId, '2.with-att')

    const slot = await reserveAttachment(owner, item.id, 3)
    expect(slot.status).toBe(200)
    expect(
      (await uploadMultipart(slot.body.url, owner.token, new Uint8Array([1, 2, 3]))).status,
    ).toBe(200)
    const attId = slot.body.attachmentId

    // GET, GET /admin, PUT, PUT /admin, PUT /partial
    const got = await owner.json(`/api/ciphers/${item.id}`)
    expect(got.attachments?.map((a: any) => a.id)).toEqual([attId])

    const gotAdmin = await owner.json(`/api/ciphers/${item.id}/admin`)
    expect(gotAdmin.attachments?.map((a: any) => a.id)).toEqual([attId])

    const put = await owner.json(
      `/api/ciphers/${item.id}`,
      'PUT',
      loginCipher('2.updated', { organizationId: orgId }),
    )
    expect(put.attachments?.map((a: any) => a.id)).toEqual([attId])

    const partial = await owner.json(`/api/ciphers/${item.id}/partial`, 'PUT', {
      folderId: null,
      favorite: true,
    })
    expect(partial.attachments?.map((a: any) => a.id)).toEqual([attId])

    // Collections update (v1 and v2)
    const cols1 = await owner.json(`/api/ciphers/${item.id}/collections`, 'PUT', {
      collectionIds: [defaultCollectionId],
    })
    expect(cols1.attachments?.map((a: any) => a.id)).toEqual([attId])

    const cols2 = await owner.json(`/api/ciphers/${item.id}/collections_v2`, 'PUT', {
      collectionIds: [defaultCollectionId],
    })
    expect(cols2.cipher.attachments?.map((a: any) => a.id)).toEqual([attId])

    // Soft-delete then single restore and bulk restore
    expect((await owner.call(`/api/ciphers/${item.id}/delete`, 'PUT')).status).toBe(200)
    const restoredSingle = await owner.json(`/api/ciphers/${item.id}/restore`, 'PUT')
    expect(restoredSingle.attachments?.map((a: any) => a.id)).toEqual([attId])

    expect((await owner.call('/api/ciphers/delete', 'PUT', { ids: [item.id] })).status).toBe(200)
    const restoredBulk = await owner.json('/api/ciphers/restore', 'PUT', { ids: [item.id] })
    expect(restoredBulk.data[0].attachments?.map((a: any) => a.id)).toEqual([attId])

    // Organization details & assigned listings
    const orgDetails = await owner.json(`/api/ciphers/organization-details?organizationId=${orgId}`)
    expect(
      orgDetails.data.find((c: any) => c.id === item.id)?.attachments?.map((a: any) => a.id),
    ).toEqual([attId])

    const assigned = await owner.json(
      `/api/ciphers/organization-details/assigned?organizationId=${orgId}`,
    )
    expect(
      assigned.data.find((c: any) => c.id === item.id)?.attachments?.map((a: any) => a.id),
    ).toEqual([attId])

    // Personal item with attachment shared via single share and bulk share
    const personal1 = await owner.json('/api/ciphers', 'POST', loginCipher('2.p1'))
    const p1Slot = await reserveAttachment(owner, personal1.id, 2)
    expect(
      (await uploadMultipart(p1Slot.body.url, owner.token, new Uint8Array([5, 6]))).status,
    ).toBe(200)
    const sharedSingle = await owner.json(`/api/ciphers/${personal1.id}/share`, 'PUT', {
      cipher: loginCipher('2.p1-shared', { organizationId: orgId }),
      collectionIds: [defaultCollectionId],
    })
    expect(sharedSingle.attachments?.map((a: any) => a.id)).toEqual([p1Slot.body.attachmentId])

    const personal2 = await owner.json('/api/ciphers', 'POST', loginCipher('2.p2'))
    const p2Slot = await reserveAttachment(owner, personal2.id, 2)
    expect(
      (await uploadMultipart(p2Slot.body.url, owner.token, new Uint8Array([7, 8]))).status,
    ).toBe(200)
    const sharedBulk = await owner.json('/api/ciphers/share', 'PUT', {
      ciphers: [{ ...loginCipher('2.p2-shared', { organizationId: orgId }), id: personal2.id }],
      collectionIds: [defaultCollectionId],
    })
    expect(sharedBulk.data[0].attachments?.map((a: any) => a.id)).toEqual([
      p2Slot.body.attachmentId,
    ])
  })
})

describe('Audit Wave 3: F-25 eliminate N+1 query loops', () => {
  it('loads sync attachments with a single join instead of per-80-item queries', async () => {
    const { createDb } = await import('../src/db')
    const { userAttachmentsByCipher, orgAttachmentsByCipher } = await import(
      '../src/vault/attachments'
    )
    const owner = await actor('w3-f25-sync@example.com')
    const { id: orgId, defaultCollectionId } = await createOrg(owner)
    const now = Date.now()

    // Insert 200 personal ciphers and 200 org ciphers with attachments on several of them.
    const personalIds = Array.from({ length: 200 }, () => crypto.randomUUID())
    const orgCipherIds = Array.from({ length: 200 }, () => crypto.randomUUID())
    await env.DB.batch(
      personalIds.map((id) =>
        env.DB.prepare(
          "insert into ciphers (uuid, user_uuid, atype, name, data, created_at, updated_at) values (?1, ?2, 1, '2.p', '{}', ?3, ?3)",
        ).bind(id, owner.uuid, now),
      ),
    )
    await env.DB.batch(
      orgCipherIds.map((id) =>
        env.DB.prepare(
          "insert into ciphers (uuid, organization_uuid, atype, name, data, created_at, updated_at) values (?1, ?2, 1, '2.o', '{}', ?3, ?3)",
        ).bind(id, orgId, now),
      ),
    )
    await env.DB.batch(
      orgCipherIds.map((id) =>
        env.DB.prepare(
          'insert into ciphers_collections (cipher_uuid, collection_uuid) values (?1, ?2)',
        ).bind(id, defaultCollectionId),
      ),
    )
    await env.DB.batch([
      env.DB.prepare(
        "insert into attachments (id, cipher_uuid, file_name, file_size, akey, r2_key, uploaded_at, created_at) values ('f25p1', ?1, '2.f', 5, '2.k', 'attachments/f25/p1', ?2, ?2)",
      ).bind(personalIds[199], now),
      env.DB.prepare(
        "insert into attachments (id, cipher_uuid, file_name, file_size, akey, r2_key, uploaded_at, created_at) values ('f25o1', ?1, '2.f', 5, '2.k', 'attachments/f25/o1', ?2, ?2)",
      ).bind(orgCipherIds[199], now),
    ])

    let queryCount = 0
    const countingD1 = new Proxy(env.DB, {
      get(target, prop, receiver) {
        if (prop === 'prepare') {
          return (sql: string) => {
            queryCount++
            return target.prepare(sql)
          }
        }
        const val = Reflect.get(target, prop, receiver)
        return typeof val === 'function' ? val.bind(target) : val
      },
    })
    const db = createDb(countingD1)

    queryCount = 0
    const personalMap = await userAttachmentsByCipher(env, db, owner.uuid)
    expect(queryCount).toBe(1)
    expect(personalMap.get(personalIds[199] ?? '')?.[0]?.id).toBe('f25p1')

    queryCount = 0
    const orgMap = await orgAttachmentsByCipher(env, db, [orgId], new Set(orgCipherIds))
    expect(queryCount).toBe(1)
    expect(orgMap.get(orgCipherIds[199] ?? '')?.[0]?.id).toBe('f25o1')

    // Full /api/sync still returns both attachments cleanly.
    const sync = await owner.json('/api/sync')
    expect(sync.ciphers.find((c: any) => c.id === personalIds[199])?.attachments?.[0]?.id).toBe(
      'f25p1',
    )
    expect(sync.ciphers.find((c: any) => c.id === orgCipherIds[199])?.attachments?.[0]?.id).toBe(
      'f25o1',
    )
  })

  it('batches queries for group details, bulk org ciphers, bulk members, and SM bulk secret delete', async () => {
    const owner = await actor('w3-f25-bulk@example.com')
    const { id: orgId, defaultCollectionId } = await createOrg(owner)
    const now = Date.now()

    // 120 groups with collection grants: GET /groups/details should return all 120 cleanly in O(1) D1 round-trips.
    const countFetch = async (
      token: string,
      path: string,
      method = 'GET',
      body?: unknown,
    ): Promise<{ res: Response; roundTrips: number }> => {
      let roundTrips = 0
      const wrapStmt = (stmt: D1PreparedStatement): D1PreparedStatement =>
        new Proxy(stmt, {
          get(target, prop, receiver) {
            if (prop === 'bind') {
              return (...args: unknown[]) => wrapStmt(target.bind(...args))
            }
            if (prop === 'all' || prop === 'first' || prop === 'raw' || prop === 'run') {
              return (...args: unknown[]) => {
                roundTrips++
                return Reflect.apply(
                  Reflect.get(target, prop, target) as (...a: unknown[]) => unknown,
                  target,
                  args,
                )
              }
            }
            const v = Reflect.get(target, prop, receiver)
            return typeof v === 'function' ? v.bind(target) : v
          },
        })
      const countingD1 = new Proxy(env.DB, {
        get(target, prop, receiver) {
          if (prop === 'prepare') {
            return (sql: string) => wrapStmt(target.prepare(sql))
          }
          if (prop === 'batch') {
            return (stmts: D1PreparedStatement[]) => {
              roundTrips++
              return target.batch(stmts)
            }
          }
          if (prop === 'withSession') {
            return () => countingD1
          }
          const v = Reflect.get(target, prop, receiver)
          return typeof v === 'function' ? v.bind(target) : v
        },
      })
      const req = new Request(`${BASE}${path}`, {
        method,
        headers: {
          Authorization: `Bearer ${token}`,
          ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      })
      const waitUntilPromises: Promise<unknown>[] = []
      const res = await app.fetch(req, { ...env, DB: countingD1 }, {
        waitUntil: (p: Promise<unknown>) => {
          waitUntilPromises.push(p)
        },
        passThroughOnException: () => undefined,
      } as unknown as ExecutionContext)
      await Promise.allSettled(waitUntilPromises)
      return { res, roundTrips }
    }

    const groupIds = Array.from({ length: 120 }, () => crypto.randomUUID())
    await env.DB.batch(
      groupIds.map((g, i) =>
        env.DB.prepare(
          'insert into groups (uuid, organization_uuid, name, access_all, created_at, updated_at) values (?1, ?2, ?3, 0, ?4, ?4)',
        ).bind(g, orgId, `Group ${i}`, now),
      ),
    )
    await env.DB.batch(
      groupIds.map((g) =>
        env.DB.prepare(
          'insert into collections_groups (collection_uuid, group_uuid, read_only, hide_passwords, manage) values (?1, ?2, 1, 0, 0)',
        ).bind(defaultCollectionId, g),
      ),
    )
    const gd = await countFetch(owner.token, `/api/organizations/${orgId}/groups/details`)
    expect(gd.res.status).toBe(200)
    expect(gd.roundTrips).toBeLessThan(15)
    const groupDetails = (await gd.res.json()) as { data: { collections: unknown[] }[] }
    expect(groupDetails.data).toHaveLength(120)
    expect(groupDetails.data[0]?.collections).toHaveLength(1)

    // 120 org ciphers: bulk soft-delete, bulk restore, and bulk move succeed in bounded D1 round-trips.
    const cipherIds = Array.from({ length: 120 }, () => crypto.randomUUID())
    await env.DB.batch(
      cipherIds.map((id) =>
        env.DB.prepare(
          "insert into ciphers (uuid, organization_uuid, atype, name, data, created_at, updated_at) values (?1, ?2, 1, '2.bulk', '{}', ?3, ?3)",
        ).bind(id, orgId, now),
      ),
    )
    await env.DB.batch(
      cipherIds.map((id) =>
        env.DB.prepare(
          'insert into ciphers_collections (cipher_uuid, collection_uuid) values (?1, ?2)',
        ).bind(id, defaultCollectionId),
      ),
    )
    const delCiphers = await countFetch(owner.token, '/api/ciphers/delete', 'PUT', {
      ids: cipherIds,
    })
    expect(delCiphers.res.status).toBe(200)
    expect(delCiphers.roundTrips).toBeLessThan(25)

    const restoreCiphers = await countFetch(owner.token, '/api/ciphers/restore', 'PUT', {
      ids: cipherIds,
    })
    expect(restoreCiphers.res.status).toBe(200)
    expect(restoreCiphers.roundTrips).toBeLessThan(30)
    const restored = (await restoreCiphers.res.json()) as { data: unknown[] }
    expect(restored.data).toHaveLength(120)

    const folder = await owner.json('/api/folders', 'POST', { name: '2.f25-folder' })
    const moveCiphers = await countFetch(owner.token, '/api/ciphers/move', 'PUT', {
      ids: cipherIds,
      folderId: folder.id,
    })
    expect(moveCiphers.res.status).toBe(204)
    expect(moveCiphers.roundTrips).toBeLessThan(25)

    // 120 members: bulk enable-secrets-manager via runOps succeeds in bounded D1 round-trips.
    const memberIds = Array.from({ length: 120 }, () => crypto.randomUUID())
    await env.DB.batch(
      memberIds.map((m, i) =>
        env.DB.prepare(
          "insert into users_organizations (uuid, organization_uuid, email, akey, access_all, status, atype, created_at, updated_at) values (?1, ?2, ?3, '', 0, 0, 2, ?4, ?4)",
        ).bind(m, orgId, `m${i}@example.com`, now),
      ),
    )
    const smEnable = await countFetch(
      owner.token,
      `/api/organizations/${orgId}/users/enable-secrets-manager`,
      'PUT',
      { ids: memberIds },
    )
    expect(smEnable.res.status).toBe(200)
    expect(smEnable.roundTrips).toBeLessThan(20)
    const smBody = (await smEnable.res.json()) as { data: { id: string; error: string | null }[] }
    expect(smBody.data).toHaveLength(120)
    expect(smBody.data.every((r) => r.error === null)).toBe(true)

    // 120 Secrets Manager secrets: POST /api/secrets/delete succeeds in bounded D1 round-trips.
    const project = await owner.json(`/api/organizations/${orgId}/projects`, 'POST', {
      name: '2.f25-proj',
    })
    const secretIds = Array.from({ length: 120 }, () => crypto.randomUUID())
    await env.DB.batch(
      secretIds.map((s) =>
        env.DB.prepare(
          "insert into sm_secrets (uuid, organization_uuid, key, value, note, created_at, updated_at) values (?1, ?2, '2.k', '2.v', '', ?3, ?3)",
        ).bind(s, orgId, now),
      ),
    )
    await env.DB.batch(
      secretIds.map((s) =>
        env.DB.prepare(
          'insert into sm_secrets_projects (secret_uuid, project_uuid) values (?1, ?2)',
        ).bind(s, project.id),
      ),
    )
    const delSecrets = await countFetch(owner.token, '/api/secrets/delete', 'POST', secretIds)
    expect(delSecrets.res.status).toBe(200)
    expect(delSecrets.roundTrips).toBeLessThan(25)
    const delSecretsBody = (await delSecrets.res.json()) as {
      data: { id: string; error: string | null }[]
    }
    expect(delSecretsBody.data).toHaveLength(120)
    expect(delSecretsBody.data.every((r) => r.error === null)).toBe(true)
  })
})

describe('Audit Wave 3: SCIM and Custom-role blanket permission guards when admin access is restricted', () => {
  const setupRestricted = async (prefix: string) => {
    const owner = await actor(`${prefix}-owner@example.com`)
    const admin = await actor(`${prefix}-admin@example.com`)
    const { id: orgId, defaultCollectionId } = await createOrg(owner)
    const adminMemberId = await addMember(owner, orgId, admin, { type: 1 })
    const item = await createOrgItem(owner, orgId, defaultCollectionId, '2.secret')
    const manageGroup = await owner.json(`/api/organizations/${orgId}/groups`, 'POST', {
      name: 'manage-group',
      collections: [
        { id: defaultCollectionId, readOnly: false, hidePasswords: false, manage: true },
      ],
    })
    const accessAllGroup = await owner.json(`/api/organizations/${orgId}/groups`, 'POST', {
      name: 'all-group',
      accessAll: true,
    })
    const plainGroup = await owner.json(`/api/organizations/${orgId}/groups`, 'POST', {
      name: 'plain-group',
      accessAll: false,
    })
    const off = await owner.call(`/api/organizations/${orgId}/collection-management`, 'PUT', {
      limitCollectionCreation: true,
      limitCollectionDeletion: true,
      limitItemDeletion: false,
      allowAdminAccessToAllCollectionItems: false,
    })
    expect(off.status).toBe(200)
    expect((await admin.call(`/api/ciphers/${item.id}`)).status).toBe(404)
    return {
      owner,
      admin,
      orgId,
      adminMemberId,
      item,
      manageGroup,
      accessAllGroup,
      plainGroup,
      defaultCollectionId,
    }
  }

  for (const which of ['manageGroup', 'accessAllGroup'] as const) {
    it(`refuses SCIM PATCH adding an Admin to ${which} when allowAdminAccessToAllCollectionItems is off`, async () => {
      const s = await setupRestricted(`w3-scim-${which.toLowerCase()}`)
      const scimKey = await orgApiKey(s.admin, s.orgId, 2)
      expect(
        (await s.admin.call(`/api/organizations/${s.orgId}/scim-config`, 'PUT', { enabled: true }))
          .status,
      ).toBe(200)

      const patch = await raw(`/scim/v2/${s.orgId}/Groups/${s[which].id}`, {
        method: 'PATCH',
        headers: bearer(scimKey),
        body: {
          schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
          Operations: [{ op: 'add', path: 'members', value: [{ value: s.adminMemberId }] }],
        },
      })
      expect(patch.status).toBe(403)
      expect((await s.admin.call(`/api/ciphers/${s.item.id}`)).status).toBe(404)
    })
  }

  it('allows SCIM PATCH for groups without collection or accessAll grants and blocks SCIM restore of granted members when restricted', async () => {
    const s = await setupRestricted('w3-scim-plain-restore')
    const scimKey = await orgApiKey(s.admin, s.orgId, 2)
    expect(
      (await s.admin.call(`/api/organizations/${s.orgId}/scim-config`, 'PUT', { enabled: true }))
        .status,
    ).toBe(200)

    // Group with no collection grants and accessAll=false stays allowed via SCIM.
    const plainPatch = await raw(`/scim/v2/${s.orgId}/Groups/${s.plainGroup.id}`, {
      method: 'PATCH',
      headers: bearer(scimKey),
      body: {
        schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
        Operations: [{ op: 'add', path: 'members', value: [{ value: s.adminMemberId }] }],
      },
    })
    expect(plainPatch.status).toBe(200)

    // Revoked member with collection access cannot be restored via SCIM when restricted.
    const granted = await actor('w3-scim-restore-granted@example.com')
    const grantedId = await addMember(s.owner, s.orgId, granted, {
      type: 2,
      collections: [
        { id: s.defaultCollectionId, readOnly: true, hidePasswords: false, manage: false },
      ],
    })
    expect(
      (await s.owner.call(`/api/organizations/${s.orgId}/users/${grantedId}/revoke`, 'PUT')).status,
    ).toBe(200)

    const restoreGranted = await raw(`/scim/v2/${s.orgId}/Users/${grantedId}`, {
      method: 'PATCH',
      headers: bearer(scimKey),
      body: {
        schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
        Operations: [{ op: 'replace', path: 'active', value: true }],
      },
    })
    expect(restoreGranted.status).toBe(403)

    // Revoked member without any collection/group/blanket grants can still be restored via SCIM.
    const bare = await actor('w3-scim-restore-bare@example.com')
    const bareId = await addMember(s.owner, s.orgId, bare, { type: 2 })
    expect(
      (await s.owner.call(`/api/organizations/${s.orgId}/users/${bareId}/revoke`, 'PUT')).status,
    ).toBe(200)

    const restoreBare = await raw(`/scim/v2/${s.orgId}/Users/${bareId}`, {
      method: 'PATCH',
      headers: bearer(scimKey),
      body: {
        schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
        Operations: [{ op: 'replace', path: 'active', value: true }],
      },
    })
    expect(restoreBare.status).toBe(200)
  })

  for (const perm of ['editAnyCollection', 'manageCiphers', 'deleteAnyCollection'] as const) {
    it(`blocks Admin from granting Custom ${perm} via invite, update, or restore when restricted`, async () => {
      const s = await setupRestricted(`w3-custom-${perm.toLowerCase()}`)
      const target = await actor(`w3-custom-target-${perm.toLowerCase()}@example.com`)

      // Local invite as Custom with blanket permission -> 403 for Admin without accessAll.
      const inviteRes = await s.admin.call(`/api/organizations/${s.orgId}/users/invite`, 'POST', {
        emails: [target.email],
        type: 4,
        accessAll: false,
        collections: [],
        groups: [],
        permissions: { [perm]: true },
      })
      expect(inviteRes.status).toBe(403)

      // Update an existing User to Custom with blanket permission -> 403 for Admin without accessAll.
      const targetMemberId = await addMember(s.owner, s.orgId, target, { type: 2 })
      const updateRes = await s.admin.call(
        `/api/organizations/${s.orgId}/users/${targetMemberId}`,
        'PUT',
        {
          type: 4,
          accessAll: false,
          collections: [],
          groups: [],
          permissions: { [perm]: true },
        },
      )
      expect(updateRes.status).toBe(403)

      // Owner can grant the blanket permission, then revoke the member.
      const ownerGrant = await s.owner.call(
        `/api/organizations/${s.orgId}/users/${targetMemberId}`,
        'PUT',
        {
          type: 4,
          accessAll: false,
          collections: [],
          groups: [],
          permissions: { [perm]: true },
        },
      )
      expect(ownerGrant.status).toBe(200)
      expect(
        (await s.owner.call(`/api/organizations/${s.orgId}/users/${targetMemberId}/revoke`, 'PUT'))
          .status,
      ).toBe(200)

      // Admin without accessAll cannot restore the revoked Custom member with blanket permission.
      const restoreRes = await s.admin.call(
        `/api/organizations/${s.orgId}/users/${targetMemberId}/restore`,
        'PUT',
      )
      expect(restoreRes.status).toBe(403)

      // Owner can restore the member.
      const ownerRestore = await s.owner.call(
        `/api/organizations/${s.orgId}/users/${targetMemberId}/restore`,
        'PUT',
      )
      expect(ownerRestore.status).toBe(200)
    })
  }

  it('blocks SCIM PATCH email redirect on pending invitations with grants when restricted, while allowing plain pending invitations', async () => {
    const s = await setupRestricted('w3-scim-email-redirect')
    const scimKey = await orgApiKey(s.admin, s.orgId, 2)
    expect(
      (await s.admin.call(`/api/organizations/${s.orgId}/scim-config`, 'PUT', { enabled: true }))
        .status,
    ).toBe(200)

    const invitePending = async (
      email: string,
      opts: {
        type: number
        accessAll?: boolean
        collections?: { id: string; readOnly: boolean; hidePasswords: boolean; manage: boolean }[]
        permissions?: Record<string, boolean>
      },
    ) => {
      const res = await s.owner.call(`/api/organizations/${s.orgId}/users/invite`, 'POST', {
        emails: [email],
        type: opts.type,
        accessAll: opts.accessAll ?? false,
        collections: opts.collections ?? [],
        groups: [],
        ...(opts.permissions ? { permissions: opts.permissions } : {}),
      })
      expect(res.status).toBe(200)
      const list = await s.owner.json(`/api/organizations/${s.orgId}/users`)
      const row = list.data.find((u: { email: string; id: string }) => u.email === email)
      expect(row?.id).toBeTruthy()
      return row.id as string
    }

    const patchEmail = (memberId: string, nextEmail: string) =>
      raw(`/scim/v2/${s.orgId}/Users/${memberId}`, {
        method: 'PATCH',
        headers: bearer(scimKey),
        body: {
          schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
          Operations: [{ op: 'replace', path: 'emails[type eq "work"].value', value: nextEmail }],
        },
      })

    // Pending invitation with direct collection grant -> 403.
    const colInviteId = await invitePending('w3-scim-pend-col@example.com', {
      type: 2,
      collections: [
        { id: s.defaultCollectionId, readOnly: true, hidePasswords: false, manage: false },
      ],
    })
    expect((await patchEmail(colInviteId, 'w3-scim-hijack-col@example.com')).status).toBe(403)

    // Pending invitation with accessAll -> 403.
    const allInviteId = await invitePending('w3-scim-pend-all@example.com', {
      type: 2,
      accessAll: true,
    })
    expect((await patchEmail(allInviteId, 'w3-scim-hijack-all@example.com')).status).toBe(403)

    // Pending invitation with Custom editAnyCollection -> 403.
    const customInviteId = await invitePending('w3-scim-pend-custom@example.com', {
      type: 4,
      permissions: { editAnyCollection: true },
    })
    expect((await patchEmail(customInviteId, 'w3-scim-hijack-custom@example.com')).status).toBe(403)

    // Plain pending invitation without grants -> 200.
    const plainInviteId = await invitePending('w3-scim-pend-plain@example.com', {
      type: 2,
    })
    const plainRes = await patchEmail(plainInviteId, 'w3-scim-pend-plain-renamed@example.com')
    expect(plainRes.status).toBe(200)
    const plainBody = (await plainRes.json()) as { userName?: string }
    expect(plainBody.userName).toBe('w3-scim-pend-plain-renamed@example.com')
  })
})
