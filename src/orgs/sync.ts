import type { Db } from '../db'
import type { Bindings } from '../env'
import { orgAttachmentsByCipher } from '../vault/attachments'
import { listAccessibleCollections, loadUserAccess } from './access'
import { listOrgCipherRows, orgCipherJson } from './ciphers'
import { listUserPolicies, policyJson } from './policies'
import { collectionDetailsJson } from './views'

/** The organisation parts of a sync response: collections, shared items and policies. */
export async function orgSyncData(env: Bindings, db: Db, userUuid: string) {
  const ua = await loadUserAccess(db, userUuid)
  const [collections, ciphers, policies] = await Promise.all([
    listAccessibleCollections(db, userUuid, ua),
    listOrgCipherRows(db, userUuid, ua),
    listUserPolicies(db, userUuid),
  ])
  const visible = new Set(ciphers.filter((r) => !r.access.restricted).map((r) => r.cipher.uuid))
  const attachments =
    visible.size > 0
      ? await orgAttachmentsByCipher(
          env,
          db,
          ua.members.map((m) => m.organizationUuid),
          visible,
        )
      : new Map()
  return {
    collections: collections.map((r) => collectionDetailsJson(r.collection, r.access)),
    ciphers: ciphers.map((r) =>
      orgCipherJson(r, r.access.restricted ? null : (attachments.get(r.cipher.uuid) ?? null)),
    ),
    policies: policies.map(policyJson),
  }
}
