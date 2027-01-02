import type { Context } from 'hono'
import { sha256B64u } from '../auth/crypto'
import type { Env, SmActor } from '../env'
import type { SmContext } from './access'

type Machine = Extract<SmActor, { kind: 'machine' }>

const grants = (map: SmContext['projects']) =>
  [...map].sort(([a], [b]) => a.localeCompare(b)).map(([id, rw]) => [id, rw.read, rw.write])

/**
 * Machine policies are direct grants. Their writes commit with the organisation revision, as do
 * project-namespace mutations. Membership and group grants can change independently, so member
 * validators also bind the base member and group access maps; namespace-lease effective access is
 * not covered by those maps alone and is bound separately through `leaseKey` and the organisation
 * revision. Machine list requests load grants and namespace context before checking the validator.
 * Only call after the live token and resource checks have passed.
 */
export async function privateEtag(
  c: Context<Env>,
  scope: SmContext | Machine,
  resource: string,
): Promise<Response | null> {
  if (scope.revision === undefined) return null
  const actor = 'actor' in scope ? scope.actor : scope
  const identity =
    actor.kind === 'machine'
      ? [actor.organizationUuid, actor.serviceAccountUuid, actor.accessTokenUuid]
      : [actor.user.uuid]
  const member =
    'actor' in scope && scope.actor.kind === 'user'
      ? [
          scope.orgUuid,
          scope.memberUuid,
          scope.admin,
          grants(scope.projects),
          grants(scope.secrets),
          grants(scope.serviceAccounts),
        ]
      : null
  const leaseKey =
    'namespaceLease' in scope
      ? scope.namespaceLease
        ? [
            scope.namespaceLease.lease.uuid,
            scope.namespaceLease.lease.grantGeneration,
            scope.namespaceLease.lease.orgGrantGeneration,
            scope.namespaceLease.lease.operation,
          ]
        : (scope.presentedLeaseId ?? null)
      : null
  const digest = await sha256B64u(
    JSON.stringify([resource, scope.revision, actor.kind, identity, member, leaseKey]),
  )
  const etag = `W/"${digest}"`
  c.set('privateEtag', etag)
  const supplied = c.req.header('If-None-Match')
  if (!supplied) return null
  // Weak comparison for GET/HEAD. The wildcard is valid only as the entire field value.
  const matches =
    supplied.trim() === '*' ||
    supplied.split(',').some((value) => {
      const candidate = value.trim()
      return candidate === etag || candidate === etag.slice(2)
    })
  return matches ? c.body(null, 304) : null
}
