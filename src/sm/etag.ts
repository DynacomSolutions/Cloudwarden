import type { Context } from 'hono'
import { sha256B64u } from '../auth/crypto'
import type { Env } from '../env'
import type { SmContext } from './access'

/**
 * Adds a caller-scoped validator to a private Secrets Manager response.
 * The organisation revision invalidates the tag after any Secrets Manager write, while the
 * actor and policy scope prevent one caller's representation from matching another caller's.
 */
export async function privateEtag(
  c: Context<Env>,
  ctx: SmContext,
  revision: number,
  resource: string,
): Promise<Response | null> {
  const actor =
    ctx.actor.kind === 'machine'
      ? `machine:${ctx.actor.serviceAccountUuid}`
      : `user:${ctx.actor.user.uuid}`
  const policy = (
    map: SmContext['projects'] | SmContext['secrets'] | SmContext['serviceAccounts'],
  ) =>
    [...map.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([id, rw]) => `${id}:${rw.read ? 1 : 0}${rw.write ? 1 : 0}`)
      .join(',')
  const scope = [
    actor,
    ctx.memberUuid ?? '',
    ctx.serviceAccountUuid ?? '',
    ctx.admin ? 'admin' : 'member',
    policy(ctx.projects),
    policy(ctx.secrets),
    policy(ctx.serviceAccounts),
  ].join('|')
  const digest = await sha256B64u(`${ctx.orgUuid}|${revision}|${resource}|${scope}`)
  const etag = `W/"${digest}"`
  c.header('ETag', etag)
  c.header('Cache-Control', 'private, no-cache')
  c.header('Vary', 'Authorization')

  const supplied = c.req.header('If-None-Match')
  if (!supplied) return null
  const matches = supplied.split(',').some((value) => {
    const candidate = value.trim()
    return candidate === '*' || candidate === etag || candidate === etag.slice(2)
  })
  return matches ? c.body(null, 304) : null
}
