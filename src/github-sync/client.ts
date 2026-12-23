// Outbound GitHub Actions REST API client for repository and organisation secrets and variables
// (mo-5pc8yw). Never logs or includes secret values, tokens or remote response bodies in errors.
import type { Fetcher } from '../integrations/destinations'
import { sealForGithubActions } from './sealed-box'
import type { OrgVisibility, SyncScope } from './validation'

const GITHUB_API_VERSION = '2022-11-28'
const USER_AGENT = 'Cloudwarden-GitHub-Sync/1'

export class GithubSyncError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message)
  }
}

export interface GithubTargetDestination {
  scope: SyncScope
  owner: string
  repo: string | null
  apiBaseUrl: string
}

export interface ActionsPublicKey {
  keyId: string
  key: string
}

function baseHeaders(token: string, jsonBody = false): Record<string, string> {
  return {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${token}`,
    'X-GitHub-Api-Version': GITHUB_API_VERSION,
    'User-Agent': USER_AGENT,
    ...(jsonBody ? { 'Content-Type': 'application/json' } : {}),
  }
}

function actionsPrefix(dest: GithubTargetDestination): string {
  const base = dest.apiBaseUrl.replace(/\/+$/, '')
  const owner = encodeURIComponent(dest.owner)
  if (dest.scope === 'repository') {
    if (!dest.repo) throw new GithubSyncError('Repository target is missing a repository name.')
    return `${base}/repos/${owner}/${encodeURIComponent(dest.repo)}/actions`
  }
  return `${base}/orgs/${owner}/actions`
}

/** Fetches the X25519 public key used to seal Actions secrets for a repository or organisation. */
export async function fetchActionsPublicKey(
  fetcher: Fetcher,
  dest: GithubTargetDestination,
  githubToken: string,
): Promise<ActionsPublicKey> {
  const url = `${actionsPrefix(dest)}/secrets/public-key`
  const res = await fetcher(url, {
    method: 'GET',
    headers: baseHeaders(githubToken),
    redirect: 'manual',
  })
  if (!res.ok) {
    throw new GithubSyncError(
      `GitHub public key request failed with HTTP ${res.status}.`,
      res.status,
    )
  }
  let body: { key_id?: unknown; key?: unknown }
  try {
    body = (await res.json()) as { key_id?: unknown; key?: unknown }
  } catch {
    throw new GithubSyncError('GitHub returned an invalid public key response.')
  }
  if (
    typeof body.key_id !== 'string' ||
    !body.key_id ||
    typeof body.key !== 'string' ||
    !body.key
  ) {
    throw new GithubSyncError('GitHub public key response is missing key_id or key.')
  }
  return { keyId: body.key_id, key: body.key }
}

export interface UpsertSecretInput {
  name: string
  value: string
  visibility?: OrgVisibility | null
  selectedRepositoryIds?: number[] | null
}

/** Encrypts `value` with libsodium sealed-box and PUTs it to the GitHub Actions secrets API. */
export async function upsertActionsSecret(
  fetcher: Fetcher,
  dest: GithubTargetDestination,
  githubToken: string,
  publicKey: ActionsPublicKey,
  item: UpsertSecretInput,
): Promise<void> {
  const encryptedValue = sealForGithubActions(item.value, publicKey.key)
  const payload: Record<string, unknown> = {
    encrypted_value: encryptedValue,
    key_id: publicKey.keyId,
  }
  if (dest.scope === 'organization') {
    const visibility = item.visibility ?? 'private'
    payload.visibility = visibility
    if (visibility === 'selected') {
      payload.selected_repository_ids = item.selectedRepositoryIds ?? []
    }
  }
  const url = `${actionsPrefix(dest)}/secrets/${encodeURIComponent(item.name)}`
  const res = await fetcher(url, {
    method: 'PUT',
    headers: baseHeaders(githubToken, true),
    body: JSON.stringify(payload),
    redirect: 'manual',
  })
  if (!res.ok) {
    throw new GithubSyncError(`GitHub secret sync failed with HTTP ${res.status}.`, res.status)
  }
}

export interface UpsertVariableInput {
  name: string
  value: string
  visibility?: OrgVisibility | null
  selectedRepositoryIds?: number[] | null
}

/**
 * Updates an existing GitHub Actions variable via PATCH, or creates it via POST on HTTP 404.
 * If a concurrent create causes POST to answer HTTP 409, retries PATCH once.
 */
export async function upsertActionsVariable(
  fetcher: Fetcher,
  dest: GithubTargetDestination,
  githubToken: string,
  item: UpsertVariableInput,
): Promise<void> {
  const payload: Record<string, unknown> = {
    name: item.name,
    value: item.value,
  }
  if (dest.scope === 'organization') {
    const visibility = item.visibility ?? 'private'
    payload.visibility = visibility
    if (visibility === 'selected') {
      payload.selected_repository_ids = item.selectedRepositoryIds ?? []
    }
  }
  const body = JSON.stringify(payload)
  const prefix = actionsPrefix(dest)
  const patchUrl = `${prefix}/variables/${encodeURIComponent(item.name)}`
  const postUrl = `${prefix}/variables`

  const patchRes = await fetcher(patchUrl, {
    method: 'PATCH',
    headers: baseHeaders(githubToken, true),
    body,
    redirect: 'manual',
  })
  if (patchRes.ok) return
  if (patchRes.status !== 404) {
    throw new GithubSyncError(
      `GitHub variable update failed with HTTP ${patchRes.status}.`,
      patchRes.status,
    )
  }

  const postRes = await fetcher(postUrl, {
    method: 'POST',
    headers: baseHeaders(githubToken, true),
    body,
    redirect: 'manual',
  })
  if (postRes.ok) return
  if (postRes.status === 409) {
    const retryRes = await fetcher(patchUrl, {
      method: 'PATCH',
      headers: baseHeaders(githubToken, true),
      body,
      redirect: 'manual',
    })
    if (retryRes.ok) return
    throw new GithubSyncError(
      `GitHub variable update failed with HTTP ${retryRes.status}.`,
      retryRes.status,
    )
  }
  throw new GithubSyncError(
    `GitHub variable creation failed with HTTP ${postRes.status}.`,
    postRes.status,
  )
}
