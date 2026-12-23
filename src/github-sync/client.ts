// Outbound GitHub Actions REST API client for repository and organisation secrets and variables
// (mo-5pc8yw). Never logs or includes secret values, tokens or remote response bodies in errors.
import type { Fetcher } from '../integrations/destinations'
import { sealForGithubActions } from './sealed-box'
import type { OrgVisibility, SyncScope } from './validation'

const GITHUB_API_VERSION = '2022-11-28'
const USER_AGENT = 'Cloudwarden-GitHub-Sync/1'

export const GITHUB_REQUEST_TIMEOUT_MS = 10_000
export const MAX_GITHUB_RESPONSE_BYTES = 16 * 1024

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

export interface GithubRequestOptions {
  timeoutMs?: number
  maxResponseBytes?: number
  deadlineMs?: number
  clock?: () => number
  signal?: AbortSignal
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

function resolveTimeoutMs(options?: GithubRequestOptions): number {
  const base = options?.timeoutMs ?? GITHUB_REQUEST_TIMEOUT_MS
  if (options?.deadlineMs === undefined) return base
  const now = (options.clock ?? Date.now)()
  const remaining = options.deadlineMs - now
  if (remaining <= 0) {
    throw new GithubSyncError('GitHub Actions sync timed out.')
  }
  return Math.min(base, remaining)
}

/**
 * Runs a single outbound request with an `AbortController` timer that remains active until
 * `consume(res, signal)` finishes reading or cancelling the response body.
 */
async function withBoundedRequest<T>(
  fetcher: Fetcher,
  url: string,
  init: Omit<RequestInit, 'signal'>,
  options: GithubRequestOptions | undefined,
  consume: (res: Response, signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const timeoutMs = resolveTimeoutMs(options)
  const ctl = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    ctl.abort()
  }, timeoutMs)

  const onExternalAbort = () => ctl.abort()
  if (options?.signal) {
    if (options.signal.aborted) {
      clearTimeout(timer)
      throw new GithubSyncError('GitHub Actions sync timed out.')
    }
    options.signal.addEventListener('abort', onExternalAbort, { once: true })
  }

  let res: Response | null = null
  try {
    res = await fetcher(url, { ...init, signal: ctl.signal })
    return await consume(res, ctl.signal)
  } catch (err) {
    if (timedOut || ctl.signal.aborted) {
      throw new GithubSyncError('GitHub API request timed out.')
    }
    throw err
  } finally {
    clearTimeout(timer)
    options?.signal?.removeEventListener('abort', onExternalAbort)
    if (res?.body && !res.bodyUsed) {
      await res.body.cancel().catch(() => {})
    }
  }
}

/** Reads a response body as UTF-8 while enforcing `maxBytes` and `signal` abort/timeout. */
export async function readBoundedResponseText(
  res: Response,
  maxBytes: number,
  signal: AbortSignal,
): Promise<string> {
  const declared = res.headers.get('content-length')
  if (declared !== null) {
    const parsedLen = Number(declared)
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      await res.body?.cancel().catch(() => {})
      throw new GithubSyncError('GitHub API response exceeded the maximum allowed size.')
    }
  }
  if (!res.body) return ''

  const reader = res.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0

  let abortReject: ((err: Error) => void) | null = null
  const abortPromise = new Promise<never>((_resolve, reject) => {
    abortReject = reject
  })
  const onAbort = () => {
    void reader.cancel().catch(() => {})
    abortReject?.(new GithubSyncError('GitHub API request timed out.'))
  }
  if (signal.aborted) {
    await reader.cancel().catch(() => {})
    throw new GithubSyncError('GitHub API request timed out.')
  }
  signal.addEventListener('abort', onAbort, { once: true })

  try {
    for (;;) {
      const next = await Promise.race([reader.read(), abortPromise])
      if (next.done) break
      const chunk = next.value
      total += chunk.byteLength
      if (total > maxBytes) {
        await reader.cancel().catch(() => {})
        throw new GithubSyncError('GitHub API response exceeded the maximum allowed size.')
      }
      chunks.push(chunk)
    }
  } finally {
    signal.removeEventListener('abort', onAbort)
    reader.releaseLock()
  }

  const combined = new Uint8Array(total)
  let offset = 0
  for (const c of chunks) {
    combined.set(c, offset)
    offset += c.byteLength
  }
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(combined)
}

/** Fetches the X25519 public key used to seal Actions secrets for a repository or organisation. */
export async function fetchActionsPublicKey(
  fetcher: Fetcher,
  dest: GithubTargetDestination,
  githubToken: string,
  options?: GithubRequestOptions,
): Promise<ActionsPublicKey> {
  const url = `${actionsPrefix(dest)}/secrets/public-key`
  const maxBytes = options?.maxResponseBytes ?? MAX_GITHUB_RESPONSE_BYTES

  return withBoundedRequest(
    fetcher,
    url,
    {
      method: 'GET',
      headers: baseHeaders(githubToken),
      redirect: 'manual',
    },
    options,
    async (res, signal) => {
      if (!res.ok) {
        await res.body?.cancel().catch(() => {})
        throw new GithubSyncError(
          `GitHub public key request failed with HTTP ${res.status}.`,
          res.status,
        )
      }
      const rawText = await readBoundedResponseText(res, maxBytes, signal)
      let body: { key_id?: unknown; key?: unknown }
      try {
        body = JSON.parse(rawText) as { key_id?: unknown; key?: unknown }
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
    },
  )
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
  options?: GithubRequestOptions,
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
  await withBoundedRequest(
    fetcher,
    url,
    {
      method: 'PUT',
      headers: baseHeaders(githubToken, true),
      body: JSON.stringify(payload),
      redirect: 'manual',
    },
    options,
    async (res) => {
      await res.body?.cancel().catch(() => {})
      if (!res.ok) {
        throw new GithubSyncError(`GitHub secret sync failed with HTTP ${res.status}.`, res.status)
      }
    },
  )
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
  options?: GithubRequestOptions,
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

  const patchStatus = await withBoundedRequest(
    fetcher,
    patchUrl,
    {
      method: 'PATCH',
      headers: baseHeaders(githubToken, true),
      body,
      redirect: 'manual',
    },
    options,
    async (res) => {
      await res.body?.cancel().catch(() => {})
      return { ok: res.ok, status: res.status }
    },
  )
  if (patchStatus.ok) return
  if (patchStatus.status !== 404) {
    throw new GithubSyncError(
      `GitHub variable update failed with HTTP ${patchStatus.status}.`,
      patchStatus.status,
    )
  }

  const postStatus = await withBoundedRequest(
    fetcher,
    postUrl,
    {
      method: 'POST',
      headers: baseHeaders(githubToken, true),
      body,
      redirect: 'manual',
    },
    options,
    async (res) => {
      await res.body?.cancel().catch(() => {})
      return { ok: res.ok, status: res.status }
    },
  )
  if (postStatus.ok) return
  if (postStatus.status === 409) {
    const retryStatus = await withBoundedRequest(
      fetcher,
      patchUrl,
      {
        method: 'PATCH',
        headers: baseHeaders(githubToken, true),
        body,
        redirect: 'manual',
      },
      options,
      async (res) => {
        await res.body?.cancel().catch(() => {})
        return { ok: res.ok, status: res.status }
      },
    )
    if (retryStatus.ok) return
    throw new GithubSyncError(
      `GitHub variable update failed with HTTP ${retryStatus.status}.`,
      retryStatus.status,
    )
  }
  throw new GithubSyncError(
    `GitHub variable creation failed with HTTP ${postStatus.status}.`,
    postStatus.status,
  )
}
