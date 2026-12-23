// SSRF-safe outbound fetch for federation (TASKS #301). Peers are named by domain only: https on
// port 443, no IP literals, no redirects, and every A and AAAA record (resolved over DNS over
// HTTPS) must be a public address. A response size cap and a timeout bound each call.
import type { Bindings } from '../env'
import { ApiError } from '../errors'
import { isBlockedIpLiteral } from '../icons/ssrf'
import { isRedirectStatus, ResponseTooLargeError, readBoundedText } from '../outbound'

const DOH_URL = 'https://cloudflare-dns.com/dns-query'
const DOH_TIMEOUT_MS = 5_000
const DOH_MAX_BYTES = 64 * 1024
export const FETCH_TIMEOUT_MS = 15_000

/** Keeps the active request timeout attached to a Response through subsequent body reads. */
const responseTimeouts = new WeakMap<Response, { signal: AbortSignal; clear: () => void }>()

/** Releases the total-request deadline attached to a Response from `safeFetch`. */
export function clearResponseTimeout(res: Response): void {
  const timeout = responseTimeouts.get(res)
  if (!timeout) return
  timeout.clear()
  responseTimeouts.delete(res)
}

/** Lower-case host name, or null when it is not an acceptable peer domain. */
export function parsePeerDomain(input: string): string | null {
  const raw = input
    .trim()
    .toLowerCase()
    .replace(/^https:\/\//, '')
    .replace(/\/+$/, '')
  if (raw.length === 0 || raw.length > 253) return null
  // Host names only: letters, digits, hyphens and dots, at least one dot, no port, no IP literal.
  if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/.test(raw)) {
    return null
  }
  if (raw === 'localhost' || raw.endsWith('.localhost') || raw.endsWith('.local')) return null
  if (raw.endsWith('.internal') || raw.endsWith('.arpa')) return null
  return raw
}

type Transport = (r: Request) => Promise<Response>

const transportOf = (env: Bindings): Transport =>
  env.FEDERATION_TRANSPORT
    ? (r) => (env.FEDERATION_TRANSPORT as { fetch(r: Request): Promise<Response> }).fetch(r)
    : (r) => fetch(r)

async function resolve(transport: Transport, host: string, type: 'A' | 'AAAA') {
  const signal = AbortSignal.timeout(DOH_TIMEOUT_MS)
  let res: Response
  let text: string
  try {
    res = await transport(
      new Request(`${DOH_URL}?name=${encodeURIComponent(host)}&type=${type}`, {
        headers: { accept: 'application/dns-json' },
        redirect: 'manual',
        signal,
      }),
    )
    if (isRedirectStatus(res.status) || !res.ok) {
      await res.body?.cancel().catch(() => {})
      throw new ApiError(502, 'Could not resolve the peer domain.')
    }
    text = await readBoundedText(res, { maxBytes: DOH_MAX_BYTES, signal })
  } catch (err) {
    if (err instanceof ApiError) throw err
    throw new ApiError(502, 'Could not resolve the peer domain.')
  }
  const body = JSON.parse(text) as { Status?: number; Answer?: { type: number; data: string }[] }
  const want = type === 'A' ? 1 : 28
  return (body.Answer ?? []).filter((a) => a.type === want).map((a) => a.data)
}

/** Throws unless the host resolves only to public addresses. */
export async function assertPublicHost(env: Bindings, host: string): Promise<void> {
  const transport = transportOf(env)
  const [a, aaaa] = await Promise.all([
    resolve(transport, host, 'A'),
    resolve(transport, host, 'AAAA'),
  ])
  if (a.length + aaaa.length === 0) throw new ApiError(502, 'The peer domain does not resolve.')
  // Same address policy as the icon proxy and event integrations.
  if ([...a, ...aaaa].some(isBlockedIpLiteral)) {
    throw new ApiError(400, 'The peer domain resolves to a private or reserved address.')
  }
}

/**
 * Fetches an https URL on a vetted peer domain. Redirects are refused and the call times out
 * across both headers and body reads. `checkDns` can be skipped only for a request that just
 * checked the same host.
 */
export async function safeFetch(
  env: Bindings,
  request: Request,
  checkDns = true,
  timeoutMs = FETCH_TIMEOUT_MS,
) {
  const url = new URL(request.url)
  if (url.protocol !== 'https:' || url.port !== '' || url.username || url.password) {
    throw new ApiError(400, 'Federation only talks to https peers on the default port.')
  }
  if (!parsePeerDomain(url.hostname)) throw new ApiError(400, 'Invalid peer domain.')
  if (checkDns) await assertPublicHost(env, url.hostname)
  const controller = new AbortController()
  let timer: ReturnType<typeof setTimeout> | undefined = setTimeout(() => {
    controller.abort(new DOMException('The operation timed out.', 'TimeoutError'))
  }, timeoutMs)
  const clear = () => {
    if (timer !== undefined) {
      clearTimeout(timer)
      timer = undefined
    }
  }
  try {
    const res = await transportOf(env)(
      new Request(request, { redirect: 'manual', signal: controller.signal }),
    )
    if (isRedirectStatus(res.status)) {
      clear()
      await res.body?.cancel().catch(() => {})
      throw new ApiError(502, 'The peer answered with a redirect, which federation refuses.')
    }
    responseTimeouts.set(res, { signal: controller.signal, clear })
    return res
  } catch (err) {
    clear()
    if (err instanceof ApiError) throw err
    throw new ApiError(502, 'The peer could not be reached.')
  }
}

/**
 * Releases the total-request deadline on `res` and wraps its body stream with a per-chunk idle
 * timeout so large relayed attachments (up to 100 MiB) are not cut off by the 15 s request cap
 * while stalled upstream streams still abort.
 */
export function relayBody(
  res: Response,
  idleTimeoutMs = FETCH_TIMEOUT_MS,
): ReadableStream<Uint8Array> | null {
  clearResponseTimeout(res)
  if (!res.body) return null
  const reader = res.body.getReader()
  let idleTimer: ReturnType<typeof setTimeout> | undefined
  const clearIdle = () => {
    if (idleTimer !== undefined) {
      clearTimeout(idleTimer)
      idleTimer = undefined
    }
  }
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      const idle = new Promise<never>((_, reject) => {
        idleTimer = setTimeout(() => {
          void reader.cancel().catch(() => {})
          reject(new DOMException('The stream timed out while idle.', 'TimeoutError'))
        }, idleTimeoutMs)
      })
      try {
        const { done, value } = await Promise.race([reader.read(), idle])
        clearIdle()
        if (done) {
          controller.close()
          return
        }
        controller.enqueue(value)
      } catch (err) {
        clearIdle()
        controller.error(err)
      }
    },
    async cancel(reason) {
      clearIdle()
      await reader.cancel(reason).catch(() => {})
    },
  })
}

/** Reads a JSON body of at most `limit` bytes. */
export async function readJson<T>(res: Response, limit = 8 * 1024 * 1024): Promise<T> {
  const text = await readText(res, limit)
  try {
    return JSON.parse(text) as T
  } catch {
    throw new ApiError(502, 'The peer sent an invalid response.')
  }
}

export async function readText(res: Response, limit: number): Promise<string> {
  const timeout = responseTimeouts.get(res)
  try {
    return await readBoundedText(res, { maxBytes: limit, signal: timeout?.signal })
  } catch (err) {
    if (err instanceof ResponseTooLargeError) {
      throw new ApiError(502, 'The peer response is too large.')
    }
    throw new ApiError(502, 'The peer could not be reached.')
  } finally {
    clearResponseTimeout(res)
  }
}
