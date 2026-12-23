import { isBlockedIpLiteral, validateHost } from './icons/ssrf'

/**
 * Shared outbound HTTP guards: response size limits, abort-aware body reads across the full
 * request lifetime, redirect refusal, and DNS-over-HTTPS public-address checks.
 */

const DOH_URL = 'https://cloudflare-dns.com/dns-query'
const DOH_TIMEOUT_MS = 5_000
const DOH_MAX_BYTES = 64 * 1024

export class ResponseTooLargeError extends Error {
  constructor(message = 'Response exceeded the maximum allowed size.') {
    super(message)
    this.name = 'ResponseTooLargeError'
  }
}

export class OutboundError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options)
    this.name = 'OutboundError'
  }
}

export const isRedirectStatus = (status: number): boolean => status >= 300 && status < 400

const abortErrorOf = (signal: AbortSignal): unknown =>
  signal.reason ?? new DOMException('The operation was aborted.', 'AbortError')

/**
 * Reads a response body as UTF-8 while enforcing an optional byte limit and an optional
 * `AbortSignal` across the entire body stream (not only response headers).
 */
export async function readBoundedText(
  res: Response,
  opts: { maxBytes?: number; signal?: AbortSignal } = {},
): Promise<string> {
  const { maxBytes, signal } = opts
  const declared = Number(res.headers.get('content-length') ?? '0')
  if (maxBytes !== undefined && Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel().catch(() => {})
    throw new ResponseTooLargeError()
  }
  if (signal?.aborted) {
    await res.body?.cancel().catch(() => {})
    throw abortErrorOf(signal)
  }
  const reader = res.body?.getReader()
  if (!reader) return ''

  let onAbort: (() => void) | undefined
  const aborted = signal
    ? new Promise<never>((_, reject) => {
        onAbort = () => {
          void reader.cancel().catch(() => {})
          reject(abortErrorOf(signal))
        }
        if (signal.aborted) onAbort()
        else signal.addEventListener('abort', onAbort, { once: true })
      })
    : null

  const chunks: Uint8Array[] = []
  let total = 0
  try {
    for (;;) {
      const read = reader.read()
      const { done, value } = aborted ? await Promise.race([read, aborted]) : await read
      if (done) break
      total += value.byteLength
      if (maxBytes !== undefined && total > maxBytes) {
        await reader.cancel().catch(() => {})
        throw new ResponseTooLargeError()
      }
      chunks.push(value)
    }
  } finally {
    if (signal && onAbort) signal.removeEventListener('abort', onAbort)
  }

  const out = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    out.set(chunk, offset)
    offset += chunk.byteLength
  }
  return new TextDecoder().decode(out)
}

export const isLoopbackHttpUrl = (url: URL): boolean =>
  url.protocol === 'http:' && (url.hostname === '127.0.0.1' || url.hostname === 'localhost')

async function resolvePublicHost(
  host: string,
  fetcher: typeof fetch,
  timeoutMs = DOH_TIMEOUT_MS,
): Promise<string[]> {
  const addresses: string[] = []
  for (const type of ['A', 'AAAA'] as const) {
    const signal = AbortSignal.timeout(timeoutMs)
    const res = await fetcher(`${DOH_URL}?name=${encodeURIComponent(host)}&type=${type}`, {
      headers: { Accept: 'application/dns-json' },
      redirect: 'manual',
      signal,
    })
    if (isRedirectStatus(res.status) || !res.ok) {
      await res.body?.cancel().catch(() => {})
      throw new OutboundError('The host name could not be resolved.')
    }
    const text = await readBoundedText(res, { maxBytes: DOH_MAX_BYTES, signal })
    const body = JSON.parse(text) as { Answer?: { type: number; data: string }[] }
    const want = type === 'A' ? 1 : 28
    for (const answer of body.Answer ?? []) {
      if (answer.type === want && typeof answer.data === 'string') addresses.push(answer.data)
    }
  }
  return addresses
}

/**
 * Verifies that `url` targets a public HTTPS host whose A/AAAA records resolve exclusively to
 * publicly routable addresses. Non-default ports are rejected unless `allowNonDefaultPort` is set.
 * Plain loopback HTTP is allowed only when `allowLoopbackHttp` is explicitly set (local
 * development and e2e tests).
 */
export async function assertPublicUrl(
  url: URL,
  opts: {
    allowLoopbackHttp?: boolean
    allowNonDefaultPort?: boolean
    transport?: typeof fetch
  } = {},
): Promise<void> {
  if (opts.allowLoopbackHttp && isLoopbackHttpUrl(url)) return
  if (url.protocol !== 'https:') throw new OutboundError('The target URL must use https.')
  if (url.username || url.password) {
    throw new OutboundError('The target URL must not include credentials.')
  }
  if (!opts.allowNonDefaultPort && url.port !== '' && url.port !== '443') {
    throw new OutboundError('The target URL must use the default https port.')
  }
  const hostCheck = validateHost(url.hostname)
  if (!hostCheck.ok) throw new OutboundError('The target host is not a public host name.')

  const addresses = await resolvePublicHost(hostCheck.host, opts.transport ?? fetch)
  if (addresses.length === 0) throw new OutboundError('The target host name does not resolve.')
  if (addresses.some((addr) => isBlockedIpLiteral(addr))) {
    throw new OutboundError('The target host resolves to a private or reserved address.')
  }
}

export interface GuardedFetchOptions extends Omit<RequestInit, 'redirect'> {
  allowLoopbackHttp?: boolean
  allowNonDefaultPort?: boolean
  maxBytes?: number
  timeoutMs?: number
  transport?: typeof fetch
}

/**
 * Fetches an outbound URL with SSRF host/DNS checks, `redirect: 'manual'` plus 3xx rejection,
 * a bounded response body, and an `AbortSignal` that stays active across both headers and body.
 */
export async function guardedFetch(
  input: URL | string,
  opts: GuardedFetchOptions = {},
): Promise<{ response: Response; text: string }> {
  const {
    allowLoopbackHttp,
    allowNonDefaultPort,
    maxBytes,
    timeoutMs = 10_000,
    transport = fetch,
    ...rest
  } = opts
  const url = input instanceof URL ? input : new URL(input)
  await assertPublicUrl(url, { allowLoopbackHttp, allowNonDefaultPort, transport })
  const signal = rest.signal ?? AbortSignal.timeout(timeoutMs)
  const response = await transport(url.href, {
    ...rest,
    redirect: 'manual',
    signal,
  })
  if (isRedirectStatus(response.status)) {
    await response.body?.cancel().catch(() => {})
    throw new OutboundError('Redirects are not allowed.')
  }
  const text = await readBoundedText(response, { maxBytes, signal })
  return { response, text }
}
