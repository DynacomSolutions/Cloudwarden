import type { Context } from 'hono'
import { toB64u, utf8 } from '../auth/crypto'
import { signingSecret, signJwt, verificationSecrets, verifyJwt } from '../auth/jwt'
import { assertUserBlobKey, isReservedBlobKey } from '../blob-keys'
import type { Bindings, Env } from '../env'
import { ApiError } from '../errors'

/**
 * Largest accepted attachment or Send file. Workers cap request bodies at 100 MB on the
 * Free and Pro plans (200 MB Business, 500 MB Enterprise); the limit is kept at the lowest.
 */
export const MAX_UPLOAD_BYTES = 100 * 1024 * 1024
/** Multipart framing allowed on top of the file bytes when checking Content-Length. */
export const MULTIPART_OVERHEAD = 64 * 1024
export const DOWNLOAD_TTL_SECONDS = 300

// Every key built from ids passes the reserved-prefix guard so nothing can reach `backups/`.
export const attachmentKey = (cipherId: string, attachmentId: string) =>
  assertUserBlobKey(`attachments/${cipherId}/${attachmentId}`)
export const attachmentVersionKey = (
  cipherId: string,
  attachmentId: string,
  version = crypto.randomUUID().replaceAll('-', ''),
) => assertUserBlobKey(`attachments/${cipherId}/${attachmentId}/${version}`)
export const sendFileKey = (sendId: string, fileId: string) =>
  assertUserBlobKey(`sends/${sendId}/${fileId}`)

/** R2 key of the blob of an Access Intelligence report (inline data or the uploaded file). */
export const orgReportKey = (orgId: string, reportId: string, blobId: string) =>
  assertUserBlobKey(`org-reports/${orgId}/${reportId}/${blobId}`)

export const sizeName = (bytes: number): string => {
  if (bytes < 1024) return `${bytes} Bytes`
  const units = ['KB', 'MB', 'GB']
  let value = bytes
  let unit = ''
  for (const u of units) {
    value /= 1024
    unit = u
    if (value < 1024) break
  }
  return `${Math.round(value * 100) / 100} ${unit}`
}

export const baseUrl = (env: Bindings) => env.DOMAIN.replace(/\/+$/, '')

interface BlobClaims {
  aud: string
  sub: string
  nbf: number
  exp: number
}

/** Purpose-bound key: HMAC(secret, label), so these tokens never verify as any other token. */
async function derive(secret: string, label: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    utf8(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  return toB64u(new Uint8Array(await crypto.subtle.sign('HMAC', key, utf8(label))))
}

export const signingKeyFor = (env: Bindings, label: string) => derive(signingSecret(env), label)
export const verificationKeysFor = (env: Bindings, label: string) =>
  Promise.all(verificationSecrets(env).map((s) => derive(s, label)))

/** Short-lived HMAC token naming one blob. `aud` separates attachments from Send files. */
export async function signBlobToken(env: Bindings, aud: string, sub: string): Promise<string> {
  const now = Math.floor(Date.now() / 1000)
  const claims: BlobClaims = { aud, sub, nbf: now - 5, exp: now + DOWNLOAD_TTL_SECONDS }
  return signJwt(claims, await signingKeyFor(env, `blob:${aud}`))
}

/** Returns true when the token is valid, unexpired and was issued for exactly this blob. */
export async function verifyBlobToken(
  env: Bindings,
  aud: string,
  sub: string,
  token: string | undefined,
): Promise<boolean> {
  if (!token) return false
  const claims = await verifyJwt<BlobClaims>(token, await verificationKeysFor(env, `blob:${aud}`))
  return !!claims && claims.aud === aud && claims.sub === sub
}

/** The subject of a valid, unexpired token of this audience, or null. */
export async function readBlobToken(
  env: Bindings,
  aud: string,
  token: string | undefined,
): Promise<string | null> {
  if (!token) return null
  const claims = await verifyJwt<BlobClaims>(token, await verificationKeysFor(env, `blob:${aud}`))
  return claims && claims.aud === aud ? claims.sub : null
}

const indexOf = (hay: Uint8Array, needle: Uint8Array): number =>
  Buffer.from(hay.buffer, hay.byteOffset, hay.byteLength).indexOf(needle)

/**
 * Transform that extracts the bytes of the first part of a multipart body without buffering
 * the file: the preamble and part headers are dropped and the closing delimiter is held back.
 */
function multipartFilePart(boundary: string): TransformStream<Uint8Array, Uint8Array> {
  const enc = new TextEncoder()
  const delim = enc.encode(`\r\n--${boundary}`)
  const headerEnd = enc.encode('\r\n\r\n')
  let state: 'preamble' | 'headers' | 'body' | 'done' = 'preamble'
  // A leading CRLF lets the first boundary match the same delimiter as later ones.
  let pending: Uint8Array = enc.encode('\r\n')
  const malformed = () => new ApiError(400, 'Malformed multipart body.')

  const append = (chunk: Uint8Array) => {
    const next = new Uint8Array(pending.length + chunk.length)
    next.set(pending)
    next.set(chunk, pending.length)
    pending = next
  }

  return new TransformStream({
    transform(chunk, controller) {
      if (state === 'done') return
      append(chunk)
      for (;;) {
        if (state === 'preamble') {
          const i = indexOf(pending, delim)
          if (i < 0) {
            pending = pending.slice(Math.max(0, pending.length - delim.length))
            return
          }
          pending = pending.slice(i + delim.length)
          state = 'headers'
        } else if (state === 'headers') {
          const i = indexOf(pending, headerEnd)
          if (i < 0) {
            if (pending.length > 8192) throw malformed()
            return
          }
          pending = pending.slice(i + headerEnd.length)
          state = 'body'
        } else {
          const i = indexOf(pending, delim)
          if (i >= 0) {
            if (i > 0) controller.enqueue(pending.slice(0, i))
            pending = new Uint8Array(0)
            state = 'done'
            return
          }
          const safe = pending.length - (delim.length - 1)
          if (safe > 0) {
            controller.enqueue(pending.slice(0, safe))
            pending = pending.slice(safe)
          }
          return
        }
      }
    },
    flush() {
      if (state !== 'done') throw malformed()
    },
  })
}

/**
 * Streams the single file part of a multipart upload into R2. The stored length must equal
 * `size`; otherwise nothing is kept and a 400 is thrown. The request body is never buffered.
 */
export async function storeMultipartUpload(
  c: Context<Env>,
  key: string,
  size: number,
): Promise<void> {
  const type = c.req.header('Content-Type') ?? ''
  const boundary = /^multipart\/form-data;.*boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(type)
  const b = boundary?.[1] ?? boundary?.[2]
  if (!b || !c.req.raw.body) throw new ApiError(400, 'Expected a multipart/form-data body.')
  const length = Number(c.req.header('Content-Length') ?? '0')
  if (length > MAX_UPLOAD_BYTES + MULTIPART_OVERHEAD) {
    throw new ApiError(413, 'The file is too large.')
  }
  const fixed = new FixedLengthStream(size)
  const stored = c.env.ATTACHMENTS.put(key, fixed.readable)
  const piped = c.req.raw.body.pipeThrough(multipartFilePart(b)).pipeTo(fixed.writable)
  try {
    await Promise.all([stored, piped])
  } catch {
    await c.env.ATTACHMENTS.delete(key).catch(() => {})
    throw new ApiError(400, 'The uploaded file does not match the declared size.')
  }
}

/** The stored file length lies outside the accepted range: the upload is wrong, not unlucky. */
export class SizeMismatchError extends ApiError {
  constructor() {
    super(400, 'The uploaded file does not match the declared size.')
  }
}

/** Part size of a streamed upload whose final size is only known at the end (R2 needs equal parts). */
const STREAM_PART_BYTES = 8 * 1024 * 1024

/**
 * Streams the single file part of a multipart upload into R2 when the final size is only roughly
 * known: the stored length must lie within `[min, max]`, otherwise nothing is kept and a 400 is
 * thrown. Uses an R2 multipart upload in 8 MiB parts, so memory stays bounded. Returns the stored
 * length.
 */
export async function storeMultipartUploadWithin(
  c: Context<Env>,
  key: string,
  min: number,
  max: number,
): Promise<number> {
  const type = c.req.header('Content-Type') ?? ''
  const boundary = /^multipart\/form-data;.*boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(type)
  const b = boundary?.[1] ?? boundary?.[2]
  if (!b || !c.req.raw.body) throw new ApiError(400, 'Expected a multipart/form-data body.')
  const length = Number(c.req.header('Content-Length') ?? '0')
  if (length > max + MULTIPART_OVERHEAD) throw new ApiError(413, 'The file is too large.')
  const upload = await c.env.ATTACHMENTS.createMultipartUpload(key)
  const parts: R2UploadedPart[] = []
  let total = 0
  let buffer = new Uint8Array(STREAM_PART_BYTES)
  let filled = 0
  const flush = async (bytes: Uint8Array) => {
    parts.push(await upload.uploadPart(parts.length + 1, bytes))
  }
  try {
    const reader = c.req.raw.body.pipeThrough(multipartFilePart(b)).getReader()
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      total += value.byteLength
      if (total > max) throw new SizeMismatchError()
      let at = 0
      while (at < value.byteLength) {
        const take = Math.min(buffer.byteLength - filled, value.byteLength - at)
        buffer.set(value.subarray(at, at + take), filled)
        filled += take
        at += take
        if (filled === buffer.byteLength) {
          await flush(buffer)
          buffer = new Uint8Array(STREAM_PART_BYTES)
          filled = 0
        }
      }
    }
    if (total < min || total < 1) throw new SizeMismatchError()
    if (filled > 0) await flush(buffer.subarray(0, filled))
    await upload.complete(parts)
    return total
  } catch (e) {
    await upload.abort().catch(() => {})
    if (e instanceof ApiError) throw e
    throw new ApiError(400, 'The uploaded file could not be stored.')
  }
}

const MAX_FORM_FIELD_BYTES = 16 * 1024

function concatBytes(chunks: Uint8Array[], total: number): Uint8Array {
  if (chunks.length === 1 && chunks[0]?.byteLength === total) return chunks[0]
  const out = new Uint8Array(total)
  let offset = 0
  for (const ch of chunks) {
    out.set(ch, offset)
    offset += ch.byteLength
  }
  return out
}

function parseContentDisposition(headersText: string): {
  name: string | null
  fileName: string | null
} {
  const lines = headersText.split('\r\n')
  const cd = lines.find((l) => /^content-disposition\s*:/i.test(l))
  if (!cd) return { name: null, fileName: null }
  const nameMatch = /;\s*name=(?:"((?:[^"\\]|\\.)*)"|([^;\s]+))/i.exec(cd)
  const name = nameMatch ? (nameMatch[1]?.replace(/\\(.)/g, '$1') ?? nameMatch[2] ?? null) : null
  const fnStar = /;\s*filename\*\s*=\s*(?:[^']*)'[^']*'([^;\s]+)/i.exec(cd)
  if (fnStar?.[1] !== undefined) {
    try {
      return { name, fileName: decodeURIComponent(fnStar[1]) }
    } catch {
      return { name, fileName: fnStar[1] }
    }
  }
  const fnMatch = /;\s*filename=(?:"((?:[^"\\]|\\.)*)"|([^;\s]+))/i.exec(cd)
  const fileName = fnMatch ? (fnMatch[1]?.replace(/\\(.)/g, '$1') ?? fnMatch[2] ?? null) : null
  return { name, fileName }
}

export interface StreamedFormUpload {
  fileName: string
  size: number
  key: string | null
}

/**
 * Streams a multipart/form-data upload containing a `data` file part and an optional `key` text
 * field directly into R2, in either field order. Memory stays bounded to at most one R2 multipart
 * chunk (8 MiB) instead of buffering the whole request via `formData()` + `arrayBuffer()`.
 */
export async function storeMultipartFormUpload(
  c: Context<Env>,
  r2Key: string,
  opts: { maxBytes?: number; partBytes?: number; maxFieldBytes?: number } = {},
): Promise<StreamedFormUpload> {
  const maxBytes = opts.maxBytes ?? MAX_UPLOAD_BYTES
  const partBytes = opts.partBytes ?? STREAM_PART_BYTES
  const maxFieldBytes = opts.maxFieldBytes ?? MAX_FORM_FIELD_BYTES
  const length = Number(c.req.header('Content-Length') ?? Number.NaN)
  if (Number.isNaN(length)) throw new ApiError(411, 'Content-Length is required.')
  if (length > maxBytes + MULTIPART_OVERHEAD) throw new ApiError(413, 'The file is too large.')
  const type = c.req.header('Content-Type') ?? ''
  const boundary = /^multipart\/form-data;.*boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(type)
  const b = boundary?.[1] ?? boundary?.[2]
  if (!b || !c.req.raw.body) throw new ApiError(400, 'The request is invalid.')

  const enc = new TextEncoder()
  const dec = new TextDecoder()
  const delim = enc.encode(`\r\n--${b}`)
  const headerEnd = enc.encode('\r\n\r\n')
  const malformed = () => new ApiError(400, 'Malformed multipart body.')
  const tooLarge = () => new ApiError(413, 'The file is too large.')

  let state: 'preamble' | 'boundary-tail' | 'headers' | 'body' | 'done' = 'preamble'
  let pending: Uint8Array = enc.encode('\r\n')
  let partKind: 'file' | 'key' | 'skip' = 'skip'

  let seenFile = false
  let fileName = ''
  let fileSize = 0
  let keyValue: string | null = null
  let fieldChunks: Uint8Array[] = []
  let fieldLen = 0
  let skippedBytes = 0

  let upload: R2MultipartUpload | null = null
  const parts: R2UploadedPart[] = []
  let partChunks: Uint8Array[] = []
  let partFilled = 0
  let stored = false

  const writeFileBytes = async (slice: Uint8Array) => {
    if (slice.byteLength === 0) return
    fileSize += slice.byteLength
    if (fileSize > maxBytes) throw tooLarge()
    let at = 0
    while (at < slice.byteLength) {
      const space = partBytes - partFilled
      const take = Math.min(space, slice.byteLength - at)
      partChunks.push(slice.slice(at, at + take))
      partFilled += take
      at += take
      if (partFilled === partBytes) {
        upload ??= await c.env.ATTACHMENTS.createMultipartUpload(r2Key)
        parts.push(await upload.uploadPart(parts.length + 1, concatBytes(partChunks, partFilled)))
        partChunks = []
        partFilled = 0
      }
    }
  }

  const finishFile = async () => {
    if (fileSize < 1) throw tooLarge()
    const tail = concatBytes(partChunks, partFilled)
    partChunks = []
    partFilled = 0
    if (upload) {
      if (tail.byteLength > 0) {
        parts.push(await upload.uploadPart(parts.length + 1, tail))
      }
      await upload.complete(parts)
    } else {
      await c.env.ATTACHMENTS.put(r2Key, tail)
    }
    stored = true
  }

  const feedPartBytes = async (slice: Uint8Array) => {
    if (slice.byteLength === 0) return
    if (partKind === 'file') {
      await writeFileBytes(slice)
    } else if (partKind === 'key') {
      fieldLen += slice.byteLength
      if (fieldLen > maxFieldBytes) throw new ApiError(400, 'The request is invalid.')
      fieldChunks.push(slice.slice())
    } else {
      skippedBytes += slice.byteLength
      if (skippedBytes > maxBytes + MULTIPART_OVERHEAD) throw tooLarge()
    }
  }

  const finishPart = async () => {
    if (partKind === 'file') {
      await finishFile()
    } else if (partKind === 'key') {
      keyValue = dec.decode(concatBytes(fieldChunks, fieldLen))
      fieldChunks = []
      fieldLen = 0
    }
  }

  const reader = c.req.raw.body.getReader()
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      if (state === 'done' || value.byteLength === 0) continue
      const next = new Uint8Array(pending.length + value.length)
      next.set(pending)
      next.set(value, pending.length)
      pending = next

      for (;;) {
        if (state === 'preamble') {
          const i = indexOf(pending, delim)
          if (i < 0) {
            pending = pending.slice(Math.max(0, pending.length - delim.length))
            break
          }
          pending = pending.slice(i + delim.length)
          state = 'boundary-tail'
        } else if (state === 'boundary-tail') {
          if (pending.length < 2) break
          if (pending[0] === 0x2d && pending[1] === 0x2d) {
            pending = new Uint8Array(0)
            state = 'done'
            break
          }
          if (pending[0] === 0x0d && pending[1] === 0x0a) {
            pending = pending.slice(2)
            state = 'headers'
          } else {
            throw malformed()
          }
        } else if (state === 'headers') {
          const i = indexOf(pending, headerEnd)
          if (i < 0) {
            if (pending.length > 8192) throw malformed()
            break
          }
          const hdr = dec.decode(pending.subarray(0, i))
          pending = pending.slice(i + headerEnd.length)
          const cd = parseContentDisposition(hdr)
          if (cd.name === 'data' && cd.fileName !== null && !seenFile) {
            seenFile = true
            fileName = cd.fileName
            partKind = 'file'
          } else if (cd.name === 'key' && cd.fileName === null) {
            fieldChunks = []
            fieldLen = 0
            partKind = 'key'
          } else {
            partKind = 'skip'
          }
          state = 'body'
        } else if (state === 'body') {
          const i = indexOf(pending, delim)
          if (i >= 0) {
            if (i > 0) await feedPartBytes(pending.subarray(0, i))
            await finishPart()
            pending = pending.slice(i + delim.length)
            state = 'boundary-tail'
          } else {
            const safe = pending.length - (delim.length - 1)
            if (safe > 0) {
              await feedPartBytes(pending.subarray(0, safe))
              pending = pending.slice(safe)
            }
            break
          }
        } else {
          break
        }
      }
    }
    if (state !== 'done' || !seenFile) throw new ApiError(400, 'The request is invalid.')
    return { fileName, size: fileSize, key: keyValue }
  } catch (e) {
    await reader.cancel().catch(() => {})
    if (upload && !stored) await upload.abort().catch(() => {})
    if (stored) await c.env.ATTACHMENTS.delete(r2Key).catch(() => {})
    if (e instanceof ApiError) throw e
    throw new ApiError(400, 'The request is invalid.')
  }
}

/** Removes blobs in the background; failures are left for the scheduled orphan sweep. */
export function deleteBlobs(c: Context<Env>, keys: string[]): void {
  if (keys.length === 0) return
  const work = deleteBlobsNow(c.env, keys).catch(() => {})
  try {
    c.executionCtx.waitUntil(work)
  } catch {
    // No execution context (direct app.fetch call): the promise still runs.
  }
}

export async function deleteBlobsNow(env: Bindings, keys: string[]): Promise<void> {
  const safe = keys.filter((k) => !isReservedBlobKey(k))
  for (let i = 0; i < safe.length; i += 1000) {
    await env.ATTACHMENTS.delete(safe.slice(i, i + 1000))
  }
}

/** An upload claim older than this is treated as abandoned and may be taken over. */
export const UPLOAD_CLAIM_TTL_MS = 10 * 60 * 1000
/** Reserved but unfinished attachment slots allowed per cipher. */
export const MAX_PENDING_PER_CIPHER = 10
