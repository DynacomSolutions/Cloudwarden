// Libsodium-compatible sealed-box encryption (`crypto_box_seal`) for GitHub Actions Secrets API
// (mo-5pc8yw). Pure TypeScript with zero runtime dependencies, compatible with Cloudflare workerd:
// X25519 (RFC 7748), BLAKE2b-192 (RFC 7693), HSalsa20 / XSalsa20, and Poly1305 (RFC 8439).
import { timingSafeEqual, utf8 } from '../auth/crypto'

const PUBLIC_KEY_BYTES = 32
const SECRET_KEY_BYTES = 32
const NONCE_BYTES = 24
const MAC_BYTES = 16
export const SEAL_OVERHEAD_BYTES = PUBLIC_KEY_BYTES + MAC_BYTES // 48

// ----- BLAKE2b (RFC 7693, unkeyed, arbitrary 1..64 byte digest) -----

const MASK64 = 0xffffffffffffffffn

const BLAKE2B_IV: readonly bigint[] = [
  0x6a09e667f3bcc908n,
  0xbb67ae8584caa73bn,
  0x3c6ef372fe94f82bn,
  0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n,
  0x9b05688c2b3e6c1fn,
  0x1f83d9abfb41bd6bn,
  0x5be0cd19137e2179n,
]

const BLAKE2B_SIGMA: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]

const rotr64 = (x: bigint, n: bigint): bigint => ((x >> n) | ((x << (64n - n)) & MASK64)) & MASK64

function blake2bG(
  v: bigint[],
  a: number,
  b: number,
  c: number,
  d: number,
  x: bigint,
  y: bigint,
): void {
  v[a] = ((v[a] as bigint) + (v[b] as bigint) + x) & MASK64
  v[d] = rotr64((v[d] as bigint) ^ (v[a] as bigint), 32n)
  v[c] = ((v[c] as bigint) + (v[d] as bigint)) & MASK64
  v[b] = rotr64((v[b] as bigint) ^ (v[c] as bigint), 24n)
  v[a] = ((v[a] as bigint) + (v[b] as bigint) + y) & MASK64
  v[d] = rotr64((v[d] as bigint) ^ (v[a] as bigint), 16n)
  v[c] = ((v[c] as bigint) + (v[d] as bigint)) & MASK64
  v[b] = rotr64((v[b] as bigint) ^ (v[c] as bigint), 63n)
}

function readU64LE(buf: Uint8Array, offset: number): bigint {
  let out = 0n
  for (let i = 7; i >= 0; i--) {
    out = (out << 8n) | BigInt(buf[offset + i] ?? 0)
  }
  return out
}

function blake2bCompress(h: bigint[], block: Uint8Array, t: bigint, isLast: boolean): void {
  const m: bigint[] = new Array(16)
  for (let i = 0; i < 16; i++) m[i] = readU64LE(block, i * 8)

  const v: bigint[] = new Array(16)
  for (let i = 0; i < 8; i++) {
    v[i] = h[i] as bigint
    v[i + 8] = BLAKE2B_IV[i] as bigint
  }
  v[12] = (v[12] as bigint) ^ (t & MASK64)
  v[13] = (v[13] as bigint) ^ ((t >> 64n) & MASK64)
  if (isLast) v[14] = (v[14] as bigint) ^ MASK64

  for (let r = 0; r < 12; r++) {
    const s = BLAKE2B_SIGMA[r % 10] as readonly number[]
    blake2bG(v, 0, 4, 8, 12, m[s[0] as number] as bigint, m[s[1] as number] as bigint)
    blake2bG(v, 1, 5, 9, 13, m[s[2] as number] as bigint, m[s[3] as number] as bigint)
    blake2bG(v, 2, 6, 10, 14, m[s[4] as number] as bigint, m[s[5] as number] as bigint)
    blake2bG(v, 3, 7, 11, 15, m[s[6] as number] as bigint, m[s[7] as number] as bigint)
    blake2bG(v, 0, 5, 10, 15, m[s[8] as number] as bigint, m[s[9] as number] as bigint)
    blake2bG(v, 1, 6, 11, 12, m[s[10] as number] as bigint, m[s[11] as number] as bigint)
    blake2bG(v, 2, 7, 8, 13, m[s[12] as number] as bigint, m[s[13] as number] as bigint)
    blake2bG(v, 3, 4, 9, 14, m[s[14] as number] as bigint, m[s[15] as number] as bigint)
  }

  for (let i = 0; i < 8; i++) {
    h[i] = (h[i] as bigint) ^ (v[i] as bigint) ^ (v[i + 8] as bigint)
  }
}

/** Unkeyed BLAKE2b hash producing `outLen` bytes (1..64). */
export function blake2b(input: Uint8Array, outLen = 64): Uint8Array {
  if (!Number.isInteger(outLen) || outLen < 1 || outLen > 64) {
    throw new Error('BLAKE2b output length must be between 1 and 64 bytes.')
  }
  const h = [...BLAKE2B_IV]
  h[0] = (h[0] as bigint) ^ 0x01010000n ^ BigInt(outLen)

  const block = new Uint8Array(128)
  if (input.length === 0) {
    blake2bCompress(h, block, 0n, true)
  } else {
    let offset = 0
    while (offset < input.length) {
      const remaining = input.length - offset
      const take = Math.min(128, remaining)
      block.fill(0)
      block.set(input.subarray(offset, offset + take))
      offset += take
      blake2bCompress(h, block, BigInt(offset), offset >= input.length)
    }
  }

  const out = new Uint8Array(outLen)
  for (let i = 0; i < outLen; i++) {
    const word = h[i >>> 3] as bigint
    out[i] = Number((word >> BigInt((i & 7) * 8)) & 0xffn)
  }
  return out
}

// ----- X25519 / Curve25519 (constant-time 16-limb Montgomery ladder, RFC 7748) -----

const gf = (init?: readonly number[]): Float64Array => {
  const r = new Float64Array(16)
  if (init) {
    for (let i = 0; i < init.length; i++) r[i] = init[i] as number
  }
  return r
}

const _121665 = gf([0xdb41, 1])

function car25519(o: Float64Array): void {
  for (let i = 0; i < 16; i++) {
    const val = (o[i] as number) + 65536
    const c = Math.floor(val / 65536)
    const next = i < 15 ? i + 1 : 0
    o[next] = (o[next] as number) + c - 1 + 37 * (c - 1) * (i === 15 ? 1 : 0)
    o[i] = val - c * 65536
  }
}

function sel25519(p: Float64Array, q: Float64Array, b: number): void {
  const c = ~(b - 1)
  for (let i = 0; i < 16; i++) {
    const pi = p[i] as number
    const qi = q[i] as number
    const t = c & (pi ^ qi)
    p[i] = pi ^ t
    q[i] = qi ^ t
  }
}

function pack25519(o: Uint8Array, n: Float64Array): void {
  const m = gf()
  const t = gf()
  for (let i = 0; i < 16; i++) t[i] = n[i] as number
  car25519(t)
  car25519(t)
  car25519(t)
  for (let j = 0; j < 2; j++) {
    m[0] = (t[0] as number) - 0xffed
    for (let i = 1; i < 15; i++) {
      m[i] = (t[i] as number) - 0xffff - (((m[i - 1] as number) >> 16) & 1)
      m[i - 1] = (m[i - 1] as number) & 0xffff
    }
    m[15] = (t[15] as number) - 0x7fff - (((m[14] as number) >> 16) & 1)
    const b = ((m[15] as number) >> 16) & 1
    m[14] = (m[14] as number) & 0xffff
    sel25519(t, m, 1 - b)
  }
  for (let i = 0; i < 16; i++) {
    const ti = t[i] as number
    o[2 * i] = ti & 0xff
    o[2 * i + 1] = ti >> 8
  }
}

function unpack25519(o: Float64Array, n: Uint8Array): void {
  for (let i = 0; i < 16; i++) {
    o[i] = (n[2 * i] as number) + ((n[2 * i + 1] as number) << 8)
  }
  o[15] = (o[15] as number) & 0x7fff
}

function gfAdd(o: Float64Array, a: Float64Array, b: Float64Array): void {
  for (let i = 0; i < 16; i++) o[i] = (a[i] as number) + (b[i] as number)
}

function gfSub(o: Float64Array, a: Float64Array, b: Float64Array): void {
  for (let i = 0; i < 16; i++) o[i] = (a[i] as number) - (b[i] as number)
}

function gfMul(o: Float64Array, a: Float64Array, b: Float64Array): void {
  const t = new Float64Array(31)
  for (let i = 0; i < 16; i++) {
    const ai = a[i] as number
    for (let j = 0; j < 16; j++) {
      t[i + j] = (t[i + j] as number) + ai * (b[j] as number)
    }
  }
  for (let i = 0; i < 15; i++) {
    t[i] = (t[i] as number) + 38 * (t[i + 16] as number)
  }
  for (let i = 0; i < 16; i++) o[i] = t[i] as number
  car25519(o)
  car25519(o)
}

function gfSq(o: Float64Array, a: Float64Array): void {
  gfMul(o, a, a)
}

function inv25519(o: Float64Array, i: Float64Array): void {
  const c = gf()
  for (let a = 0; a < 16; a++) c[a] = i[a] as number
  for (let a = 253; a >= 0; a--) {
    gfSq(c, c)
    if (a !== 2 && a !== 4) gfMul(c, c, i)
  }
  for (let a = 0; a < 16; a++) o[a] = c[a] as number
}

const X25519_BASEPOINT = new Uint8Array(32)
X25519_BASEPOINT[0] = 9

/** RFC 7748 X25519 scalar multiplication on Curve25519. */
export function x25519(scalar: Uint8Array, point: Uint8Array): Uint8Array {
  if (scalar.length !== SECRET_KEY_BYTES) throw new Error('X25519 scalar must be 32 bytes.')
  if (point.length !== PUBLIC_KEY_BYTES) throw new Error('X25519 point must be 32 bytes.')

  const z = new Uint8Array(scalar)
  z[0] = (z[0] as number) & 248
  z[31] = ((z[31] as number) & 127) | 64

  const x = gf()
  unpack25519(x, point)

  const a = gf([1])
  const b = gf()
  for (let i = 0; i < 16; i++) b[i] = x[i] as number
  const c = gf()
  const d = gf([1])
  const e = gf()
  const f = gf()

  for (let i = 254; i >= 0; i--) {
    const r = ((z[i >>> 3] as number) >>> (i & 7)) & 1
    sel25519(a, b, r)
    sel25519(c, d, r)
    gfAdd(e, a, c)
    gfSub(a, a, c)
    gfAdd(c, b, d)
    gfSub(b, b, d)
    gfSq(d, e)
    gfSq(f, a)
    gfMul(a, c, a)
    gfMul(c, b, e)
    gfAdd(e, a, c)
    gfSub(a, a, c)
    gfSq(b, a)
    gfSub(c, d, f)
    gfMul(a, c, _121665)
    gfAdd(a, a, d)
    gfMul(c, c, a)
    gfMul(a, d, f)
    gfMul(d, b, x)
    gfSq(b, e)
    sel25519(a, b, r)
    sel25519(c, d, r)
  }

  inv25519(c, c)
  gfMul(a, a, c)
  const out = new Uint8Array(32)
  pack25519(out, a)
  return out
}

/** Derives the 32-byte X25519 public key from a 32-byte secret key. */
export const x25519PublicKey = (secretKey: Uint8Array): Uint8Array =>
  x25519(secretKey, X25519_BASEPOINT)

// ----- HSalsa20 & Salsa20 -----

const SIGMA0 = 0x61707865
const SIGMA1 = 0x3320646e
const SIGMA2 = 0x79622d32
const SIGMA3 = 0x6b206574

const rotl32 = (v: number, n: number): number => (v << n) | (v >>> (32 - n))

const readU32LE = (b: Uint8Array, i: number): number =>
  ((b[i] as number) |
    ((b[i + 1] as number) << 8) |
    ((b[i + 2] as number) << 16) |
    ((b[i + 3] as number) << 24)) >>>
  0

function writeU32LE(b: Uint8Array, i: number, v: number): void {
  b[i] = v & 0xff
  b[i + 1] = (v >>> 8) & 0xff
  b[i + 2] = (v >>> 16) & 0xff
  b[i + 3] = (v >>> 24) & 0xff
}

function salsa20Rounds(x: Int32Array): void {
  for (let i = 0; i < 10; i++) {
    // Column round
    x[4] = (x[4] as number) ^ rotl32(((x[0] as number) + (x[12] as number)) | 0, 7)
    x[8] = (x[8] as number) ^ rotl32(((x[4] as number) + (x[0] as number)) | 0, 9)
    x[12] = (x[12] as number) ^ rotl32(((x[8] as number) + (x[4] as number)) | 0, 13)
    x[0] = (x[0] as number) ^ rotl32(((x[12] as number) + (x[8] as number)) | 0, 18)

    x[9] = (x[9] as number) ^ rotl32(((x[5] as number) + (x[1] as number)) | 0, 7)
    x[13] = (x[13] as number) ^ rotl32(((x[9] as number) + (x[5] as number)) | 0, 9)
    x[1] = (x[1] as number) ^ rotl32(((x[13] as number) + (x[9] as number)) | 0, 13)
    x[5] = (x[5] as number) ^ rotl32(((x[1] as number) + (x[13] as number)) | 0, 18)

    x[14] = (x[14] as number) ^ rotl32(((x[10] as number) + (x[6] as number)) | 0, 7)
    x[2] = (x[2] as number) ^ rotl32(((x[14] as number) + (x[10] as number)) | 0, 9)
    x[6] = (x[6] as number) ^ rotl32(((x[2] as number) + (x[14] as number)) | 0, 13)
    x[10] = (x[10] as number) ^ rotl32(((x[6] as number) + (x[2] as number)) | 0, 18)

    x[3] = (x[3] as number) ^ rotl32(((x[15] as number) + (x[11] as number)) | 0, 7)
    x[7] = (x[7] as number) ^ rotl32(((x[3] as number) + (x[15] as number)) | 0, 9)
    x[11] = (x[11] as number) ^ rotl32(((x[7] as number) + (x[3] as number)) | 0, 13)
    x[15] = (x[15] as number) ^ rotl32(((x[11] as number) + (x[7] as number)) | 0, 18)

    // Row round
    x[1] = (x[1] as number) ^ rotl32(((x[0] as number) + (x[3] as number)) | 0, 7)
    x[2] = (x[2] as number) ^ rotl32(((x[1] as number) + (x[0] as number)) | 0, 9)
    x[3] = (x[3] as number) ^ rotl32(((x[2] as number) + (x[1] as number)) | 0, 13)
    x[0] = (x[0] as number) ^ rotl32(((x[3] as number) + (x[2] as number)) | 0, 18)

    x[6] = (x[6] as number) ^ rotl32(((x[5] as number) + (x[4] as number)) | 0, 7)
    x[7] = (x[7] as number) ^ rotl32(((x[6] as number) + (x[5] as number)) | 0, 9)
    x[4] = (x[4] as number) ^ rotl32(((x[7] as number) + (x[6] as number)) | 0, 13)
    x[5] = (x[5] as number) ^ rotl32(((x[4] as number) + (x[7] as number)) | 0, 18)

    x[11] = (x[11] as number) ^ rotl32(((x[10] as number) + (x[9] as number)) | 0, 7)
    x[8] = (x[8] as number) ^ rotl32(((x[11] as number) + (x[10] as number)) | 0, 9)
    x[9] = (x[9] as number) ^ rotl32(((x[8] as number) + (x[11] as number)) | 0, 13)
    x[10] = (x[10] as number) ^ rotl32(((x[9] as number) + (x[8] as number)) | 0, 18)

    x[12] = (x[12] as number) ^ rotl32(((x[15] as number) + (x[14] as number)) | 0, 7)
    x[13] = (x[13] as number) ^ rotl32(((x[12] as number) + (x[15] as number)) | 0, 9)
    x[14] = (x[14] as number) ^ rotl32(((x[13] as number) + (x[12] as number)) | 0, 13)
    x[15] = (x[15] as number) ^ rotl32(((x[14] as number) + (x[13] as number)) | 0, 18)
  }
}

function hsalsa20(key: Uint8Array, input16: Uint8Array): Uint8Array {
  const x = new Int32Array(16)
  x[0] = SIGMA0
  x[1] = readU32LE(key, 0)
  x[2] = readU32LE(key, 4)
  x[3] = readU32LE(key, 8)
  x[4] = readU32LE(key, 12)
  x[5] = SIGMA1
  x[6] = readU32LE(input16, 0)
  x[7] = readU32LE(input16, 4)
  x[8] = readU32LE(input16, 8)
  x[9] = readU32LE(input16, 12)
  x[10] = SIGMA2
  x[11] = readU32LE(key, 16)
  x[12] = readU32LE(key, 20)
  x[13] = readU32LE(key, 24)
  x[14] = readU32LE(key, 28)
  x[15] = SIGMA3

  salsa20Rounds(x)

  const out = new Uint8Array(32)
  writeU32LE(out, 0, x[0] as number)
  writeU32LE(out, 4, x[5] as number)
  writeU32LE(out, 8, x[10] as number)
  writeU32LE(out, 12, x[15] as number)
  writeU32LE(out, 16, x[6] as number)
  writeU32LE(out, 20, x[7] as number)
  writeU32LE(out, 24, x[8] as number)
  writeU32LE(out, 28, x[9] as number)
  return out
}

function salsa20Block(
  out: Uint8Array,
  key: Uint8Array,
  nonce8: Uint8Array,
  counterLo: number,
  counterHi: number,
): void {
  const init = new Int32Array(16)
  init[0] = SIGMA0
  init[1] = readU32LE(key, 0)
  init[2] = readU32LE(key, 4)
  init[3] = readU32LE(key, 8)
  init[4] = readU32LE(key, 12)
  init[5] = SIGMA1
  init[6] = readU32LE(nonce8, 0)
  init[7] = readU32LE(nonce8, 4)
  init[8] = counterLo
  init[9] = counterHi
  init[10] = SIGMA2
  init[11] = readU32LE(key, 16)
  init[12] = readU32LE(key, 20)
  init[13] = readU32LE(key, 24)
  init[14] = readU32LE(key, 28)
  init[15] = SIGMA3

  const x = new Int32Array(init)
  salsa20Rounds(x)

  for (let i = 0; i < 16; i++) {
    writeU32LE(out, i * 4, ((x[i] as number) + (init[i] as number)) | 0)
  }
}

// ----- Poly1305 (constant-time 17-limb implementation) -----

const MINUSP = [5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 252] as const

function poly1305Add(h: Int32Array, c: Int32Array): void {
  let u = 0
  for (let j = 0; j < 17; j++) {
    u += (h[j] as number) + (c[j] as number)
    h[j] = u & 0xff
    u >>>= 8
  }
}

function poly1305Squeeze(h: Int32Array): void {
  let u = 0
  for (let j = 0; j < 16; j++) {
    u += h[j] as number
    h[j] = u & 0xff
    u >>>= 8
  }
  u += h[16] as number
  h[16] = u & 3
  u = 5 * (u >>> 2)
  for (let j = 0; j < 16; j++) {
    u += h[j] as number
    h[j] = u & 0xff
    u >>>= 8
  }
  h[16] = (h[16] as number) + u
}

function poly1305Freeze(h: Int32Array): void {
  const horig = new Int32Array(h)
  poly1305Add(h, Int32Array.from(MINUSP))
  const negative = -((h[16] as number) >>> 7)
  for (let j = 0; j < 17; j++) {
    h[j] = (h[j] as number) ^ (negative & ((horig[j] as number) ^ (h[j] as number)))
  }
}

function poly1305Mulmod(h: Int32Array, r: Int32Array): void {
  const hr = new Int32Array(17)
  for (let i = 0; i < 17; i++) {
    let u = 0
    for (let j = 0; j <= i; j++) u += (h[j] as number) * (r[i - j] as number)
    for (let j = i + 1; j < 17; j++) u += 320 * (h[j] as number) * (r[i + 17 - j] as number)
    hr[i] = u
  }
  for (let i = 0; i < 17; i++) h[i] = hr[i] as number
  poly1305Squeeze(h)
}

function poly1305(msg: Uint8Array, key32: Uint8Array): Uint8Array {
  const r = new Int32Array(17)
  for (let j = 0; j < 16; j++) r[j] = key32[j] as number
  r[3] = (r[3] as number) & 15
  r[4] = (r[4] as number) & 252
  r[7] = (r[7] as number) & 15
  r[8] = (r[8] as number) & 252
  r[11] = (r[11] as number) & 15
  r[12] = (r[12] as number) & 252
  r[15] = (r[15] as number) & 15

  const h = new Int32Array(17)
  const c = new Int32Array(17)
  let offset = 0
  while (offset < msg.length) {
    c.fill(0)
    const take = Math.min(16, msg.length - offset)
    for (let j = 0; j < take; j++) c[j] = msg[offset + j] as number
    c[take] = 1
    offset += take
    poly1305Add(h, c)
    poly1305Mulmod(h, r)
  }

  poly1305Freeze(h)
  for (let j = 0; j < 16; j++) c[j] = key32[j + 16] as number
  c[16] = 0
  poly1305Add(h, c)

  const mac = new Uint8Array(MAC_BYTES)
  for (let j = 0; j < MAC_BYTES; j++) mac[j] = (h[j] as number) & 0xff
  return mac
}

// ----- XSalsa20-Poly1305 secretbox & libsodium crypto_box_seal -----

const ZEROS_16 = new Uint8Array(16)

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0
  for (const b of bytes) acc |= b
  return acc === 0
}

function boxBeforeNm(publicKey: Uint8Array, secretKey: Uint8Array): Uint8Array {
  const shared = x25519(secretKey, publicKey)
  if (isAllZero(shared)) {
    throw new Error('Low-order X25519 public key rejected.')
  }
  return hsalsa20(shared, ZEROS_16)
}

function secretboxEncrypt(
  plaintext: Uint8Array,
  nonce24: Uint8Array,
  key32: Uint8Array,
): Uint8Array {
  const subkey = hsalsa20(key32, nonce24.subarray(0, 16))
  const nonce8 = nonce24.subarray(16, 24)
  const block = new Uint8Array(64)

  // Block 0: bytes 0..31 are the Poly1305 one-time key; bytes 32..63 encrypt plaintext[0..31].
  salsa20Block(block, subkey, nonce8, 0, 0)
  const polyKey = block.slice(0, 32)
  const ciphertext = new Uint8Array(plaintext.length)
  const firstTake = Math.min(32, plaintext.length)
  for (let i = 0; i < firstTake; i++) {
    ciphertext[i] = (plaintext[i] as number) ^ (block[32 + i] as number)
  }

  let offset = firstTake
  let counterLo = 1
  let counterHi = 0
  while (offset < plaintext.length) {
    salsa20Block(block, subkey, nonce8, counterLo, counterHi)
    const take = Math.min(64, plaintext.length - offset)
    for (let i = 0; i < take; i++) {
      ciphertext[offset + i] = (plaintext[offset + i] as number) ^ (block[i] as number)
    }
    offset += take
    counterLo = (counterLo + 1) >>> 0
    if (counterLo === 0) counterHi = (counterHi + 1) >>> 0
  }

  const mac = poly1305(ciphertext, polyKey)
  const out = new Uint8Array(MAC_BYTES + ciphertext.length)
  out.set(mac, 0)
  out.set(ciphertext, MAC_BYTES)
  return out
}

function secretboxOpen(
  sealed: Uint8Array,
  nonce24: Uint8Array,
  key32: Uint8Array,
): Uint8Array | null {
  if (sealed.length < MAC_BYTES) return null
  const mac = sealed.subarray(0, MAC_BYTES)
  const ciphertext = sealed.subarray(MAC_BYTES)

  const subkey = hsalsa20(key32, nonce24.subarray(0, 16))
  const nonce8 = nonce24.subarray(16, 24)
  const block = new Uint8Array(64)
  salsa20Block(block, subkey, nonce8, 0, 0)
  const polyKey = block.slice(0, 32)
  const expectedMac = poly1305(ciphertext, polyKey)
  if (!timingSafeEqual(mac, expectedMac)) return null

  const plaintext = new Uint8Array(ciphertext.length)
  const firstTake = Math.min(32, ciphertext.length)
  for (let i = 0; i < firstTake; i++) {
    plaintext[i] = (ciphertext[i] as number) ^ (block[32 + i] as number)
  }

  let offset = firstTake
  let counterLo = 1
  let counterHi = 0
  while (offset < ciphertext.length) {
    salsa20Block(block, subkey, nonce8, counterLo, counterHi)
    const take = Math.min(64, ciphertext.length - offset)
    for (let i = 0; i < take; i++) {
      plaintext[offset + i] = (ciphertext[offset + i] as number) ^ (block[i] as number)
    }
    offset += take
    counterLo = (counterLo + 1) >>> 0
    if (counterLo === 0) counterHi = (counterHi + 1) >>> 0
  }
  return plaintext
}

function sealNonce(ephemeralPublicKey: Uint8Array, recipientPublicKey: Uint8Array): Uint8Array {
  const input = new Uint8Array(PUBLIC_KEY_BYTES * 2)
  input.set(ephemeralPublicKey, 0)
  input.set(recipientPublicKey, PUBLIC_KEY_BYTES)
  return blake2b(input, NONCE_BYTES)
}

/** Libsodium `crypto_box_easy`: X25519 + HSalsa20 + XSalsa20-Poly1305 authenticated encryption. */
export function boxEasy(
  plaintext: Uint8Array,
  nonce24: Uint8Array,
  recipientPublicKey: Uint8Array,
  senderSecretKey: Uint8Array,
): Uint8Array {
  if (nonce24.length !== NONCE_BYTES) throw new Error('Nonce must be 24 bytes.')
  const sharedKey = boxBeforeNm(recipientPublicKey, senderSecretKey)
  return secretboxEncrypt(plaintext, nonce24, sharedKey)
}

/**
 * Libsodium `crypto_box_seal`: encrypts `plaintext` to `recipientPublicKey` (32-byte X25519 key).
 * Output format: `ephemeralPublicKey (32) || poly1305Tag (16) || ciphertext (N)`.
 * `ephemeralSecretKey` is optional and intended only for deterministic test vectors.
 */
export function sealBox(
  plaintext: Uint8Array,
  recipientPublicKey: Uint8Array,
  ephemeralSecretKey?: Uint8Array,
): Uint8Array {
  if (recipientPublicKey.length !== PUBLIC_KEY_BYTES) {
    throw new Error('Recipient public key must be 32 bytes.')
  }
  const esk = ephemeralSecretKey ?? crypto.getRandomValues(new Uint8Array(SECRET_KEY_BYTES))
  if (esk.length !== SECRET_KEY_BYTES) {
    throw new Error('Ephemeral secret key must be 32 bytes.')
  }
  const epk = x25519PublicKey(esk)
  const nonce = sealNonce(epk, recipientPublicKey)
  const boxed = boxEasy(plaintext, nonce, recipientPublicKey, esk)

  const out = new Uint8Array(PUBLIC_KEY_BYTES + boxed.length)
  out.set(epk, 0)
  out.set(boxed, PUBLIC_KEY_BYTES)
  return out
}

/**
 * Libsodium `crypto_box_seal_open`: decrypts a sealed box produced by `sealBox`.
 * Returns `null` when authentication fails or the input is malformed.
 */
export function openSealedBox(
  sealed: Uint8Array,
  recipientPublicKey: Uint8Array,
  recipientSecretKey: Uint8Array,
): Uint8Array | null {
  if (
    sealed.length < SEAL_OVERHEAD_BYTES ||
    recipientPublicKey.length !== PUBLIC_KEY_BYTES ||
    recipientSecretKey.length !== SECRET_KEY_BYTES
  ) {
    return null
  }
  const epk = sealed.subarray(0, PUBLIC_KEY_BYTES)
  const boxed = sealed.subarray(PUBLIC_KEY_BYTES)
  const nonce = sealNonce(epk, recipientPublicKey)
  let sharedKey: Uint8Array
  try {
    sharedKey = boxBeforeNm(epk, recipientSecretKey)
  } catch {
    return null
  }
  return secretboxOpen(boxed, nonce, sharedKey)
}

function toBase64(bytes: Uint8Array): string {
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin)
}

function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64)
  return Uint8Array.from(bin, (ch) => ch.charCodeAt(0))
}

/** Encrypts a UTF-8 secret value to a GitHub Actions base64-encoded public key. */
export function sealForGithubActions(
  secretValue: string,
  publicKeyBase64: string,
  ephemeralSecretKey?: Uint8Array,
): string {
  let pk: Uint8Array
  try {
    pk = fromBase64(publicKeyBase64)
  } catch {
    throw new Error('GitHub Actions public key is not valid base64.')
  }
  if (pk.length !== PUBLIC_KEY_BYTES) {
    throw new Error('GitHub Actions public key must decode to 32 bytes.')
  }
  return toBase64(sealBox(utf8(secretValue), pk, ephemeralSecretKey))
}
