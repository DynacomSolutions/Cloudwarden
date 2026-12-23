// Bitwarden Type 2 EncString encryption and decryption using WebCrypto (AES-256-CBC + HMAC-SHA256).
// Matches the wire format used by Bitwarden Secrets Manager clients (bws, SDK, web vault):
// `2.<iv_b64>|<ciphertext_b64>|<mac_b64>` under a 64 byte symmetric organisation key
// (first 32 bytes AES-256-CBC encryption key, last 32 bytes HMAC-SHA256 key).
import { timingSafeEqual, utf8 } from '../auth/crypto'

const decoder = new TextDecoder()

function toStdB64(bytes: Uint8Array): string {
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin)
}

function fromStdB64(s: string): Uint8Array | null {
  if (!s || /[^A-Za-z0-9+/=]/.test(s)) return null
  try {
    const bin = atob(s)
    return Uint8Array.from(bin, (ch) => ch.charCodeAt(0))
  } catch {
    return null
  }
}

/** Parses a base64 encoded 64 byte Bitwarden organisation symmetric key, or null when invalid. */
export function parseOrgKey(encoded: string): Uint8Array | null {
  const raw = fromStdB64(encoded.trim())
  if (raw?.length !== 64) return null
  return raw
}

async function importOrgKey(orgKey: Uint8Array) {
  if (orgKey.length !== 64) throw new Error('Organisation key must be 64 bytes')
  const [encKey, macKey] = await Promise.all([
    crypto.subtle.importKey('raw', orgKey.subarray(0, 32), 'AES-CBC', false, [
      'encrypt',
      'decrypt',
    ]),
    crypto.subtle.importKey(
      'raw',
      orgKey.subarray(32, 64),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    ),
  ])
  return { encKey, macKey }
}

/** Encrypts UTF-8 text into a Bitwarden Type 2 EncString under a 64 byte organisation key. */
export async function encryptType2(plaintext: string, orgKey: Uint8Array): Promise<string> {
  const { encKey, macKey } = await importOrgKey(orgKey)
  const iv = crypto.getRandomValues(new Uint8Array(16))
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, encKey, utf8(plaintext)),
  )
  const macInput = new Uint8Array(iv.length + ct.length)
  macInput.set(iv, 0)
  macInput.set(ct, iv.length)
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', macKey, macInput))
  return `2.${toStdB64(iv)}|${toStdB64(ct)}|${toStdB64(mac)}`
}

/** Decrypts a Bitwarden Type 2 EncString after constant-time HMAC-SHA256 verification. */
export async function decryptType2(encString: string, orgKey: Uint8Array): Promise<string> {
  const dot = encString.indexOf('.')
  if (dot < 0 || encString.slice(0, dot) !== '2') {
    throw new Error('Unsupported EncString type')
  }
  const parts = encString.slice(dot + 1).split('|')
  if (parts.length !== 3) throw new Error('Malformed Type 2 EncString')
  const iv = fromStdB64(parts[0] ?? '')
  const ct = fromStdB64(parts[1] ?? '')
  const mac = fromStdB64(parts[2] ?? '')
  if (iv?.length !== 16 || !ct || ct.length === 0 || mac?.length !== 32) {
    throw new Error('Malformed Type 2 EncString fields')
  }
  const { encKey, macKey } = await importOrgKey(orgKey)
  const macInput = new Uint8Array(iv.length + ct.length)
  macInput.set(iv, 0)
  macInput.set(ct, iv.length)
  const expected = new Uint8Array(await crypto.subtle.sign('HMAC', macKey, macInput))
  if (!timingSafeEqual(expected, mac)) throw new Error('EncString MAC mismatch')
  const pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, encKey, ct))
  return decoder.decode(pt)
}
