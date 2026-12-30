import { DurableObject } from 'cloudflare:workers'
import { pbkdf2Sha256 } from '../auth/crypto'

/**
 * Private RPC only. Web Crypto runs against the object's CPU allowance, including the
 * dummy derivation for unknown accounts. No storage, logging, HTTP route or account id.
 */
export class PasswordKdf extends DurableObject {
  derive(input: string, salt: Uint8Array, iterations: number) {
    return pbkdf2Sha256(input, salt, iterations)
  }
}
