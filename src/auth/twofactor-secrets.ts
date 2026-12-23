import type { Bindings } from '../env'
import { ApiError } from '../errors'
import { log } from '../log'
import { seal, unsealWithInfo } from '../orgs/sealed'
import type { DuoConfig } from './duo'

/**
 * Per-user and per-organisation encryption at rest for two-factor secrets stored inside JSON
 * columns (`twofactor.data` and `organization_twofactor.data`). Sealed values start with `v1.`;
 * legacy plain base32 TOTP seeds and 40-character Duo client secrets never contain a dot, so
 * existing rows open transparently and re-seal in place on read or backup.
 */

export const isSealedTwoFactorValue = (stored: string): boolean => stored.startsWith('v1.')

const authenticatorPurpose = (userUuid: string) => `twofactor-secret:user:${userUuid}:authenticator`
const userDuoPurpose = (userUuid: string) => `twofactor-secret:user:${userUuid}:duo`
const orgDuoPurpose = (orgUuid: string) => `twofactor-secret:org:${orgUuid}:org-duo`

async function openField(
  env: Bindings,
  purpose: string,
  provider: 'authenticator' | 'duo' | 'org-duo',
  stored: string,
): Promise<{ value: string; legacy: boolean; stale: boolean }> {
  if (!isSealedTwoFactorValue(stored)) return { value: stored, legacy: true, stale: false }
  try {
    const opened = await unsealWithInfo(env, purpose, stored)
    return { ...opened, legacy: false }
  } catch {
    log('error', 'twofactor_secret.unseal_failed', { provider })
    throw new ApiError(500, 'Stored secret cannot be read; check the encryption key configuration.')
  }
}

function parseJsonObject(raw: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(raw)
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}

export async function sealAuthenticatorData(
  env: Bindings,
  userUuid: string,
  data: { key: string },
): Promise<{ key: string }> {
  return { key: await seal(env, authenticatorPurpose(userUuid), data.key) }
}

export async function openAuthenticatorRow(
  env: Bindings,
  row: { uuid: string; userUuid: string; data: string } | null | undefined,
): Promise<{ key: string } | null> {
  if (!row) return null
  const parsed = parseJsonObject(row.data)
  if (!parsed || typeof parsed.key !== 'string' || !parsed.key) return null
  const purpose = authenticatorPurpose(row.userUuid)
  const opened = await openField(env, purpose, 'authenticator', parsed.key)
  if (opened.legacy || opened.stale) {
    const resealed = JSON.stringify({ ...parsed, key: await seal(env, purpose, opened.value) })
    await env.DB.prepare('UPDATE twofactor SET data = ?1 WHERE uuid = ?2 AND data = ?3')
      .bind(resealed, row.uuid, row.data)
      .run()
  }
  return { key: opened.value }
}

export async function sealUserDuoData(
  env: Bindings,
  userUuid: string,
  data: DuoConfig,
): Promise<DuoConfig> {
  return { ...data, clientSecret: await seal(env, userDuoPurpose(userUuid), data.clientSecret) }
}

export async function openUserDuoRow(
  env: Bindings,
  row: { uuid: string; userUuid: string; data: string } | null | undefined,
): Promise<DuoConfig | null> {
  if (!row) return null
  const parsed = parseJsonObject(row.data)
  if (
    !parsed ||
    typeof parsed.host !== 'string' ||
    typeof parsed.clientId !== 'string' ||
    typeof parsed.clientSecret !== 'string'
  ) {
    return null
  }
  const purpose = userDuoPurpose(row.userUuid)
  const opened = await openField(env, purpose, 'duo', parsed.clientSecret)
  if (opened.legacy || opened.stale) {
    const resealed = JSON.stringify({
      ...parsed,
      clientSecret: await seal(env, purpose, opened.value),
    })
    await env.DB.prepare('UPDATE twofactor SET data = ?1 WHERE uuid = ?2 AND data = ?3')
      .bind(resealed, row.uuid, row.data)
      .run()
  }
  return { host: parsed.host, clientId: parsed.clientId, clientSecret: opened.value }
}

export async function sealOrgDuoData(
  env: Bindings,
  orgUuid: string,
  data: DuoConfig,
): Promise<DuoConfig> {
  return { ...data, clientSecret: await seal(env, orgDuoPurpose(orgUuid), data.clientSecret) }
}

export async function openOrgDuoRow(
  env: Bindings,
  row: { organizationUuid: string; data: string } | null | undefined,
): Promise<DuoConfig | null> {
  if (!row) return null
  const parsed = parseJsonObject(row.data)
  if (
    !parsed ||
    typeof parsed.host !== 'string' ||
    typeof parsed.clientId !== 'string' ||
    typeof parsed.clientSecret !== 'string'
  ) {
    return null
  }
  const purpose = orgDuoPurpose(row.organizationUuid)
  const opened = await openField(env, purpose, 'org-duo', parsed.clientSecret)
  if (opened.legacy || opened.stale) {
    const resealed = JSON.stringify({
      ...parsed,
      clientSecret: await seal(env, purpose, opened.value),
    })
    await env.DB.prepare(
      'UPDATE organization_twofactor SET data = ?1 WHERE organization_uuid = ?2 AND atype = 6 AND data = ?3',
    )
      .bind(resealed, row.organizationUuid, row.data)
      .run()
  }
  return { host: parsed.host, clientId: parsed.clientId, clientSecret: opened.value }
}

/**
 * Encrypts any remaining legacy plaintext TOTP seeds and Duo secrets, and re-seals stale `v1.`
 * values (for example after rotating `JWT_SECRET` or setting `DATA_ENCRYPTION_KEY`), in place.
 */
export async function sealLegacyTwoFactorSecrets(env: Bindings): Promise<void> {
  const userRows = await env.DB.prepare(
    'SELECT uuid, user_uuid AS userUuid, atype, data FROM twofactor WHERE atype IN (0, 2)',
  ).all<{ uuid: string; userUuid: string; atype: number; data: string }>()
  for (const row of userRows.results) {
    const parsed = parseJsonObject(row.data)
    if (!parsed) continue
    if (row.atype === 0 && typeof parsed.key === 'string' && parsed.key) {
      const purpose = authenticatorPurpose(row.userUuid)
      let opened: { value: string; legacy: boolean; stale: boolean }
      try {
        opened = await openField(env, purpose, 'authenticator', parsed.key)
      } catch {
        continue
      }
      if (opened.legacy || opened.stale) {
        const resealed = JSON.stringify({
          ...parsed,
          key: await seal(env, purpose, opened.value),
        })
        await env.DB.prepare('UPDATE twofactor SET data = ?1 WHERE uuid = ?2 AND data = ?3')
          .bind(resealed, row.uuid, row.data)
          .run()
      }
    } else if (row.atype === 2 && typeof parsed.clientSecret === 'string' && parsed.clientSecret) {
      const purpose = userDuoPurpose(row.userUuid)
      let opened: { value: string; legacy: boolean; stale: boolean }
      try {
        opened = await openField(env, purpose, 'duo', parsed.clientSecret)
      } catch {
        continue
      }
      if (opened.legacy || opened.stale) {
        const resealed = JSON.stringify({
          ...parsed,
          clientSecret: await seal(env, purpose, opened.value),
        })
        await env.DB.prepare('UPDATE twofactor SET data = ?1 WHERE uuid = ?2 AND data = ?3')
          .bind(resealed, row.uuid, row.data)
          .run()
      }
    }
  }

  const orgRows = await env.DB.prepare(
    'SELECT organization_uuid AS organizationUuid, data FROM organization_twofactor WHERE atype = 6',
  ).all<{ organizationUuid: string; data: string }>()
  for (const row of orgRows.results) {
    const parsed = parseJsonObject(row.data)
    if (!parsed) continue
    if (typeof parsed.clientSecret === 'string' && parsed.clientSecret) {
      const purpose = orgDuoPurpose(row.organizationUuid)
      let opened: { value: string; legacy: boolean; stale: boolean }
      try {
        opened = await openField(env, purpose, 'org-duo', parsed.clientSecret)
      } catch {
        continue
      }
      if (opened.legacy || opened.stale) {
        const resealed = JSON.stringify({
          ...parsed,
          clientSecret: await seal(env, purpose, opened.value),
        })
        await env.DB.prepare(
          'UPDATE organization_twofactor SET data = ?1 WHERE organization_uuid = ?2 AND atype = 6 AND data = ?3',
        )
          .bind(resealed, row.organizationUuid, row.data)
          .run()
      }
    }
  }
}
