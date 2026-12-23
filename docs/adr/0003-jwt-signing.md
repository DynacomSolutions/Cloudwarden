# ADR 0003: Access token signing and rotation

Status: accepted (TASKS #24)

## Decision

- Access tokens are JWTs signed with HS256 through WebCrypto, using the secret `JWT_SECRET` (at least 32 characters; the Worker refuses to sign or verify with a shorter one).
- Claims: `nbf`, `exp` (one hour), `iss` (the `DOMAIN` value without a trailing slash), `sub` (user id), `email`, `name`, `premium`, `email_verified`, `sstamp` (security stamp), `device` (client device identifier), `scope` (`api`, `offline_access`) and `amr` (`Application`).
- `requireAuth` (`src/auth/middleware.ts`) verifies signature, `nbf`, `exp`, `iss`, the `api` scope, loads the user and compares `sstamp` with the stored security stamp. Changing the password, KDF, email or rotating the stamp therefore revokes all outstanding access tokens immediately, and clears every device refresh token.
- Refresh tokens are opaque (`<device id>.<random secret>`). Only the SHA-256 of the secret is stored. Each refresh rotates the secret, a replayed token fails, and tokens expire 30 days after the device last logged in or refreshed.
- Registration verification tokens use a derived secret (`register:` plus the signing secret) so they can never be accepted as access tokens.

## Rotating `JWT_SECRET`

1. Set `JWT_SECRET_PREVIOUS` to the current secret and `JWT_SECRET` to the new one, then deploy. New tokens are signed with the new secret, tokens signed with the old one still verify.
2. After at least one hour (the access token lifetime) and, if `DATA_ENCRYPTION_KEY` is not set, after a bulk re-seal pass has run (for example the scheduled daily backup export), remove `JWT_SECRET_PREVIOUS` and deploy again.
3. To force every client to log in again immediately, skip step 1 and just replace `JWT_SECRET`; refresh tokens are unaffected, so clients silently refresh.
4. Personal API keys, two-step recovery codes, TOTP seeds, Duo client secrets and organisation secrets are encrypted at rest (`v1.` sealed values). Set `DATA_ENCRYPTION_KEY` before you ever rotate `JWT_SECRET`. Without it these secrets are sealed under `JWT_SECRET`. For two-factor TOTP seeds and Duo secrets, the bulk pass (`sealLegacyTwoFactorSecrets`, run automatically during scheduled backups) re-seals stale `v1.` values from `JWT_SECRET_PREVIOUS` under the current key, so keep `JWT_SECRET_PREVIOUS` set until a bulk pass has completed. User API keys, recovery codes and organisation secrets are only re-sealed on read, so anything not read while `JWT_SECRET_PREVIOUS` is set is lost if `DATA_ENCRYPTION_KEY` is unset. An unreadable value fails closed and is never overwritten. Rolling back to a pre-migration Worker version cannot read `v1.` sealed two-factor values, and backups created before sealing hold plaintext TOTP seeds and Duo secrets until backup retention expires.

Emergency revocation of all sessions: rotate the security stamp of affected users (or run an `UPDATE` on `users.security_stamp`).

## Consequences

- Revoking a single device removes its refresh token; its current access token stays valid for up to one hour.
- Registration verification tokens are derived from `JWT_SECRET`, so rotating it invalidates tokens issued within the last 30 minutes.
