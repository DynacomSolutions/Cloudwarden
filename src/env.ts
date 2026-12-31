import type { users } from './db/schema'

/** Worker bindings, vars and secrets. Mirrors `cloudflare.config.ts`. */
export interface Bindings {
  // Bindings
  DB: D1Database
  ATTACHMENTS: R2Bucket
  /** Set by the D1 sessions middleware: the plain binding, which always reads the primary. */
  DB_PRIMARY?: D1Database
  NOTIFICATIONS: DurableObjectNamespace
  PASSWORD_KDF: DurableObjectNamespace
  BACKUP_RUNNER: DurableObjectNamespace
  /** Cloudflare Email Service `send_email` binding. Optional: absent means no mail is sent. */
  EMAIL?: SendEmail
  /** Workers Rate Limiting binding. When unbound, rate limiting is skipped. */
  LOGIN_LIMITER?: RateLimit
  /** Workers Rate Limiting binding for icon cache misses (120/min). */
  ICON_LIMITER?: RateLimit

  // Vars
  DOMAIN: string
  /** Free uses separate private Durable Objects for PBKDF2 and backup processing. */
  WORKERS_FREE?: string
  /** Maximum D1 statements used by one backup invocation. */
  BACKUP_MAX_QUERIES?: string
  SIGNUPS_ALLOWED: string
  /** Comma-separated domains (or full addresses) that may register when signups are closed. */
  SIGNUPS_DOMAINS_WHITELIST?: string
  ADMIN_ENABLED: string
  /** Icon proxy switch; anything other than 'false' enables it (TASKS #142). */
  ICONS_ENABLED?: string
  /** `true` runs requests on D1 sessions with a bookmark header (TASKS #165). Default off. */
  D1_SESSIONS?: string
  /** Minimum log level: debug, info (default), warn or error (TASKS #164). */
  LOG_LEVEL?: string
  /**
   * Audit event retention in days (default `365`). Set to `0` to disable daily pruning.
   * Invalid values log a warning and fall back to `365`.
   */
  EVENT_RETENTION_DAYS?: string
  /** Build commit hash reported by /api/config. Optional. */
  GIT_HASH?: string
  /** Sender address for outgoing mail, for example `Cloudwarden <noreply@example.com>`. */
  MAIL_FROM?: string

  // Secrets (documented only, set with `cf secrets`)
  /** HS256 signing secret, at least 32 characters. */
  JWT_SECRET?: string
  /** Previous signing secret, accepted for verification only while rotating. */
  JWT_SECRET_PREVIOUS?: string
  /**
   * P-256 private key (PKCS#8, base64 DER or PEM) for ES256 access tokens and the published JWKS
   * (TASKS #285). Optional: without it access tokens stay HS256.
   */
  JWT_SIGNING_KEY?: string
  /** Previous ES256 key, published and accepted for verification only while rotating. */
  JWT_SIGNING_KEY_PREVIOUS?: string
  /** Development and e2e only: accept an http loopback OIDC provider (src/sso/oidc.ts). */
  SSO_ALLOW_INSECURE_LOOPBACK?: string
  /** Bitwarden push relay installation id and key (https://bitwarden.com/host), TASKS #262. */
  PUSH_INSTALLATION_ID?: string
  PUSH_INSTALLATION_KEY?: string
  /** Relay address; default https://push.bitwarden.com (EU: https://push.bitwarden.eu). */
  PUSH_RELAY_URI?: string
  /** Identity address that issues the relay token; default https://identity.bitwarden.com (EU: https://identity.bitwarden.eu). */
  PUSH_IDENTITY_URI?: string
  /**
   * Key (32+ characters) that encrypts organisation API keys, SCIM keys and integration tokens at
   * rest (TASKS #270). Optional: without it a key derived from JWT_SECRET is used.
   */
  DATA_ENCRYPTION_KEY?: string
  /** Comma-separated addresses that are instance admins (the account must also be email verified). */
  ADMIN_EMAILS?: string
  /**
   * One-time secret (32+ characters) that lets an ADMIN_EMAILS address register when mail cannot be
   * sent (TASKS #350, docs/emailless.md). Spent by the first admin account; ignored when mail works.
   */
  ADMIN_SETUP_TOKEN?: string
  /**
   * Optional Cloudflare API token with only Account Analytics Read. Lets Instance admin > Health
   * read this Worker's invocation analytics (TASKS #361, docs/admin.md). Never returned or logged.
   */
  CF_ANALYTICS_TOKEN?: string
  /** Cloudflare account id (32 hex characters) for the analytics query (TASKS #361). */
  CF_ACCOUNT_ID?: string
  /** Worker script name the analytics are filtered by. Default `cloudwarden` (TASKS #361). */
  CF_WORKER_NAME?: string
  /** CPU limit shown in Instance admin > Health, in milliseconds. Default 10 (Workers Free). */
  WORKER_CPU_LIMIT_MS?: string
  /** Yubico API client id and base64 secret key for YubiKey OTP two-factor (key portal). */
  YUBICO_CLIENT_ID?: string
  YUBICO_SECRET_KEY?: string
  /** Optional validation endpoint (https URL) replacing YubiCloud, such as a self-hosted server. */
  YUBICO_SERVER?: string
  /** Name of the reverse proxy session cookie that `/api/sso-cookie-vendor` checks for (TASKS #345). Optional. */
  SSO_COOKIE_VENDOR_COOKIE_NAME?: string
  /** Have I Been Pwned API key for the breach report. Without it the report is unavailable. */
  HIBP_API_KEY?: string

  // Federated organisations (TASKS #300, docs/federation.md)
  /** `true` turns federation on. Off by default. */
  FEDERATION_ENABLED?: string
  /** Secret the federation signing key is encrypted with; defaults to JWT_SECRET. */
  FEDERATION_KEY_SECRET?: string
  /** Test seam: replaces outbound `fetch` (and its DNS checks) for federation calls. */
  FEDERATION_TRANSPORT?: { fetch(request: Request): Promise<Response> }
  /** Test seam: replaces outbound `fetch` (and its DNS checks) for GitHub Actions sync calls. */
  GITHUB_SYNC_TRANSPORT?: { fetch(request: Request): Promise<Response> }
  /** Test seam: replaces outbound `fetch` for Doppler Secrets Manager sync calls. */
  DOPPLER_TRANSPORT?: { fetch(request: Request): Promise<Response> }

  // Project namespace signed broker provenance (mo-955iys)
  /** HS256 signing secret (at least 32 characters) used by the agent broker to sign provenance tokens. */
  NAMESPACE_BROKER_SIGNING_SECRET?: string
  /** Previous broker signing secret, accepted for verification only while rotating. */
  NAMESPACE_BROKER_SIGNING_SECRET_PREVIOUS?: string
  /** Expected `iss` claim on broker provenance tokens. Defaults to `cloudwarden-broker`. */
  NAMESPACE_BROKER_ISSUER?: string
  /** Expected `aud` claim on broker provenance tokens. Defaults to `cloudwarden-sm`. */
  NAMESPACE_BROKER_AUDIENCE?: string
}

export type User = typeof users.$inferSelect

/** Access token claims placed on the request by `requireAuth`. */
export interface AccessTokenClaims {
  nbf: number
  exp: number
  iss: string
  sub: string
  email: string
  name: string
  premium: boolean
  email_verified: boolean
  sstamp: string
  device: string
  scope: string[]
  amr: string[]
  client_id?: string
}

export interface AuthContext {
  claims: AccessTokenClaims
  /** Client-chosen device identifier from the token. */
  deviceIdentifier: string
}

/** Machine account access token claims (Secrets Manager, TASKS #220). */
export interface MachineTokenClaims {
  nbf: number
  exp: number
  iss: string
  /** Machine account (service account) id. */
  sub: string
  /** Organisation the machine account belongs to; the SDK reads it to pick the key. */
  organization: string
  /** Access token id. */
  client_id: string
  scope: string[]
  type: 'ServiceAccount'
}

/** Who is calling a Secrets Manager route: a member (user token) or a machine account. */
export type SmActor =
  | { kind: 'user'; user: User }
  | {
      kind: 'machine'
      serviceAccountUuid: string
      organizationUuid: string
      accessTokenUuid: string
      /** Live organisation revision on HTTP requests. Background sync has no validators. */
      revision?: number
    }

/** Access connector token claims (privileged access, docs/privileged-access.md). */
export interface ConnectorTokenClaims {
  nbf: number
  exp: number
  iss: string
  /** Access connector id. */
  sub: string
  organization: string
  /** The connector's `access-connector.<apiKeyId>` client id. */
  client_id: string
  scope: string[]
  type: 'AccessConnector'
}

/** Values set on the Hono context by `requireAuth`. */
export interface Variables {
  /** Set by `requireConnectorAuth` on the connector-facing rotation routes. */
  connector?: { uuid: string; organizationUuid: string }
  /** Set by `requireOrgApiAuth` on Public API routes (TASKS #271). */
  orgApi?: { organizationUuid: string }
  /** Set by `requireSmAuth` on Secrets Manager routes. */
  sm?: SmActor
  /** Applied only to successful responses and their 304s. */
  privateEtag?: string
  user: User
  auth: AuthContext
  /** Set by the token endpoint when a real second factor (not a remember token) was verified. */
  twoFactorVerified?: boolean
}

export type Env = { Bindings: Bindings; Variables: Variables }
