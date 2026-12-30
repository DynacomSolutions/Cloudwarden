import { bindings, defineConfig, exports, triggers } from 'cf/config'
import { BACKUP_CRON, FREE_MAINTENANCE_CRON, HOURLY_CRON } from './src/backup-schedule.ts'

// Secrets (set with `cf workers secrets update`, never committed): JWT_SECRET (32+ characters),
// JWT_SECRET_PREVIOUS (only while rotating), JWT_SIGNING_KEY and JWT_SIGNING_KEY_PREVIOUS (optional
// ES256 access tokens, docs/sso.md), ADMIN_EMAILS, ADMIN_SETUP_TOKEN (32+ characters, email-less installations only), DATA_ENCRYPTION_KEY (32+ characters). Deploy-time values
// come from the environment (see docs/deploy.md); the committed defaults are placeholders.
const env = process.env
const domain = env.DEPLOY_DOMAIN || undefined
export default defineConfig({
  worker: {
    name: 'cloudwarden',
    compatibilityDate: '2026-09-25',
    compatibilityFlags: ['nodejs_compat'],
    entrypoint: 'src/index.ts',
    ...(domain ? { domains: [domain] } : {}),
    // Official Bitwarden web vault, populated by `pnpm web-vault:fetch` (TASKS #143). Vite copies
    // `web-vault/` (its publicDir) into the client build output, which is what gets deployed.
    assets: {
      htmlHandling: 'auto-trailing-slash',
      notFoundHandling: 'single-page-application',
      // The Worker handles API, auth, push, icon, events and health routes first, so a static
      // file can never shadow them. `/admin*` stays worker-first so the removed server-rendered
      // admin returns the standard 404 JSON instead of the single-page fallback (the vault).
      runWorkerFirst: [
        '/api/*',
        '/identity/*',
        // SSO service provider endpoints (TASKS #280).
        '/sso/*',
        '/admin*',
        '/notifications/*',
        '/icons/*',
        '/events/*',
        '/attachments/*',
        '/send-files/*',
        '/alive',
        '/app-id.json',
        // Public API and SCIM (TASKS #271, #273); `/v2/*` is the cloud SCIM path layout.
        '/public/*',
        '/scim/*',
        '/v2/*',
        // Federated organisations (TASKS #300, docs/federation.md).
        '/federation/*',
        '/.well-known/cloudwarden-federation',
        // OpenID discovery at the issuer root (TASKS #411).
        '/.well-known/openid-configuration',
        '/.well-known/jwks.json',
      ],
    },
    // Workers Logs: structured JSON lines from src/log.ts (TASKS #164), see docs/observability.md.
    observability: {
      enabled: true,
      logs: { enabled: true, invocationLogs: false },
      headSamplingRate: 1,
    },
    env: {
      // Local dev only: the dev server drops secrets that are not declared, so
      // `LOCAL_DEV_SECRETS=true JWT_SECRET=... ADMIN_EMAILS=... pnpm dev` (or `.dev.vars`) declares
      // JWT_SECRET and ADMIN_EMAILS (to try the web client's Instance admin pages). Never set the
      // flag when deploying; production secrets are set out of band with `cf workers secrets`.
      ...(env.LOCAL_DEV_SECRETS === 'true'
        ? {
            JWT_SECRET: bindings.secret(),
            ADMIN_EMAILS: bindings.secret(),
            // First admin bootstrap on a server that cannot send mail (docs/emailless.md).
            ADMIN_SETUP_TOKEN: bindings.secret(),
            // Development and e2e only: allow an http loopback OIDC provider (docs/sso.md).
            SSO_ALLOW_INSECURE_LOOPBACK: bindings.text(env.SSO_ALLOW_INSECURE_LOOPBACK || 'false'),
          }
        : {}),
      DOMAIN: bindings.text(domain ? `https://${domain}` : 'https://vault.example.com'),
      SIGNUPS_ALLOWED: bindings.text(env.SIGNUPS_ALLOWED || 'false'),
      ADMIN_ENABLED: bindings.text(env.ADMIN_ENABLED || 'false'),
      // D1 Sessions API wrapper, off by default; needs read replication (docs/d1-sessions.md).
      D1_SESSIONS: bindings.text(env.D1_SESSIONS || 'false'),
      ICONS_ENABLED: bindings.text(env.ICONS_ENABLED || 'true'),
      // Audit event retention in days (default 365; set 0 to disable pruning; docs/events.md).
      EVENT_RETENTION_DAYS: bindings.text(env.EVENT_RETENTION_DAYS || '365'),
      WORKERS_FREE: bindings.text(env.WORKERS_FREE || 'false'),
      BACKUP_MAX_QUERIES: bindings.text(env.BACKUP_MAX_QUERIES || ''),
      // Federated organisations, off by default (docs/federation.md).
      FEDERATION_ENABLED: bindings.text(env.FEDERATION_ENABLED || 'false'),
      MAIL_FROM: bindings.text(env.MAIL_FROM || 'Cloudwarden <noreply@example.com>'),
      // Cloudflare Email Service (TASKS #141). Onboard the sending domain first. Set
      // MAIL_DISABLED=true for an account without Email Sending (for example the Workers Free
      // plan): the binding is left out and the server runs email-less (docs/emailless.md).
      ...(env.MAIL_DISABLED === 'true' ? {} : { EMAIL: bindings.sendEmail() }),
      // Comma-separated domains or addresses allowed to register publicly while SIGNUPS_ALLOWED is
      // false. Public sign-up only: organisation invite links admit their own allowed domains.
      SIGNUPS_DOMAINS_WHITELIST: bindings.text(''),
      DB: bindings.d1({
        name: 'cloudwarden',
        // Placeholder default; CI supplies the real id via CF_D1_DATABASE_ID.
        id: env.CF_D1_DATABASE_ID || '00000000-0000-4000-8000-000000000000',
      }),
      // Applied per client address to prelogin, token and register (TASKS #29).
      LOGIN_LIMITER: bindings.rateLimit({ namespace: '1001', simple: { limit: 20, period: 60 } }),
      // Applied per client address to icon cache misses (120 per minute).
      ICON_LIMITER: bindings.rateLimit({ namespace: '1002', simple: { limit: 120, period: 60 } }),
      ATTACHMENTS: bindings.r2({
        name: 'cloudwarden-attachments',
      }),
      PASSWORD_KDF: bindings.durableObject({ worker: 'cloudwarden', exportName: 'PasswordKdf' }),
      BACKUP_RUNNER: bindings.durableObject({ worker: 'cloudwarden', exportName: 'BackupRunner' }),
      NOTIFICATIONS: bindings.durableObject({
        worker: 'cloudwarden',
        exportName: 'NotificationHub',
      }),
    },
    // Free separates the export from maintenance. Both plans retain three triggers.
    triggers: [
      triggers.scheduled({ schedule: HOURLY_CRON }),
      triggers.scheduled({
        schedule: env.WORKERS_FREE === 'true' ? FREE_MAINTENANCE_CRON : BACKUP_CRON,
      }),
      // Event integrations (TASKS #274); must equal DELIVERY_CRON in src/integrations/deliver.ts.
      triggers.scheduled({ schedule: '* * * * *' }),
    ],
    exports: {
      NotificationHub: exports.durableObject({ storage: 'sqlite' }),
      PasswordKdf: exports.durableObject({ storage: 'sqlite' }),
      BackupRunner: exports.durableObject({ storage: 'sqlite' }),
    },
  },
})
