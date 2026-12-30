// Local workerd entry point. This file is outside the application bundle.

import { signJwt } from '../../src/auth/jwt'
import { hashMasterPassword, verifyMasterPassword } from '../../src/auth/passwords'
import { BACKUP_CHECKPOINT_KEY, BACKUP_CRON } from '../../src/backup'
import worker from '../../src/index'
import { DELIVERY_CRON } from '../../src/integrations/deliver'

export * from '../../src/index'

const org = '00000000-0000-4000-8000-000000000000'
const password = 'synthetic-client-hash'
let machine
let stored
let user

async function seed(env) {
  const db = env.DB
  for (const queries of env.MIGRATIONS) await db.batch(queries.map((q) => db.prepare(q)))
  // Each project has 20 secrets. The baseline reads the links in eight groups of 80.
  const series = (n) => `WITH RECURSIVE seq(i) AS
    (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i < ${n})`
  await db.batch([
    db
      .prepare(`INSERT INTO organizations (uuid,name,billing_email,created_at,updated_at)
      VALUES (?,'fixture','test@example.com',1,1)`)
      .bind(org),
    db
      .prepare(`INSERT INTO sm_service_accounts (uuid,organization_uuid,name,created_at,updated_at)
      VALUES ('machine',?,'test',1,1)`)
      .bind(org),
    db.prepare(`INSERT INTO sm_access_tokens
      (uuid,service_account_uuid,name,client_secret_hash,encrypted_payload,key,created_at,updated_at)
      VALUES ('token','machine','test','test','test','test',1,1)`),
    db
      .prepare(`${series(32)} INSERT INTO sm_projects (uuid,organization_uuid,name,created_at,updated_at)
      SELECT 'p'||i,?,'project'||i,1,1 FROM seq`)
      .bind(org),
    db
      .prepare(`${series(32)} INSERT INTO sm_access_policies
      (uuid,organization_uuid,service_account_uuid,granted_project_uuid,read,created_at,updated_at)
      SELECT 'g'||i,?,'machine','p'||i,1,1,1 FROM seq`)
      .bind(org),
    db
      .prepare(`${series(640)} INSERT INTO sm_secrets
      (uuid,organization_uuid,key,value,note,created_at,updated_at)
      SELECT 's'||i,?,'key'||i,hex(zeroblob(128)),'note',1,1 FROM seq`)
      .bind(org),
    db.prepare(`${series(640)} INSERT INTO sm_secrets_projects
      SELECT 's'||i,'p'||(1+(i-1)%32) FROM seq`),
  ])
}

// D1 first() and raw() omit metadata. Collect those figures using all() in a separate
// pass over the same fixture. Timed HTTP runs use the original D1 binding, unwrapped.
export function profile(db) {
  const stats = { queries: 0, calls: 0, rowsRead: 0, rowsWritten: 0, d1Ms: 0 }
  const track = async (request) => {
    const start = Date.now()
    const result = await request()
    stats.d1Ms += Date.now() - start
    stats.calls++
    for (const { meta } of Array.isArray(result) ? result : [result]) {
      stats.queries++
      stats.rowsRead += meta.rows_read
      stats.rowsWritten += meta.rows_written
    }
    return result
  }
  const wrap = (statement, sql, args = []) => ({
    statement,
    bind: (...values) => wrap(statement.bind(...values), sql, values),
    all: () => track(() => statement.all()),
    run: () => track(() => statement.run()),
    async first(column) {
      const [row] = (await this.all()).results
      return (column ? row?.[column] : row) ?? null
    },
    async raw() {
      // SELECT * on the subquery gives duplicate join columns distinct names. Otherwise
      // all() drops overlapping fields which raw() returns by their position.
      if (/^select .* join /is.test(sql)) {
        const joined = db.prepare(`SELECT * FROM (${sql})`).bind(...args)
        return (await track(() => joined.all())).results.map(Object.values)
      }
      return (await this.all()).results.map(Object.values)
    },
  })
  return {
    stats,
    DB: {
      prepare: (query) => wrap(db.prepare(query), query),
      batch: (list) => track(() => db.batch(list.map((s) => s.statement))),
    },
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url)
    const task = url.pathname.slice(1)
    const measured = url.searchParams.has('profile') ? profile(env.DB) : null
    const bindings = measured ? { ...env, DB: measured.DB } : env
    const pending = []
    const execution = { waitUntil: (p) => pending.push(p) }
    let response
    if (task === 'setup') {
      await seed(env)
      machine = await signJwt(
        {
          iss: env.DOMAIN,
          sub: 'machine',
          client_id: 'token',
          organization: org,
          scope: ['api.secrets'],
          type: 'ServiceAccount',
          exp: Math.floor(Date.now() / 1000) + 3600,
        },
        env.JWT_SECRET,
      )
      stored = await hashMasterPassword(password)
      user = await signJwt(
        {
          iss: env.DOMAIN,
          sub: 'user',
          scope: ['api'],
          device: 'test',
          sstamp: 'test',
          exp: Math.floor(Date.now() / 1000) + 3600,
        },
        env.JWT_SECRET,
      )
      await env.DB.prepare(`INSERT INTO users
        (uuid,email,name,password_hash,salt,password_iterations,akey,security_stamp,created_at,updated_at)
        VALUES ('user','test@example.com','test',?,?,?,'k','test',0,0)`)
        .bind(stored.passwordHash, stored.salt, stored.passwordIterations)
        .run()
      // The test device and 125 other devices, representative of a long-lived account.
      await env.DB.prepare(`WITH RECURSIVE seq(i) AS
        (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i < 126)
        INSERT INTO devices (uuid,identifier,user_uuid,name,type,refresh_token,created_at,updated_at)
        SELECT 'd'||i,CASE WHEN i=126 THEN 'test' ELSE 'id'||i END,'user','test',9,'',0,0 FROM seq`).run()
    } else if (task === 'manifest') {
      if (await env.ATTACHMENTS.head(BACKUP_CHECKPOINT_KEY)) return Response.json(null)
      const page = await env.ATTACHMENTS.list({ prefix: 'backups/' })
      const manifests = page.objects.filter((o) => o.key.endsWith('/manifest.json'))
      if (manifests.length !== 1) throw new Error('Expected one complete manifest')
      const manifest = await (await env.ATTACHMENTS.get(manifests[0].key)).json()
      return Response.json(manifest.tables.map(({ name, rows }) => [name, rows]))
    } else if (task === 'idle' || task === 'backup' || task === 'resume') {
      const cron =
        task === 'idle'
          ? DELIVERY_CRON
          : task === 'backup' && !env.BACKUP_RUNNER
            ? BACKUP_CRON
            : '17 * * * *'
      const scheduledTime = Number(url.searchParams.get('time'))
      if (measured && env.BACKUP_RUNNER) {
        bindings.BACKUP_RUNNER = {
          getByName: (name) => ({
            async run(time) {
              const inner = await env.BACKUP_RUNNER.getByName(name).run(time)
              for (const [k, v] of Object.entries(inner)) measured.stats[k] += v
            },
          }),
        }
      }
      await worker.scheduled({ cron, scheduledTime }, bindings, ctx)
    } else if (task === 'kdf') {
      if (!(await verifyMasterPassword(stored, password))) throw new Error('KDF mismatch')
    } else if (task === 'sync') {
      response = await worker.fetch(
        new Request(`${env.DOMAIN}/api/sync`, {
          headers: { Authorization: `Bearer ${user}` },
        }),
        bindings,
        execution,
      )
    } else if (task === 'login') {
      // Choose the common path in both rate limiters (no probabilistic pruning).
      // This isolated fixture still runs every throttle check and uses real Web Crypto.
      const random = Math.random
      Math.random = () => 0.5
      try {
        response = await worker.fetch(
          new Request(`${env.DOMAIN}/identity/connect/token`, {
            method: 'POST',
            headers: { 'CF-Connecting-IP': '127.0.0.1' },
            body: new URLSearchParams({
              grant_type: 'password',
              username: 'test@example.com',
              password,
              scope: 'api offline_access',
              client_id: 'web',
              deviceType: '9',
              deviceName: 'test',
              deviceIdentifier: 'test',
            }),
          }),
          bindings,
          execution,
        )
      } finally {
        Math.random = random
      }
      if (response.ok && !(await response.json()).access_token) throw new Error('Login failed')
    } else if (task === 'projects' || task === 'secrets') {
      const headers = new Headers({ Authorization: `Bearer ${machine}` })
      const tag = request.headers.get('If-None-Match')
      if (tag) headers.set('If-None-Match', tag)
      response = await worker.fetch(
        new Request(`${env.DOMAIN}/api/organizations/${org}/${task}`, { headers }),
        bindings,
        execution,
      )
    } else {
      throw new Error('Unknown fixture')
    }
    await Promise.all(pending)
    const headers = new Headers()
    const etag = response?.headers.get('ETag')
    if (etag) headers.set('ETag', etag)
    if (measured) headers.set('X-Stats', JSON.stringify(measured.stats))
    return new Response(task === 'login' ? null : response?.body, {
      status: response?.status ?? 200,
      headers,
    })
  },
}
