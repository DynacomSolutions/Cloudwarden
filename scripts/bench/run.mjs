// Run from the repository root on Linux. Only local code and synthetic inputs are used.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { relative } from 'node:path'
import { readD1Migrations } from '@cloudflare/vitest-pool-workers'

// Use exactly the esbuild and workerd versions used by the project's integration tests.
const require = createRequire(import.meta.resolve('@cloudflare/vitest-pool-workers'))
const { build } = require('esbuild')
const { Miniflare, convertV4MiniflareOptions } = require('miniflare')
const git = (...args) => execFileSync('git', args, { encoding: 'utf8' })
const base = git(
  'rev-parse',
  '--verify',
  '--end-of-options',
  `${process.argv[2] ?? 'origin/main'}^{commit}`,
).trim()
const migrations = await readD1Migrations('migrations')
const samples = 9
const warmup = 3
const domain = 'https://vault.example.com'

// Load the old Worker from git objects without changing the checkout. Reject edits to shared
// migrations, since the comparison requires the actual schema on both sides of the change.
async function runtime(before) {
  const changed = new Set(git('diff', '--name-only', base, '--', 'src').trim().split('\n'))
  const files = new Set(git('ls-tree', '-r', '--name-only', base, 'migrations').trim().split('\n'))
  const selected = migrations.filter(({ name }) => !before || files.has(`migrations/${name}`))
  if (before) {
    for (const path of files) {
      if (!path.endsWith('.sql')) continue
      assert.equal(readFileSync(path, 'utf8'), git('show', `${base}:${path}`), path)
    }
  }
  const bundle = await build({
    entryPoints: [before ? 'scripts/bench/worker.mjs' : 'scripts/bench/free.mjs'],
    bundle: true,
    write: false,
    format: 'esm',
    target: 'es2022',
    external: ['cloudflare:*', 'node:*'],
    plugins: before
      ? [
          {
            name: 'baseline',
            setup(builder) {
              builder.onLoad({ filter: /\.ts$/ }, ({ path }) => {
                const file = relative(process.cwd(), path)
                if (changed.has(file))
                  return { contents: git('show', `${base}:${file}`), loader: 'ts' }
              })
            },
          },
        ]
      : [],
  })
  return new Miniflare(
    convertV4MiniflareOptions({
      cf: false,
      modules: true,
      script: bundle.outputFiles[0].text,
      compatibilityDate: '2026-08-22',
      compatibilityFlags: ['nodejs_compat'],
      d1Databases: ['DB'],
      r2Buckets: ['ATTACHMENTS'],
      bindings: {
        DOMAIN: domain,
        JWT_SECRET: randomBytes(32).toString('hex'),
        LOG_LEVEL: 'error',
        WORKERS_FREE: 'true',
        MIGRATIONS: selected.map(({ queries }) => queries),
      },
      durableObjects: {
        NOTIFICATIONS: { className: 'NotificationHub', useSQLite: true },
        ...(!before && {
          PASSWORD_KDF: { className: 'PasswordKdf', useSQLite: true },
          BACKUP_RUNNER: { className: 'MeasuredBackupRunner', useSQLite: true },
        }),
      },
    }),
  )
}

// Linux task runtime excludes time spent descheduled. workerd hosts the Worker, D1, R2
// and any Durable Objects together here. This is not Cloudflare's billed Worker CPU.
function runtimeCpu() {
  const children = readFileSync(`/proc/self/task/${process.pid}/children`, 'utf8')
    .trim()
    .split(/\s+/)
  const pids = children.filter(
    (pid) => readFileSync(`/proc/${pid}/comm`, 'utf8').trim() === 'workerd',
  )
  assert.equal(pids.length, 1, 'Expected one workerd child with readable /proc task accounting')
  const tasks = `/proc/${pids[0]}/task`
  return () =>
    readdirSync(tasks).reduce(
      (sum, tid) =>
        sum + Number(readFileSync(`${tasks}/${tid}/schedstat`, 'utf8').split(' ')[0]) / 1e6,
      0,
    )
}

const median = (values) =>
  Number(values.sort((a, b) => a - b)[Math.floor(values.length / 2)].toFixed(2))

async function measure(before) {
  const mf = await runtime(before)
  try {
    await mf.ready
    const cpu = runtimeCpu()
    const result = {}
    const bodies = {}
    async function invoke(task, { profile = false, tag, time = 0, status = 200 } = {}) {
      const url = new URL(task, domain)
      if (profile) url.searchParams.set('profile', '1')
      url.searchParams.set('time', String(time))
      const startCpu = cpu()
      const start = performance.now()
      const res = await mf.dispatchFetch(url, { headers: tag ? { 'If-None-Match': tag } : {} })
      const body = await res.text()
      const wallMs = performance.now() - start
      const cpuMs = cpu() - startCpu
      assert.equal(res.status, status, `${task} returned ${res.status}`)
      if (status === 304) assert.equal(body, '')
      return {
        body,
        tag: res.headers.get('etag'),
        wallMs,
        cpuMs,
        stats: JSON.parse(res.headers.get('x-stats')),
      }
    }
    await invoke('setup')
    async function sample(task, label, options = {}) {
      for (let i = 0; i < warmup; i++) await invoke(task, options)
      const runs = []
      const profiles = []
      for (let i = 0; i < samples; i++) {
        runs.push(await invoke(task, options))
        profiles.push(await invoke(task, { ...options, profile: true }))
      }
      const { d1Ms, ...counts } = profiles[0].stats
      for (const p of profiles) {
        assert.equal(p.body, runs[0].body, `${label} profiling changed the response`)
        for (const [key, value] of Object.entries(counts)) {
          // Rate-limit cleanup is intentionally opportunistic and can remove one
          // expired row between otherwise identical login samples.
          if (label === 'login' && key === 'rowsRead')
            assert.ok(Math.abs(p.stats[key] - value) <= 1)
          else assert.equal(p.stats[key], value, `${label} ${key}`)
        }
      }
      result[label] = {
        ...counts,
        d1Ms: median(profiles.map((p) => p.stats.d1Ms)),
        cpuMs: median(runs.map((r) => r.cpuMs)),
        wallMs: median(runs.map((r) => r.wallMs)),
        bytes: Buffer.byteLength(runs[0].body),
      }
      return runs[0]
    }
    for (const task of ['projects', 'secrets']) {
      const full = await sample(task, task)
      bodies[task] = JSON.parse(full.body)
      if (!before) assert.match(full.tag, /^W\/"[^"]+"$/)
      await sample(task, `${task}Repeat`, { tag: full.tag, status: before ? 200 : 304 })
    }
    assert.equal(bodies.projects.data.length, 32)
    assert.equal(bodies.secrets.secrets.length, 640)
    await sample('idle', 'idle')
    await sample('kdf', 'kdf')
    await sample('sync', 'sync')
    await sample('login', 'login')
    // Time each complete export invocation. Free maintenance has its own hourly trigger.
    const start = Date.UTC(2026, 0, 1, 3, 17)
    const ticks = []
    for (let i = 0; i < 24; i++) {
      const r = await invoke(i ? 'resume' : 'backup', { time: start + i * 3600000, profile: true })
      ticks.push({ ...r.stats, cpuMs: +r.cpuMs.toFixed(2), wallMs: +r.wallMs.toFixed(2) })
      if (!before) assert.ok(r.stats.queries > 0 && r.stats.queries < 40)
      const manifest = JSON.parse((await invoke('manifest')).body)
      if (manifest) {
        assert.equal(Object.fromEntries(manifest).sm_secrets, 640)
        console.log(
          JSON.stringify({
            version: before ? base : 'candidate',
            samples,
            result,
            ticks,
            tables: manifest.length,
          }),
        )
        return { bodies, manifest, result }
      }
    }
    throw new Error('Incomplete daily export')
  } finally {
    await mf.dispose()
  }
}

const baseline = await measure(true)
const candidate = await measure(false)
assert.deepEqual(candidate.bodies, baseline.bodies)
assert.deepEqual(candidate.manifest, baseline.manifest)
assert.equal(candidate.result.idle.queries, 1)
for (const key of ['projectsRepeat', 'secretsRepeat']) {
  assert.equal(candidate.result[key].queries, 1)
  assert.equal(candidate.result[key].bytes, 0)
}
