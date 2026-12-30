// The Free backup RPC has a separate D1 binding. Count its statements inside the
// object and return only aggregate counters to the local benchmark Worker.
import { BackupRunner } from '../../src/do/backup-runner'
import { profile } from './worker.mjs'

export { default, NotificationHub, PasswordKdf } from './worker.mjs'

export class MeasuredBackupRunner extends BackupRunner {
  constructor(ctx, env) {
    const meter = profile(env.DB)
    super(ctx, { ...env, DB: meter.DB })
    this.stats = meter.stats
  }

  async run(time) {
    const before = { ...this.stats }
    await super.run(time)
    return Object.fromEntries(Object.entries(this.stats).map(([k, v]) => [k, v - before[k]]))
  }
}
