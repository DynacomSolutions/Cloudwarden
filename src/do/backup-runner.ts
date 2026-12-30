import { DurableObject } from 'cloudflare:workers'
import { runFreeBackupStep } from '../backup'
import type { Bindings } from '../env'

/**
 * Private RPC for Free deployments. JSON encoding, re-sealing and checksums run on
 * the object's CPU allowance. The lease, checkpoints and parts remain in R2.
 */
export class BackupRunner extends DurableObject<Bindings> {
  async run(scheduledTime: number): Promise<void> {
    await runFreeBackupStep(this.env, scheduledTime)
  }
}
