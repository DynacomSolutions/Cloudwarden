import { BACKUP_CRON, resumeBackupIfPending, runBackup } from './backup'
import { notifyElapsedRecoveries } from './emergency-sweep'
import type { Bindings } from './env'
import { pruneExpiredGithubActionsSyncRuns, sweepGithubActionsSync } from './github-sync/engine'
import { DELIVERY_CRON, deliverIntegrations } from './integrations/deliver'
import { errorKind, log } from './log'
import { verifyPendingDomains } from './orgs/domains'
import { pruneExpiredEvents } from './orgs/events'
import { sweepAccess } from './pam/leases'
import { sweepRotation } from './pam/rotation'
import { sweepDopplerSyncs } from './sm/doppler'
import { purgeExpired } from './vault/purge'

/** Shared wall-clock budget for all outbound network jobs on the minute cron trigger. */
export const MINUTE_CRON_BUDGET_MS = 25_000

export interface MinuteCronDeps {
  clock?: () => number
  sweepAccess?: typeof sweepAccess
  sweepRotation?: typeof sweepRotation
  deliverIntegrations?: typeof deliverIntegrations
  sweepGithubActionsSync?: typeof sweepGithubActionsSync
  sweepDopplerSyncs?: typeof sweepDopplerSyncs
}

/**
 * Runs the minute-cron phases: PAM sweeps run first sequentially, then the three disjoint outbound
 * phases (event integrations, GitHub Actions sync and Doppler sync) run concurrently under the
 * shared deadline so a slow webhook or DNS lookup cannot starve downstream sync sweeps.
 */
export async function runMinuteCron(env: Bindings, deps: MinuteCronDeps = {}): Promise<void> {
  const clock = deps.clock ?? Date.now
  const cronDeadline = clock() + MINUTE_CRON_BUDGET_MS
  const clockOpt = deps.clock ? { clock: deps.clock } : {}
  const runSweepAccess = deps.sweepAccess ?? sweepAccess
  const runSweepRotation = deps.sweepRotation ?? sweepRotation
  const runDeliverIntegrations = deps.deliverIntegrations ?? deliverIntegrations
  const runSweepGithubActionsSync = deps.sweepGithubActionsSync ?? sweepGithubActionsSync
  const runSweepDopplerSyncs = deps.sweepDopplerSyncs ?? sweepDopplerSyncs

  // Privileged access runs first so slow outbound webhooks never delay lease expiry or rotations.
  try {
    await runSweepAccess(env)
  } catch (err) {
    log('error', 'pam_access_sweep.failed', { errorKind: errorKind(err) }, env)
  }
  try {
    await runSweepRotation(env)
  } catch (err) {
    log('error', 'pam_rotation_sweep.failed', { errorKind: errorKind(err) }, env)
  }

  // Run the three disjoint outbound sweeps concurrently against the shared cron deadline.
  if (clock() < cronDeadline) {
    const outboundBudget = { ...clockOpt, deadline: cronDeadline }
    const phases: { event: string; run: () => Promise<unknown> }[] = [
      { event: 'integrations.failed', run: () => runDeliverIntegrations(env, outboundBudget) },
      {
        event: 'gh_actions_sync.failed',
        run: () => runSweepGithubActionsSync(env, outboundBudget),
      },
      { event: 'doppler_sync.failed', run: () => runSweepDopplerSyncs(env, outboundBudget) },
    ]
    const results = await Promise.allSettled(phases.map((phase) => phase.run()))
    for (let i = 0; i < results.length; i++) {
      const result = results[i]
      if (result?.status === 'rejected') {
        const phase = phases[i]
        if (phase) {
          log('error', phase.event, { errorKind: errorKind(result.reason) }, env)
        }
      }
    }
  }
}

/**
 * Cron entry point. The daily trigger exports D1 to R2 (TASKS #162); the hourly trigger purges
 * trashed items older than 30 days, expired Sends and orphaned blobs (TASKS #84) and checks
 * claimed domains (TASKS #286); the minute trigger runs privileged access sweeps first and then
 * shares a single time budget across event integrations, GitHub Actions sync and Doppler sync.
 * An invocation without a cron string (manual or test) runs both. Each job is isolated in
 * try/catch and awaited; a backup failure is rethrown so the invocation is marked failed, a purge
 * failure is logged and left for the next hour.
 */
export const scheduled = async (
  controller: ScheduledController,
  env: Bindings,
  _ctx: ExecutionContext,
): Promise<void> => {
  const both = !controller.cron
  const doBackup = both || controller.cron === BACKUP_CRON
  const doPurge = both || (controller.cron !== BACKUP_CRON && controller.cron !== DELIVERY_CRON)
  const doDeliver = both || controller.cron === DELIVERY_CRON

  let backupError: unknown
  let backupFailed = false
  if (doBackup) {
    try {
      await pruneExpiredEvents(env, controller.scheduledTime)
    } catch (err) {
      log('error', 'events.prune_failed', { errorKind: errorKind(err) }, env)
    }
    try {
      await runBackup(env, new Date(controller.scheduledTime))
    } catch (err) {
      backupFailed = true
      backupError = err
    }
  }
  if (doPurge) {
    try {
      await purgeExpired(env)
    } catch (err) {
      log('error', 'purge.failed', { errorKind: errorKind(err) }, env)
    }
    try {
      if (env.FEDERATION_ENABLED === 'true') {
        const { expireWorkspaceRequests } = await import('./federation/peer-admin')
        await expireWorkspaceRequests(env)
        const { resyncAll } = await import('./federation/replica')
        await resyncAll(env)
      }
    } catch (err) {
      log('error', 'federation_resync.failed', { errorKind: errorKind(err) }, env)
    }
    try {
      await notifyElapsedRecoveries(env)
    } catch (err) {
      log('error', 'emergency_sweep.failed', { errorKind: errorKind(err) }, env)
    }
    // Claimed domains waiting for their DNS record (TASKS #286).
    try {
      await verifyPendingDomains(env)
    } catch (err) {
      log('error', 'domains.failed', { errorKind: errorKind(err) }, env)
    }
    // Prune expired GitHub Actions sync run history (mo-5pc8yw).
    try {
      await pruneExpiredGithubActionsSyncRuns(env)
    } catch (err) {
      log('error', 'gh_actions_sync.prune_failed', { errorKind: errorKind(err) }, env)
    }
    // Continue any multi-invocation backup checkpointed on an earlier trigger.
    // Skip during 03:xx UTC because the daily backup cron (17 3 * * *) runs at 03:17 UTC.
    const scheduledDate = new Date(controller.scheduledTime)
    if (!doBackup && scheduledDate.getUTCHours() !== 3) {
      try {
        await resumeBackupIfPending(env, scheduledDate)
      } catch (err) {
        log('error', 'backup.resume_failed', { errorKind: errorKind(err) }, env)
      }
    }
  }
  if (doDeliver) {
    await runMinuteCron(env)
  }
  if (backupFailed) throw backupError
}
