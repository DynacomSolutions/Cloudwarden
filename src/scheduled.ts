import { BACKUP_CRON, runBackup } from './backup'
import { notifyElapsedRecoveries } from './emergency-sweep'
import type { Bindings } from './env'
import { pruneExpiredGithubActionsSyncRuns, sweepGithubActionsSync } from './github-sync/engine'
import { DELIVERY_CRON, deliverIntegrations } from './integrations/deliver'
import { errorKind, log } from './log'
import { verifyPendingDomains } from './orgs/domains'
import { sweepAccess } from './pam/leases'
import { sweepRotation } from './pam/rotation'
import { sweepDopplerSyncs } from './sm/doppler'
import { purgeExpired } from './vault/purge'

/** Shared wall-clock budget for all outbound network jobs on the minute cron trigger. */
export const MINUTE_CRON_BUDGET_MS = 25_000
/** Maximum wall-clock budget allocated to event integrations within one minute-cron run. */
export const INTEGRATIONS_MAX_BUDGET_MS = 10_000
/** Minimum wall-clock budget reserved for GitHub Actions sync when earlier phases are busy. */
export const GITHUB_SYNC_RESERVE_MS = 6_000
/** Minimum wall-clock budget reserved for Doppler sync when earlier phases are busy. */
export const DOPPLER_SYNC_RESERVE_MS = 6_000

export interface MinuteCronDeps {
  clock?: () => number
  sweepAccess?: typeof sweepAccess
  sweepRotation?: typeof sweepRotation
  deliverIntegrations?: typeof deliverIntegrations
  sweepGithubActionsSync?: typeof sweepGithubActionsSync
  sweepDopplerSyncs?: typeof sweepDopplerSyncs
}

/**
 * Runs the minute-cron phases in priority order: PAM sweeps first, then event integrations,
 * GitHub Actions sync and Doppler sync under bounded phase deadlines so no slow upstream phase
 * can starve downstream sync sweeps.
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

  // Cap integrations and reserve budget for GitHub Actions sync and Doppler sync.
  const integrationsDeadline = Math.min(
    cronDeadline - GITHUB_SYNC_RESERVE_MS - DOPPLER_SYNC_RESERVE_MS,
    clock() + INTEGRATIONS_MAX_BUDGET_MS,
  )
  if (clock() < integrationsDeadline) {
    try {
      await runDeliverIntegrations(env, { ...clockOpt, deadline: integrationsDeadline })
    } catch (err) {
      log('error', 'integrations.failed', { errorKind: errorKind(err) }, env)
    }
  }

  // Outbound GitHub Actions secret and variable sync (mo-5pc8yw), reserving budget for Doppler.
  const githubDeadline = cronDeadline - DOPPLER_SYNC_RESERVE_MS
  if (clock() < githubDeadline) {
    try {
      await runSweepGithubActionsSync(env, { ...clockOpt, deadline: githubDeadline })
    } catch (err) {
      log('error', 'gh_actions_sync.failed', { errorKind: errorKind(err) }, env)
    }
  }

  // Secrets Manager: pull due Doppler project/config pairs into Secrets Manager projects.
  if (clock() < cronDeadline) {
    try {
      await runSweepDopplerSyncs(env, { ...clockOpt, deadline: cronDeadline })
    } catch (err) {
      log('error', 'doppler_sync.failed', { errorKind: errorKind(err) }, env)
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
  }
  if (doDeliver) {
    await runMinuteCron(env)
  }
  if (backupFailed) throw backupError
}
