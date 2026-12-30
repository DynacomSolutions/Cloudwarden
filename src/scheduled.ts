import { BACKUP_CHECKPOINT_KEY, resumeBackupIfPending, startDailyBackup } from './backup'
import { BACKUP_CRON, BACKUP_HOUR, HOURLY_CRON } from './backup-schedule'
import type { BackupRunner } from './do/backup-runner'
import { notifyElapsedRecoveries } from './emergency-sweep'
import type { Bindings } from './env'
import {
  LEASE_MS,
  pruneExpiredGithubActionsSyncRuns,
  sweepGithubActionsSync,
} from './github-sync/engine'
import { DELIVERY_CRON, deliverIntegrations } from './integrations/deliver'
import { errorKind, log } from './log'
import { verifyPendingDomains } from './orgs/domains'
import { CLAIM_LEASE_MS, JobStatus, LeaseStatus, RequestStatus } from './pam/constants'
import { START_LOOKBACK_MS, sweepAccess } from './pam/leases'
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
 * Probe on the primary before the minute sweeps. Keep the EXISTS predicates conservative:
 * a false positive costs an extra sweep, a false negative would delay a safety operation.
 * The sweepers still check and claim their own rows, including work created by earlier phases.
 */
export async function minuteCronHasWork(env: Bindings, now: number): Promise<boolean> {
  try {
    const due = await env.DB.prepare(
      `SELECT 1 WHERE
      EXISTS (SELECT 1 FROM pam_access_requests r
        WHERE r.status IN (${RequestStatus.Pending}, ${RequestStatus.Approved}) AND r.expires_at <= ?1
        AND NOT (r.status = ${RequestStatus.Approved} AND r.extension_of_lease_uuid IS NOT NULL)
        AND NOT EXISTS (SELECT 1 FROM pam_leases WHERE request_uuid = r.uuid))
      OR EXISTS (SELECT 1 FROM pam_leases WHERE status = ${LeaseStatus.Active}
        AND (not_after <= ?1 OR (start_notified_at IS NULL AND not_before > created_at
          AND not_before <= ?1 AND not_before > ?2)))
      OR EXISTS (SELECT 1 FROM pam_rotation_jobs WHERE status IN (${JobStatus.Pending}, ${JobStatus.Claimed})
        AND (expires_at <= ?1 OR (status = ${JobStatus.Claimed} AND (claimed_at IS NULL OR claimed_at <= ?3))))
      OR EXISTS (SELECT 1 FROM pam_rotation_configs
        WHERE (enabled = 1 AND next_rotation_at <= ?1) OR rotate_after_job = 1)
      OR EXISTS (SELECT 1 FROM org_integrations i WHERE i.enabled = 1 AND i.next_attempt_at <= ?1
        AND (EXISTS (SELECT 1 FROM events e WHERE e.organization_uuid = i.organization_uuid AND e.rowid > i.cursor)
          OR i.cursor > (SELECT coalesce(max(rowid), 0) FROM events)))
      OR EXISTS (SELECT 1 FROM gh_actions_sync_runs WHERE status = 'started' AND started_at <= ?4)
      OR EXISTS (SELECT 1 FROM gh_actions_sync_targets t JOIN organizations o ON o.uuid = t.organization_uuid
        WHERE t.enabled = 1 AND t.lease_until <= ?1 AND (t.next_run_at <= ?1
          OR (t.sync_on_change = 1 AND (t.failure_count = 0 OR t.next_run_at IS NULL)
            AND o.secrets_revision_date IS NOT NULL
            AND (t.last_synced_revision IS NULL OR o.secrets_revision_date > t.last_synced_revision))))
      OR EXISTS (SELECT 1 FROM sm_doppler_sync_configs WHERE enabled = 1
        AND next_sync_at <= ?1 AND lease_until <= ?1)`,
    )
      .bind(now, now - START_LOOKBACK_MS, now - CLAIM_LEASE_MS, now - LEASE_MS)
      .first()
    return due !== null
  } catch (err) {
    log('warn', 'minute_cron.idle_probe_failed', { errorKind: errorKind(err) }, env)
    return true
  }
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
  const free = env.WORKERS_FREE === 'true'
  if (free && (controller.cron === HOURLY_CRON || controller.cron === BACKUP_CRON)) {
    // During a rollout the old daily expression may still fire. The R2 lease protects
    // overlapping exports. An idle hour only needs a metadata check, no D1 or RPC.
    const daily = new Date(controller.scheduledTime).getUTCHours() === BACKUP_HOUR
    if (daily || (await env.ATTACHMENTS.head(BACKUP_CHECKPOINT_KEY))) {
      const ns = env.BACKUP_RUNNER as DurableObjectNamespace<BackupRunner>
      await ns.getByName('backup').run(controller.scheduledTime)
    }
    return
  }
  const both = !controller.cron
  const doBackup = both || controller.cron === BACKUP_CRON
  const doPurge = both || (controller.cron !== BACKUP_CRON && controller.cron !== DELIVERY_CRON)
  const doDeliver = both || controller.cron === DELIVERY_CRON

  let backupError: unknown
  let backupFailed = false
  if (doBackup) {
    try {
      await startDailyBackup(env, new Date(controller.scheduledTime))
    } catch (err) {
      backupFailed = true
      backupError = err
    }
  }
  if (doPurge) {
    const scheduledDate = new Date(controller.scheduledTime)
    const mayResume = !free && !doBackup && scheduledDate.getUTCHours() !== BACKUP_HOUR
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
    if (mayResume) {
      try {
        await resumeBackupIfPending(env, scheduledDate)
      } catch (err) {
        log('error', 'backup.resume_failed', { errorKind: errorKind(err) }, env)
      }
    }
  }
  if (doDeliver && (await minuteCronHasWork(env, Date.now()))) {
    await runMinuteCron(env)
  }
  if (backupFailed) throw backupError
}
