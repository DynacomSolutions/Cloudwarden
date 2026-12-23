// Event delivery (TASKS #274). Every minute the cron reads, per enabled integration, the
// organisation's events written after its cursor (the events table `rowid`, so delivery follows
// insertion order) and sends them. Success moves the cursor; failure keeps it, records the error
// and backs off exponentially (30 s doubling to 6 h), so every event is delivered at least once,
// in order, once the destination recovers. A short lease stops overlapping runs sending twice.
import { and, eq, lte, sql } from 'drizzle-orm'
import { createDb, type Db, schema } from '../db'
import type { Bindings } from '../env'
import { errorKind, log } from '../log'
import { eventJson } from '../orgs/events'
import { unseal } from '../orgs/sealed'
import {
  DESTINATIONS,
  DeliveryError,
  dohResolver,
  type EventPayload,
  type Fetcher,
  guardedFetcher,
  type IntegrationType,
  REQUEST_TIMEOUT_MS,
  type Resolver,
} from './destinations'

export const DELIVERY_CRON = '* * * * *'
const LEASE_MS = 5 * 60_000
const MAX_INTEGRATIONS_PER_RUN = 50
const MIN_SQL_PAGE_SIZE = 50
/** Maximum outbound batches sent per integration per round-robin turn so busy webhooks stay fair. */
const MAX_BATCHES_PER_ROUND = 10
const BACKOFF_BASE_MS = 30_000
const BACKOFF_MAX_MS = 6 * 3600_000
/**
 * Integrations delivered at once. Bounded to 2 so the three concurrent minute-cron outbound
 * phases (integrations, GitHub Actions sync, Doppler sync: 2 + 2 + 2) stay within the Cloudflare
 * Workers limit of 6 simultaneous open connections per invocation.
 */
const CONCURRENCY = 2
/** No new batch starts after this much of a run; the rest waits for the next minute. */
const RUN_BUDGET_MS = 25_000
/** Minimum remaining budget required to start a new outbound webhook delivery request. */
export const MIN_DELIVERY_BUDGET_MS = 1_000

export type IntegrationRow = typeof schema.orgIntegrations.$inferSelect
type EventRow = typeof schema.events.$inferSelect

export const secretsPurpose = (uuid: string) => `integration:${uuid}`

export const backoffMs = (failures: number) =>
  Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** Math.max(0, failures - 1))

export const eventPayload = (e: EventRow): EventPayload => ({ id: e.uuid, ...eventJson(e) })

/** The highest event `rowid` of the organisation: where a new integration starts. */
export async function latestEventCursor(db: Db, orgUuid: string): Promise<number> {
  const [row] = await db.all<{ c: number | null }>(
    sql`select max(rowid) as c from events where organization_uuid = ${orgUuid}`,
  )
  return row?.c ?? 0
}

/** The highest event `rowid` across the whole `events` table, used to detect post-restore cursors. */
async function latestTableEventCursor(db: Db): Promise<number> {
  const [row] = await db.all<{ c: number | null }>(sql`select max(rowid) as c from events`)
  return row?.c ?? 0
}

async function eventsAfter(
  db: Db,
  orgUuid: string,
  cursor: number,
  limit: number,
  eventTypes: number[] | null,
) {
  if (eventTypes !== null && eventTypes.length === 0) return []
  const typeFilter =
    eventTypes !== null
      ? sql` and event_type in (select value from json_each(${JSON.stringify(eventTypes)}))`
      : sql``
  return db.all<EventRow & { rid: number }>(
    sql`select rowid as rid, uuid, event_type as eventType, user_uuid as userUuid,
      organization_uuid as organizationUuid, cipher_uuid as cipherUuid,
      collection_uuid as collectionUuid, group_uuid as groupUuid, policy_uuid as policyUuid,
      organization_user_uuid as organizationUserUuid, acting_user_uuid as actingUserUuid,
      secret_uuid as secretUuid, project_uuid as projectUuid,
      service_account_uuid as serviceAccountUuid,
      granted_service_account_uuid as grantedServiceAccountUuid,
      send_uuid as sendUuid,
      system_user as systemUser,
      device_type as deviceType, ip_address as ipAddress, event_date as eventDate
      from events where organization_uuid = ${orgUuid} and rowid > ${cursor}${typeFilter}
      order by rowid limit ${limit}`,
  )
}

export async function openSecrets(env: Bindings, row: IntegrationRow) {
  return JSON.parse(await unseal(env, secretsPurpose(row.uuid), row.sealedSecrets)) as Record<
    string,
    unknown
  >
}

/**
 * Sends events through one integration. `fetcher` must already be guarded (`guardedFetcher`).
 * Throws `DeliveryError` (or a fetch error) on failure.
 */
export async function sendEvents(
  env: Bindings,
  row: IntegrationRow,
  events: EventPayload[],
  fetcher: Fetcher,
  now = Date.now(),
) {
  const dest = DESTINATIONS[row.atype as IntegrationType]
  if (!dest) throw new DeliveryError(`Unknown integration type ${row.atype}.`)
  const cfg = dest.config.parse(JSON.parse(row.config))
  const secrets = dest.secrets.parse(await openSecrets(env, row))
  const payload = cfg.omitIpAddress
    ? events.map((e) => {
        const { ipAddress: _ip, ...rest } = e
        return rest as EventPayload
      })
    : events
  await dest.send(fetcher, cfg, secrets, payload, { host: new URL(env.DOMAIN).hostname, now })
}

const describe = (err: unknown) =>
  err instanceof DeliveryError
    ? err.message
    : err instanceof TypeError
      ? 'The destination could not be reached.'
      : 'Delivery failed.'

/** Internal signal thrown when an outbound request is aborted by our own cron deadline budget. */
class DeliveryBudgetExceededError extends Error {}

interface ActiveIntegration {
  row: IntegrationRow
  leased: boolean
  healed: boolean
  attempted: boolean
  budgetExhausted: boolean
  cursor: number
  sent: number
  done: boolean
  failed: boolean
  batchSize: number
  pageSize: number
  wantedTypes: number[] | null
}

/**
 * Delivers at most one bounded page of pending events for one integration; returns the number of
 * events sent during this round. Acquires the lease on the first round and persists progress after
 * every page so round-robin scheduling stays fair across busy integrations.
 */
async function deliverOnePage(
  env: Bindings,
  db: Db,
  state: ActiveIntegration,
  fetcher: Fetcher,
  now: number,
  deadline: number,
  clock: () => number,
  tableMaxRowid: number,
): Promise<number> {
  if (!state.leased) {
    // Take the lease; a concurrent run that read the same row loses here.
    const lease = await db
      .update(schema.orgIntegrations)
      .set({ nextAttemptAt: now + LEASE_MS })
      .where(
        and(
          eq(schema.orgIntegrations.uuid, state.row.uuid),
          eq(schema.orgIntegrations.nextAttemptAt, state.row.nextAttemptAt),
        ),
      )
    if (lease.meta.changes === 0) {
      state.done = true
      return 0
    }
    state.leased = true
  }

  let pageSent = 0
  try {
    if (deadline - clock() < MIN_DELIVERY_BUDGET_MS) {
      state.budgetExhausted = true
      return 0
    }

    // Self-heal a stale cursor left higher than the table's max rowid (e.g. after a DB restore),
    // at most once per integration before its first page so events arriving mid-run are never lost.
    if (!state.healed) {
      state.healed = true
      if (state.cursor > tableMaxRowid) {
        state.cursor = await latestEventCursor(db, state.row.organizationUuid)
        await db
          .update(schema.orgIntegrations)
          .set({ cursor: state.cursor })
          .where(eq(schema.orgIntegrations.uuid, state.row.uuid))
      }
    }

    const snapshotMax =
      state.wantedTypes !== null ? await latestEventCursor(db, state.row.organizationUuid) : 0
    const page = await eventsAfter(
      db,
      state.row.organizationUuid,
      state.cursor,
      state.pageSize,
      state.wantedTypes,
    )
    if (page.length === 0) {
      if (state.wantedTypes !== null && snapshotMax > state.cursor) {
        state.cursor = snapshotMax
        await db
          .update(schema.orgIntegrations)
          .set({ cursor: state.cursor })
          .where(eq(schema.orgIntegrations.uuid, state.row.uuid))
      }
      state.done = true
      return 0
    }

    let hitDeadline = false
    for (let i = 0; i < page.length; i += state.batchSize) {
      if (deadline - clock() < MIN_DELIVERY_BUDGET_MS) {
        hitDeadline = true
        state.budgetExhausted = true
        break
      }
      const slice = page.slice(i, i + state.batchSize)
      try {
        await sendEvents(env, state.row, slice.map(eventPayload), fetcher, now)
      } catch (err) {
        if (err instanceof DeliveryBudgetExceededError) {
          hitDeadline = true
          state.budgetExhausted = true
          break
        }
        throw err
      }
      state.attempted = true
      state.cursor = (slice[slice.length - 1] as { rid: number }).rid
      state.sent += slice.length
      pageSent += slice.length
    }

    if (
      !hitDeadline &&
      page.length < state.pageSize &&
      state.wantedTypes !== null &&
      snapshotMax > state.cursor
    ) {
      state.cursor = snapshotMax
    }
    await db
      .update(schema.orgIntegrations)
      .set({ cursor: state.cursor })
      .where(eq(schema.orgIntegrations.uuid, state.row.uuid))
    if (!hitDeadline && page.length < state.pageSize) {
      state.done = true
    }
  } catch (err) {
    state.failed = true
    // Reset backoff to the initial step when this run already delivered at least one event
    // (e.g. a healthy receiver that rate-limited mid-burst with HTTP 429).
    const failures = state.sent > 0 ? 1 : state.row.failureCount + 1
    await db
      .update(schema.orgIntegrations)
      .set({
        cursor: state.cursor,
        failureCount: failures,
        nextAttemptAt: now + backoffMs(failures),
        lastError: describe(err),
        ...(state.sent > 0 ? { lastSuccessAt: now } : {}),
      })
      .where(eq(schema.orgIntegrations.uuid, state.row.uuid))
    log(
      'warn',
      'integration.delivery_failed',
      { integration: state.row.uuid, type: state.row.atype, failures, errorKind: errorKind(err) },
      env,
    )
  }
  return pageSent
}

/** Cron entry: delivers pending events fairly across due integrations in round-robin rounds. */
export async function deliverIntegrations(
  env: Bindings,
  options: {
    fetcher?: Fetcher
    resolve?: Resolver
    now?: number
    clock?: () => number
    deadline?: number
  } = {},
): Promise<number> {
  const clock = options.clock ?? Date.now
  const now = options.now ?? clock()
  const deadline = options.deadline ?? clock() + RUN_BUDGET_MS
  if (deadline - clock() < MIN_DELIVERY_BUDGET_MS) return 0
  const raw = options.fetcher ?? ((input, init) => fetch(input, init))
  const guarded = guardedFetcher(raw, options.resolve ?? dohResolver())
  const fetcher: Fetcher = async (input, init) => {
    const remainingMs = deadline - clock()
    if (remainingMs < MIN_DELIVERY_BUDGET_MS) {
      throw new DeliveryBudgetExceededError('The delivery time budget expired.')
    }
    const clampedByDeadline = remainingMs < REQUEST_TIMEOUT_MS
    const timeoutMs = clampedByDeadline
      ? Math.max(MIN_DELIVERY_BUDGET_MS, remainingMs)
      : REQUEST_TIMEOUT_MS
    const ctl = new AbortController()
    let timedOut = false
    const timer = setTimeout(() => {
      timedOut = true
      ctl.abort()
    }, timeoutMs)
    const signal = init?.signal ? AbortSignal.any([ctl.signal, init.signal]) : ctl.signal
    try {
      return await guarded(input, { ...init, signal })
    } catch (err) {
      if (timedOut) {
        if (clampedByDeadline) {
          throw new DeliveryBudgetExceededError(
            'The delivery time budget expired before the destination answered.',
          )
        }
        throw new DeliveryError('The destination did not answer within 10 seconds.')
      }
      throw err
    } finally {
      clearTimeout(timer)
    }
  }
  const db = createDb(env.DB)
  const due = await db
    .select()
    .from(schema.orgIntegrations)
    .where(
      and(
        eq(schema.orgIntegrations.enabled, true),
        lte(schema.orgIntegrations.nextAttemptAt, now),
        sql`(exists (select 1 from events e where e.organization_uuid = ${schema.orgIntegrations.organizationUuid} and e.rowid > ${schema.orgIntegrations.cursor}) or ${schema.orgIntegrations.cursor} > (select coalesce(max(rowid), 0) from events))`,
      ),
    )
    .orderBy(
      sql`max(${schema.orgIntegrations.nextAttemptAt}, coalesce(${schema.orgIntegrations.lastSuccessAt}, 0))`,
    )
    .limit(MAX_INTEGRATIONS_PER_RUN)
  if (due.length === 0) return 0
  // Read the table-wide max rowid AFTER selecting due integrations so a brand-new integration and
  // event inserted concurrently before the due query can never be mistaken for a post-restore cursor.
  const tableMaxRowid = await latestTableEventCursor(db)
  const states: ActiveIntegration[] = due.map((row) => {
    const dest = DESTINATIONS[row.atype as IntegrationType]
    const batchSize = dest?.batchSize ?? 100
    const pageSize = Math.max(
      batchSize,
      Math.min(MIN_SQL_PAGE_SIZE, batchSize * MAX_BATCHES_PER_ROUND),
    )
    const wantedTypes = row.eventTypes ? (JSON.parse(row.eventTypes) as number[]) : null
    return {
      row,
      leased: false,
      healed: false,
      attempted: false,
      budgetExhausted: false,
      cursor: row.cursor,
      sent: 0,
      done: false,
      failed: false,
      batchSize,
      pageSize,
      wantedTypes,
    }
  })

  let total = 0
  try {
    let active = states
    while (active.length > 0 && deadline - clock() >= MIN_DELIVERY_BUDGET_MS) {
      const queue = [...active]
      const worker = async () => {
        for (let state = queue.shift(); state; state = queue.shift()) {
          if (deadline - clock() < MIN_DELIVERY_BUDGET_MS) return
          const sent = await deliverOnePage(
            env,
            db,
            state,
            fetcher,
            now,
            deadline,
            clock,
            tableMaxRowid,
          )
          total += sent
        }
      }
      await Promise.all(Array.from({ length: Math.min(CONCURRENCY, active.length) }, worker))
      active = active.filter((s) => !s.done && !s.failed && !s.budgetExhausted)
    }
  } finally {
    for (const state of states) {
      if (!state.leased || state.failed) continue
      if (state.attempted || state.sent > 0) {
        await db
          .update(schema.orgIntegrations)
          .set({
            failureCount: 0,
            nextAttemptAt: 0,
            lastError: null,
            ...(state.sent > 0 ? { lastSuccessAt: now } : {}),
          })
          .where(eq(schema.orgIntegrations.uuid, state.row.uuid))
      } else {
        await db
          .update(schema.orgIntegrations)
          .set({ nextAttemptAt: state.row.nextAttemptAt })
          .where(eq(schema.orgIntegrations.uuid, state.row.uuid))
      }
    }
  }
  return total
}
