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
  type Resolver,
} from './destinations'

export const DELIVERY_CRON = '* * * * *'
const LEASE_MS = 5 * 60_000
const MAX_INTEGRATIONS_PER_RUN = 50
const MIN_SQL_PAGE_SIZE = 50
const BACKOFF_BASE_MS = 30_000
const BACKOFF_MAX_MS = 6 * 3600_000
/** Integrations delivered at once, so one slow receiver does not hold up the others. */
const CONCURRENCY = 6
/** No new batch starts after this much of a run; the rest waits for the next minute. */
const RUN_BUDGET_MS = 25_000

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

/** Delivers pending events for one integration; returns the number of events sent. */
async function deliverOne(
  env: Bindings,
  db: Db,
  row: IntegrationRow,
  fetcher: Fetcher,
  now: number,
  deadline: number,
  clock: () => number,
  tableMaxRowid: number,
): Promise<number> {
  // Take the lease; a concurrent run that read the same row loses here.
  const lease = await db
    .update(schema.orgIntegrations)
    .set({ nextAttemptAt: now + LEASE_MS })
    .where(
      and(
        eq(schema.orgIntegrations.uuid, row.uuid),
        eq(schema.orgIntegrations.nextAttemptAt, row.nextAttemptAt),
      ),
    )
  if (lease.meta.changes === 0) return 0

  const dest = DESTINATIONS[row.atype as IntegrationType]
  const batchSize = dest?.batchSize ?? 100
  const pageSize = Math.max(batchSize, MIN_SQL_PAGE_SIZE)
  const wantedTypes = row.eventTypes ? (JSON.parse(row.eventTypes) as number[]) : null
  let cursor = row.cursor
  let sent = 0
  try {
    // Self-heal a stale cursor left higher than the table's max rowid (e.g. after a DB restore).
    if (cursor > tableMaxRowid) {
      cursor = await latestEventCursor(db, row.organizationUuid)
      await db
        .update(schema.orgIntegrations)
        .set({ cursor })
        .where(eq(schema.orgIntegrations.uuid, row.uuid))
    }

    while (clock() < deadline) {
      const snapshotMax =
        wantedTypes !== null ? await latestEventCursor(db, row.organizationUuid) : 0
      const page = await eventsAfter(db, row.organizationUuid, cursor, pageSize, wantedTypes)
      if (page.length === 0) {
        if (wantedTypes !== null && snapshotMax > cursor) {
          cursor = snapshotMax
          await db
            .update(schema.orgIntegrations)
            .set({ cursor })
            .where(eq(schema.orgIntegrations.uuid, row.uuid))
        }
        break
      }

      let hitDeadline = false
      for (let i = 0; i < page.length; i += batchSize) {
        if (i > 0 && clock() >= deadline) {
          hitDeadline = true
          break
        }
        const slice = page.slice(i, i + batchSize)
        await sendEvents(env, row, slice.map(eventPayload), fetcher, now)
        cursor = (slice[slice.length - 1] as { rid: number }).rid
        sent += slice.length
      }

      if (!hitDeadline && page.length < pageSize && wantedTypes !== null && snapshotMax > cursor) {
        cursor = snapshotMax
      }
      await db
        .update(schema.orgIntegrations)
        .set({ cursor })
        .where(eq(schema.orgIntegrations.uuid, row.uuid))
      if (hitDeadline || page.length < pageSize) break
    }
    await db
      .update(schema.orgIntegrations)
      .set({
        failureCount: 0,
        nextAttemptAt: 0,
        lastError: null,
        ...(sent > 0 ? { lastSuccessAt: now } : {}),
      })
      .where(eq(schema.orgIntegrations.uuid, row.uuid))
  } catch (err) {
    const failures = row.failureCount + 1
    await db
      .update(schema.orgIntegrations)
      .set({
        cursor,
        failureCount: failures,
        nextAttemptAt: now + backoffMs(failures),
        lastError: describe(err),
      })
      .where(eq(schema.orgIntegrations.uuid, row.uuid))
    log(
      'warn',
      'integration.delivery_failed',
      { integration: row.uuid, type: row.atype, failures, errorKind: errorKind(err) },
      env,
    )
  }
  return sent
}

/** Cron entry: delivers pending events for every due integration. */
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
  if (clock() >= deadline) return 0
  const raw = options.fetcher ?? ((input, init) => fetch(input, init))
  const fetcher = guardedFetcher(raw, options.resolve ?? dohResolver())
  const db = createDb(env.DB)
  const due = await db
    .select()
    .from(schema.orgIntegrations)
    .where(
      and(eq(schema.orgIntegrations.enabled, true), lte(schema.orgIntegrations.nextAttemptAt, now)),
    )
    .orderBy(schema.orgIntegrations.nextAttemptAt)
    .limit(MAX_INTEGRATIONS_PER_RUN)
  if (due.length === 0) return 0
  const tableMaxRowid = await latestTableEventCursor(db)
  let total = 0
  const queue = [...due]
  const worker = async () => {
    for (let row = queue.shift(); row; row = queue.shift()) {
      if (clock() >= deadline) return
      total += await deliverOne(env, db, row, fetcher, now, deadline, clock, tableMaxRowid)
    }
  }
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, due.length) }, worker))
  return total
}
