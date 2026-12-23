import { and, desc, eq, gte, lt, lte, or, type SQL, sql } from 'drizzle-orm'
import type { Context } from 'hono'
import { fromB64u, toB64u, utf8 } from '../auth/crypto'
import type { Db } from '../db'
import { runBatch, schema } from '../db'
import type { Bindings, Env } from '../env'
import { ApiError } from '../errors'
import { log } from '../log'
import { Status } from './constants'

export interface EventInput {
  type: number
  organizationUuid?: string | null
  userUuid?: string | null
  cipherUuid?: string | null
  collectionUuid?: string | null
  groupUuid?: string | null
  policyUuid?: string | null
  organizationUserUuid?: string | null
  actingUserUuid?: string | null
  secretUuid?: string | null
  projectUuid?: string | null
  /** Machine account that acted, or that the event is about. */
  serviceAccountUuid?: string | null
  grantedServiceAccountUuid?: string | null
  /** The Send that a Send event (2500 to 2511) is about. */
  sendUuid?: string | null
  /** Non-member actor: 1 SCIM, 3 Public API (TASKS #270). */
  systemUser?: number | null
  /** Device type when the request carries it in the body instead of the `Device-Type` header. */
  deviceType?: number | null
  date?: number
}

/** Device type and client address of the current request. */
export function requestMeta(c: Context<Env>) {
  const type = Number.parseInt(c.req.header('Device-Type') ?? '', 10)
  return {
    deviceType: Number.isFinite(type) ? type : null,
    ipAddress: c.req.header('CF-Connecting-IP') ?? null,
  }
}

/** An insert statement for one event; include it in the batch of the write it records. */
export function eventStatement(
  db: Db,
  c: Context<Env>,
  e: EventInput,
  actor: string | null = c.var.user?.uuid ?? null,
) {
  const meta = requestMeta(c)
  return db.insert(schema.events).values({
    uuid: crypto.randomUUID(),
    eventType: e.type,
    userUuid: e.userUuid ?? null,
    organizationUuid: e.organizationUuid ?? null,
    cipherUuid: e.cipherUuid ?? null,
    collectionUuid: e.collectionUuid ?? null,
    groupUuid: e.groupUuid ?? null,
    policyUuid: e.policyUuid ?? null,
    organizationUserUuid: e.organizationUserUuid ?? null,
    actingUserUuid: e.actingUserUuid ?? actor,
    secretUuid: e.secretUuid ?? null,
    projectUuid: e.projectUuid ?? null,
    serviceAccountUuid: e.serviceAccountUuid ?? null,
    grantedServiceAccountUuid: e.grantedServiceAccountUuid ?? null,
    sendUuid: e.sendUuid ?? null,
    systemUser: e.systemUser ?? null,
    deviceType: e.deviceType ?? meta.deviceType,
    ipAddress: meta.ipAddress,
    eventDate: e.date ?? Date.now(),
  })
}

/**
 * Like `eventStatement`, but inserts the event only while `guard` holds on `users_organizations`.
 * Place it before the guarded update or delete in the same batch so a lost race writes no event.
 */
export function eventStatementIf(
  db: Db,
  c: Context<Env>,
  e: EventInput,
  guard: SQL,
  actor: string | null = c.var.user?.uuid ?? null,
) {
  const meta = requestMeta(c)
  const str = (v: string | null | undefined, col: string) =>
    sql<string | null>`${v ?? null}`.as(col)
  const num = (v: number | null | undefined, col: string) =>
    sql<number | null>`${v ?? null}`.as(col)
  return db.insert(schema.events).select(
    db
      .select({
        uuid: sql<string>`${crypto.randomUUID()}`.as('uuid'),
        eventType: sql<number>`${e.type}`.as('event_type'),
        userUuid: str(e.userUuid, 'user_uuid'),
        organizationUuid: str(e.organizationUuid, 'organization_uuid'),
        cipherUuid: str(e.cipherUuid, 'cipher_uuid'),
        collectionUuid: str(e.collectionUuid, 'collection_uuid'),
        groupUuid: str(e.groupUuid, 'group_uuid'),
        policyUuid: str(e.policyUuid, 'policy_uuid'),
        organizationUserUuid: str(e.organizationUserUuid, 'organization_user_uuid'),
        actingUserUuid: str(e.actingUserUuid ?? actor, 'acting_user_uuid'),
        secretUuid: str(e.secretUuid, 'secret_uuid'),
        projectUuid: str(e.projectUuid, 'project_uuid'),
        serviceAccountUuid: str(e.serviceAccountUuid, 'service_account_uuid'),
        grantedServiceAccountUuid: str(e.grantedServiceAccountUuid, 'granted_service_account_uuid'),
        sendUuid: str(e.sendUuid, 'send_uuid'),
        systemUser: num(e.systemUser, 'system_user'),
        deviceType: num(e.deviceType ?? meta.deviceType, 'device_type'),
        ipAddress: str(meta.ipAddress, 'ip_address'),
        eventDate: sql<number>`${e.date ?? Date.now()}`.as('event_date'),
      })
      .from(schema.usersOrganizations)
      .where(guard),
  )
}

/** Like `eventStatement`, but inserts only when `cipherUuid` carries revision `ts`. */
export function eventStatementIfCipher(
  db: Db,
  c: Context<Env>,
  e: EventInput,
  cipherUuid: string,
  ts: number,
  actor: string | null = c.var.user?.uuid ?? null,
) {
  const meta = requestMeta(c)
  const str = (v: string | null | undefined, col: string) =>
    sql<string | null>`${v ?? null}`.as(col)
  const num = (v: number | null | undefined, col: string) =>
    sql<number | null>`${v ?? null}`.as(col)
  return db.insert(schema.events).select(
    db
      .select({
        uuid: sql<string>`${crypto.randomUUID()}`.as('uuid'),
        eventType: sql<number>`${e.type}`.as('event_type'),
        userUuid: str(e.userUuid, 'user_uuid'),
        organizationUuid: str(e.organizationUuid, 'organization_uuid'),
        cipherUuid: str(e.cipherUuid, 'cipher_uuid'),
        collectionUuid: str(e.collectionUuid, 'collection_uuid'),
        groupUuid: str(e.groupUuid, 'group_uuid'),
        policyUuid: str(e.policyUuid, 'policy_uuid'),
        organizationUserUuid: str(e.organizationUserUuid, 'organization_user_uuid'),
        actingUserUuid: str(e.actingUserUuid ?? actor, 'acting_user_uuid'),
        secretUuid: str(e.secretUuid, 'secret_uuid'),
        projectUuid: str(e.projectUuid, 'project_uuid'),
        serviceAccountUuid: str(e.serviceAccountUuid, 'service_account_uuid'),
        grantedServiceAccountUuid: str(e.grantedServiceAccountUuid, 'granted_service_account_uuid'),
        sendUuid: str(e.sendUuid, 'send_uuid'),
        systemUser: num(e.systemUser, 'system_user'),
        deviceType: num(e.deviceType ?? meta.deviceType, 'device_type'),
        ipAddress: str(meta.ipAddress, 'ip_address'),
        eventDate: sql<number>`${e.date ?? Date.now()}`.as('event_date'),
      })
      .from(schema.ciphers)
      .where(and(eq(schema.ciphers.uuid, cipherUuid), eq(schema.ciphers.updatedAt, ts))),
  )
}

/** What `userEventStatements` can add to the rows it writes. */
export type UserEventExtra = Pick<EventInput, 'deviceType' | 'sendUuid'> & {
  /** Set to null for an event that nobody signed in raised (a recipient opening a Send). */
  actor?: string | null
}

/**
 * Statements that record an event about an account (user events 1000 to 1099 and Send events
 * 2500 to 2511): one row for the account and one for every organisation the user is a confirmed
 * member of, so organisation administrators see the member's activity. The user is the acting
 * user unless `extra.actor` says otherwise.
 */
export async function userEventStatements(
  db: Db,
  c: Context<Env>,
  userUuid: string,
  type: number,
  extra: UserEventExtra = {},
) {
  const { actor = userUuid, ...fields } = extra
  const memberships = await db
    .select({
      orgUuid: schema.usersOrganizations.organizationUuid,
      memberUuid: schema.usersOrganizations.uuid,
    })
    .from(schema.usersOrganizations)
    .where(
      and(
        eq(schema.usersOrganizations.userUuid, userUuid),
        eq(schema.usersOrganizations.status, Status.Confirmed),
      ),
    )
  return [
    eventStatement(db, c, { type, userUuid, ...fields }, actor),
    ...memberships.map((m) =>
      eventStatement(
        db,
        c,
        {
          type,
          userUuid,
          organizationUuid: m.orgUuid,
          organizationUserUuid: m.memberUuid,
          ...fields,
        },
        actor,
      ),
    ),
  ]
}

/** Records a user event on its own, for paths that write nothing else. */
export async function recordUserEvent(
  db: Db,
  c: Context<Env>,
  userUuid: string,
  type: number,
  extra: UserEventExtra = {},
) {
  await runBatch(db, (await userEventStatements(db, c, userUuid, type, extra)) as never)
}

const iso = (ms: number) => new Date(ms).toISOString()

export function eventJson(e: typeof schema.events.$inferSelect) {
  return {
    object: 'event',
    type: e.eventType,
    userId: e.userUuid,
    organizationId: e.organizationUuid,
    providerId: null,
    cipherId: e.cipherUuid,
    collectionId: e.collectionUuid,
    groupId: e.groupUuid,
    policyId: e.policyUuid,
    organizationUserId: e.organizationUserUuid,
    providerUserId: null,
    providerOrganizationId: null,
    actingUserId: e.actingUserUuid,
    date: iso(e.eventDate),
    deviceType: e.deviceType,
    ipAddress: e.ipAddress,
    installationId: null,
    systemUser: e.systemUser,
    domainName: null,
    secretId: e.secretUuid,
    projectId: e.projectUuid,
    serviceAccountId: e.serviceAccountUuid,
    grantedServiceAccountId: e.grantedServiceAccountUuid,
    sendId: e.sendUuid,
  }
}

export const EVENT_PAGE_SIZE = 50

const parseDate = (s: string | undefined): number | null => {
  if (!s) return null
  const t = Date.parse(s)
  return Number.isNaN(t) ? null : t
}

interface Cursor {
  date: number
  uuid: string
  /** The date window of the first page, kept so that a default window does not move. */
  window: { start: number; end: number } | null
}

/**
 * Opaque cursor: the date and id of the last row of the previous page, and the date window when
 * the list has one. Ids hold no dot, so the parts are joined with dots.
 */
const encodeCursor = (e: { eventDate: number; uuid: string }, window?: Cursor['window']) =>
  toB64u(utf8([e.eventDate, e.uuid, ...(window ? [window.start, window.end] : [])].join('.')))

function decodeCursor(token: string | undefined): Cursor | null {
  if (!token) return null
  const raw = fromB64u(token)
  if (!raw) return null
  const text = new TextDecoder().decode(raw)
  const dot = text.indexOf('.')
  if (dot <= 0) return null
  const date = Number(text.slice(0, dot))
  if (!Number.isFinite(date)) return null
  const [uuid = '', start, end] = text.slice(dot + 1).split('.')
  const window =
    start !== undefined && end !== undefined ? { start: Number(start), end: Number(end) } : null
  return {
    date,
    uuid,
    window: window && Number.isFinite(window.start) && Number.isFinite(window.end) ? window : null,
  }
}

const DAY_MS = 24 * 3600 * 1000
const MAX_RANGE_DAYS = 367

/**
 * The date range of a Public API event list. A supplied bound is kept and the missing one is
 * inferred: no start means 30 days before the end (or before now, with no end either), no end
 * means now. An inverted range is swapped. A range over 367 days is refused. A value that is
 * not a date is refused.
 */
export function publicEventRange(
  startQuery: string | undefined,
  endQuery: string | undefined,
  now = Date.now(),
): { start: number; end: number } {
  const read = (name: string, v: string | undefined) => {
    if (v === undefined || v === '') return null
    const t = Date.parse(v)
    if (Number.isNaN(t))
      throw new ApiError(400, 'The request is invalid.', { [name]: ['Invalid date.'] })
    return t
  }
  const given = { start: read('start', startQuery), end: read('end', endQuery) }
  const end = given.end ?? now
  const start = given.start ?? end - 30 * DAY_MS
  const [from, to] = start > end ? [end, start] : [start, end]
  if (to - from > MAX_RANGE_DAYS * DAY_MS) throw new ApiError(400, 'Date range must be < 367 days.')
  return { start: from, end: to }
}

/**
 * One page of events, newest first, filtered by `where` and the request's start, end and cursor.
 * `range` replaces the start and end of the query string.
 */
export async function listEvents(
  db: Db,
  c: Context<Env>,
  where: SQL | undefined,
  map: (e: typeof schema.events.$inferSelect) => unknown = eventJson,
  range?: { start: number; end: number },
) {
  const cursor = decodeCursor(c.req.query('continuationToken'))
  // Later pages keep the window of the first one: a default window is relative to now, and it
  // would otherwise move between requests and drop or repeat events.
  const window = range ? (cursor?.window ?? range) : null
  const start = window ? window.start : parseDate(c.req.query('start'))
  const end = window ? window.end : parseDate(c.req.query('end'))
  const e = schema.events
  const conditions = [
    where,
    start === null ? undefined : gte(e.eventDate, start),
    end === null ? undefined : lte(e.eventDate, end),
    cursor
      ? or(lt(e.eventDate, cursor.date), and(eq(e.eventDate, cursor.date), lt(e.uuid, cursor.uuid)))
      : undefined,
  ].filter((x): x is SQL => x !== undefined)
  const rows = await db
    .select()
    .from(e)
    .where(and(...conditions))
    .orderBy(desc(e.eventDate), desc(e.uuid))
    .limit(EVENT_PAGE_SIZE + 1)
  const page = rows.slice(0, EVENT_PAGE_SIZE)
  const last = page[page.length - 1]
  return {
    object: 'list',
    data: page.map(map),
    continuationToken: rows.length > EVENT_PAGE_SIZE && last ? encodeCursor(last, window) : null,
  }
}

/** Default audit event retention window in days when `EVENT_RETENTION_DAYS` is unset. */
export const DEFAULT_EVENT_RETENTION_DAYS = 365
/** Rows deleted per D1 batch during daily event retention pruning. */
export const EVENT_PRUNE_BATCH_SIZE = 1000
/** Maximum batches per invocation so daily pruning stays well inside D1 query limits. */
export const EVENT_PRUNE_MAX_BATCHES = 50
/** Wall-clock budget per invocation for event retention pruning. */
export const EVENT_PRUNE_BUDGET_MS = 10_000

export interface EventPruneOptions {
  batchSize?: number
  maxBatches?: number
  budgetMs?: number
  clock?: () => number
}

export interface EventPruneResult {
  retentionDays: number
  deleted: number
  batches: number
  hasMore: boolean
}

/**
 * Parses `EVENT_RETENTION_DAYS`:
 * - unset or empty -> 365 days (default)
 * - `'0'` -> 0 (disables pruning)
 * - positive integer -> that many days
 * - anything else (negative, non-integer, non-numeric, unsafe integer) -> logs a warning and
 *   falls back to 365 days so a misconfiguration never causes unexpected deletion.
 */
export function parseEventRetentionDays(raw: string | undefined, env?: Bindings): number {
  if (raw === undefined) return DEFAULT_EVENT_RETENTION_DAYS
  const trimmed = raw.trim()
  if (trimmed === '') return DEFAULT_EVENT_RETENTION_DAYS
  if (!/^\d+$/.test(trimmed)) {
    log('warn', 'events.invalid_retention_days', { value: trimmed.slice(0, 64) }, env)
    return DEFAULT_EVENT_RETENTION_DAYS
  }
  const days = Number(trimmed)
  if (!Number.isSafeInteger(days) || days < 0) {
    log('warn', 'events.invalid_retention_days', { value: trimmed.slice(0, 64) }, env)
    return DEFAULT_EVENT_RETENTION_DAYS
  }
  return days
}

/**
 * Daily retention sweep for the `events` table. Deletes rows older than `EVENT_RETENTION_DAYS` in
 * bounded batches using the `events_date_idx` index, and atomically clamps any
 * `org_integrations.cursor` left above the table's maximum `rowid` in the same `db.batch()` so
 * SQLite rowid reuse after pruning can never cause new events to be skipped or old events replayed.
 */
export async function pruneExpiredEvents(
  env: Bindings,
  now = Date.now(),
  options: EventPruneOptions = {},
): Promise<EventPruneResult> {
  const retentionDays = parseEventRetentionDays(env.EVENT_RETENTION_DAYS, env)
  if (retentionDays === 0) {
    return { retentionDays: 0, deleted: 0, batches: 0, hasMore: false }
  }

  const batchSize = Math.max(1, Math.floor(options.batchSize ?? EVENT_PRUNE_BATCH_SIZE))
  const maxBatches = Math.max(1, Math.floor(options.maxBatches ?? EVENT_PRUNE_MAX_BATCHES))
  const clock = options.clock ?? Date.now
  const deadline = clock() + (options.budgetMs ?? EVENT_PRUNE_BUDGET_MS)
  const cutoff = now - retentionDays * DAY_MS

  let deleted = 0
  let batches = 0
  let hasMore = false

  for (let i = 0; i < maxBatches; i++) {
    if (i > 0 && clock() >= deadline) {
      hasMore = true
      break
    }
    const deleteStmt = env.DB.prepare(
      'DELETE FROM events WHERE rowid IN (SELECT rowid FROM events WHERE event_date < ? LIMIT ?)',
    ).bind(cutoff, batchSize)
    const clampCursorsStmt = env.DB.prepare(
      `UPDATE org_integrations
       SET cursor = coalesce((SELECT max(rowid) FROM events WHERE organization_uuid = org_integrations.organization_uuid), 0)
       WHERE cursor > (SELECT coalesce(max(rowid), 0) FROM events)`,
    )
    const [delRes] = await env.DB.batch([deleteStmt, clampCursorsStmt])
    const changes = delRes?.meta?.changes ?? 0
    batches++
    deleted += changes
    if (changes < batchSize) {
      hasMore = false
      break
    }
    if (i === maxBatches - 1) {
      hasMore = true
    }
  }

  if (deleted > 0 || hasMore) {
    log('info', 'events.pruned', { retentionDays, deleted, batches, hasMore }, env)
  }
  return { retentionDays, deleted, batches, hasMore }
}
