import { and, desc, eq, gte, lt, lte, or, type SQL, sql } from 'drizzle-orm'
import type { Context } from 'hono'
import { fromB64u, toB64u, utf8 } from '../auth/crypto'
import type { Db } from '../db'
import { runBatch, schema } from '../db'
import type { Env } from '../env'
import { ApiError } from '../errors'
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

/** Like `eventStatement`, but inserts only when `cipherUuid` carries revision `ts`. */
export function eventStatementIf(
  db: Db,
  c: Context<Env>,
  e: EventInput,
  cipherUuid: string,
  ts: number,
  actor: string | null = c.var.user?.uuid ?? null,
) {
  const meta = requestMeta(c)
  const uuid = crypto.randomUUID()
  const eventType = e.type
  const userUuid = e.userUuid ?? null
  const organizationUuid = e.organizationUuid ?? null
  const eventCipherUuid = e.cipherUuid ?? null
  const collectionUuid = e.collectionUuid ?? null
  const groupUuid = e.groupUuid ?? null
  const policyUuid = e.policyUuid ?? null
  const organizationUserUuid = e.organizationUserUuid ?? null
  const actingUserUuid = e.actingUserUuid ?? actor
  const secretUuid = e.secretUuid ?? null
  const projectUuid = e.projectUuid ?? null
  const serviceAccountUuid = e.serviceAccountUuid ?? null
  const grantedServiceAccountUuid = e.grantedServiceAccountUuid ?? null
  const sendUuid = e.sendUuid ?? null
  const systemUser = e.systemUser ?? null
  const deviceType = e.deviceType ?? meta.deviceType
  const ipAddress = meta.ipAddress
  const eventDate = e.date ?? Date.now()
  return db.insert(schema.events).select(
    db
      .select({
        uuid: sql<string>`${uuid}`.as('uuid'),
        eventType: sql<number>`${eventType}`.as('event_type'),
        userUuid: sql<string | null>`${userUuid}`.as('user_uuid'),
        organizationUuid: sql<string | null>`${organizationUuid}`.as('organization_uuid'),
        cipherUuid: sql<string | null>`${eventCipherUuid}`.as('cipher_uuid'),
        collectionUuid: sql<string | null>`${collectionUuid}`.as('collection_uuid'),
        groupUuid: sql<string | null>`${groupUuid}`.as('group_uuid'),
        policyUuid: sql<string | null>`${policyUuid}`.as('policy_uuid'),
        organizationUserUuid: sql<string | null>`${organizationUserUuid}`.as(
          'organization_user_uuid',
        ),
        actingUserUuid: sql<string | null>`${actingUserUuid}`.as('acting_user_uuid'),
        secretUuid: sql<string | null>`${secretUuid}`.as('secret_uuid'),
        projectUuid: sql<string | null>`${projectUuid}`.as('project_uuid'),
        serviceAccountUuid: sql<string | null>`${serviceAccountUuid}`.as('service_account_uuid'),
        grantedServiceAccountUuid: sql<string | null>`${grantedServiceAccountUuid}`.as(
          'granted_service_account_uuid',
        ),
        sendUuid: sql<string | null>`${sendUuid}`.as('send_uuid'),
        systemUser: sql<number | null>`${systemUser}`.as('system_user'),
        deviceType: sql<number | null>`${deviceType}`.as('device_type'),
        ipAddress: sql<string | null>`${ipAddress}`.as('ip_address'),
        eventDate: sql<number>`${eventDate}`.as('event_date'),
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
