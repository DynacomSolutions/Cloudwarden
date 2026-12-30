import { drizzle } from 'drizzle-orm/d1'
import * as schema from './schema'

// All callers use the SQL builder. Passing the full schema would rebuild Drizzle's
// relational query metadata for every handle, including short-lived auth checks.
export const createDb = (d1: D1Database) => drizzle(d1)
export type Db = ReturnType<typeof createDb>
export { schema }

type Stmt = Parameters<Db['batch']>[0][number]

/** Runs statements atomically (D1 batch is one implicit transaction). */
export async function runBatch(db: Db, statements: Stmt[]): Promise<D1Result[]> {
  if (statements.length === 0) return []
  return (await db.batch(statements as [Stmt, ...Stmt[]])) as unknown as D1Result[]
}

/** Rows changed by a batch result (drizzle's D1 driver returns the raw D1 results). */
export const changes = (r: D1Result | undefined): number => r?.meta?.changes ?? 0
