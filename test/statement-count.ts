/**
 * Count executed statements, including each member of an atomic D1 batch. Scheduled
 * work uses prepare and batch only. Count failed attempts before dispatch as well.
 */
export function countStatements(db: D1Database) {
  let used = 0
  const original = new WeakMap<D1PreparedStatement, D1PreparedStatement>()
  const wrap = (stmt: D1PreparedStatement): D1PreparedStatement => {
    const counted = new Proxy(stmt, {
      get(target, key) {
        if (key === 'bind') return (...args: unknown[]) => wrap(target.bind(...args))
        if (key === 'first' || key === 'all' || key === 'raw' || key === 'run') {
          return (...args: unknown[]) => {
            used++
            return Reflect.apply(target[key], target, args)
          }
        }
        return Reflect.get(target, key, target)
      },
    })
    original.set(counted, stmt)
    return counted
  }
  const counted = {
    prepare: (sql: string) => wrap(db.prepare(sql)),
    batch<T>(statements: D1PreparedStatement[]) {
      used += statements.length
      return db.batch<T>(statements.map((s) => original.get(s) ?? s))
    },
  } satisfies Pick<D1Database, 'prepare' | 'batch'>
  return { db: counted as D1Database, used: () => used }
}
