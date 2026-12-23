export const DEFER_FK_PRAGMA: string
export const RESET_INTEGRATION_CURSORS_SQL: string

export function sqlValue(v: unknown): string
export function insertStatement(table: string, row: Record<string, unknown>): string
export function parseJsonlRows(jsonl: string): Record<string, unknown>[]
export function tableStatements(table: string, jsonl: string): string[]
export function parseForeignKeys(migrationsDir?: string): Map<string, Set<string>>
export function parsePrimaryKeys(migrationsDir?: string): Map<string, string[]>
export function deduplicateRows<T extends Record<string, unknown>>(
  rows: T[],
  pkColumns?: string[],
): T[]
export function orderTablesByFk<T extends { name: string }>(
  tables: T[],
  fkDeps: Map<string, Set<string>>,
): T[]
export function buildStatements(
  dir: string,
  options?: {
    fkDeps?: Map<string, Set<string>>
    primaryKeys?: Map<string, string[]>
    migrationsDir?: string
  },
): string[]
export function chunk(statements: string[], maxBytes: number): string[][]
