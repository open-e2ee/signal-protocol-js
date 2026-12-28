/**
 * Tracks each open SQLite executor's observed `PRAGMA user_version` so session
 * writes choose their encoding from the store's actual schema version:
 * - v7 (and earlier): legacy `uint8array` (safe 15.4.0 <-> 15.3.1 rollback)
 * - v8+: `uint8array_b64` + omitted Braid `PolyEncoder` cache (preserves
 *   upgraded 15.5.0 layout across 15.5.0 -> 15.4.0 -> 15.5.0 round-trips)
 */

import type { SqliteExecutor } from './driver';
import type { SessionRecordBinaryEncoding } from '../session-codec';

/** SQLite schema version that activates `uint8array_b64` session encoding. */
export const SQLITE_B64_SESSION_SCHEMA_VERSION = 8;

const executorSchemaVersions = new WeakMap<SqliteExecutor, number>();

export function recordSqliteSchemaVersion(db: SqliteExecutor, version: number): void {
  executorSchemaVersions.set(db, version);
}

export function getRecordedSqliteSchemaVersion(db: SqliteExecutor): number | undefined {
  return executorSchemaVersions.get(db);
}

export function copySqliteSchemaVersion(source: SqliteExecutor, target: SqliteExecutor): void {
  const version = executorSchemaVersions.get(source);
  if (version !== undefined) {
    executorSchemaVersions.set(target, version);
  }
}

export async function resolveSqliteSessionBinaryEncoding(
  db: SqliteExecutor
): Promise<SessionRecordBinaryEncoding> {
  let version = executorSchemaVersions.get(db);
  if (version === undefined) {
    const row = await db.first<{ user_version: number }>('PRAGMA user_version');
    version = row?.user_version ?? 0;
    executorSchemaVersions.set(db, version);
  }
  return version >= SQLITE_B64_SESSION_SCHEMA_VERSION ? 'uint8array_b64' : 'uint8array';
}
