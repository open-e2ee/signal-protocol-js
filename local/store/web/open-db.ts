/**
 * IndexedDB open helper with read-compat acceptance for `dbVersion = 13`.
 *
 * `15.4.0` opens fresh and v1..v12 databases at `dbVersion = 12` (never
 * initiating a v13 upgrade), while opening an already-upgraded v13 database
 * (written by `15.5.0+`) without downgrading so `15.5.0 -> 15.4.0 -> 15.5.0`
 * round-trips succeed losslessly. Databases newer than v13 fail closed with
 * `VersionError`.
 */

import { openDB, type DBSchema, type IDBPDatabase, type OpenDBCallbacks } from 'idb';

export const IDB_CURRENT_VERSION = 12;
export const IDB_MAX_COMPAT_VERSION = 13;

function isVersionError(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'name' in error &&
    (error as { name?: unknown }).name === 'VersionError'
  );
}

export async function openIndexedDbWithCompat<S extends DBSchema>(
  dbName: string,
  callbacks: OpenDBCallbacks<S>
): Promise<{ db: IDBPDatabase<S>; version: number }> {
  try {
    const db = await openDB<S>(dbName, IDB_CURRENT_VERSION, callbacks);
    return { db, version: db.version };
  } catch (error) {
    if (!isVersionError(error)) throw error;
    const probed = await openDB<S>(dbName, undefined, {
      blocked: callbacks.blocked,
      blocking: callbacks.blocking,
      terminated: callbacks.terminated,
    });
    if (probed.version > IDB_CURRENT_VERSION && probed.version <= IDB_MAX_COMPAT_VERSION) {
      return { db: probed, version: probed.version };
    }
    const observedVersion = probed.version;
    probed.close();
    if (observedVersion < IDB_CURRENT_VERSION) {
      const db = await openDB<S>(dbName, IDB_CURRENT_VERSION, callbacks);
      return { db, version: db.version };
    }
    throw error;
  }
}
