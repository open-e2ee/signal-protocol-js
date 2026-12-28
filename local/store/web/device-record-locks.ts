/**
 * Per-user lock serialization for IndexedDB SESAME user/device record updates.
 *
 * IndexedDB transactions auto-commit across Web Crypto awaits, so reading and
 * encrypting a user record happens outside the readwrite transaction. Holding
 * a per-user lock (origin Web Lock when `storeIdentity` and `navigator.locks`
 * are present, in-process keyed lock otherwise) ensures concurrent sibling
 * device updates never clobber one another.
 */

import { createKeyedLocks, withKeyedLock } from '../../../internal/concurrency/keyed-lock';
import { originLockScope, withOriginLock } from '../../../internal/concurrency/origin-lock';


const DEFAULT_IDB_USER_LOCK_TIMEOUT_MS = 30_000;
const idbUserLocks = createKeyedLocks();

export function withIdbUserRecordLock<T>(
  store: object,
  userId: string,
  operation: () => Promise<T>
): Promise<T> {
  const scope = originLockScope(store);
  if (scope !== null) {
    return withOriginLock(`open-e2ee:idb-user:${scope}:${userId}`, operation, {
      timeoutMs: DEFAULT_IDB_USER_LOCK_TIMEOUT_MS,
    });
  }
  return withKeyedLock(idbUserLocks, store, userId, operation);
}
