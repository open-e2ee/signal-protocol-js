/**
 * The locks that order writes of one remote device's records.
 *
 * The session lock orders every write of the session under one protocol
 * address. The user lock orders every read-modify-write of one user's SESAME
 * user record and device records. The device-list sync lock orders the
 * device-list syncs of one user. The store object keys each lock, so every
 * protocol manager, SESAME manager, and store sweep over one store shares
 * them.
 *
 * Take the device-list sync lock first, the session lock second, and the
 * user lock last. Only a device-list sync takes the device-list sync lock. An
 * operation that takes several session locks takes them in the lexical order
 * of their keys. An operation that holds a user lock must not take a session
 * lock. No lock is reentrant: an operation that takes a lock that it holds
 * waits for itself.
 * A session lock or a device-list sync lock that waits longer than its
 * timeout rejects.
 *
 * When `navigator.locks.request` exists and the store sets `storeIdentity`,
 * each lock is the Web Lock `open-e2ee:session:<store identity>:<lock key>`.
 * The tabs, workers, and threads of one origin that share the store then
 * share the lock, and a wait has no bound on the number of waiting requests.
 * Otherwise the locks are in-process locks keyed by the store object: they
 * do not order two browser tabs, two workers, or two processes that share
 * one store, and a session lock refuses a request when 1,000 wait.
 */

import { ProtocolAddress } from '../../types/address';
import type { SignalProtocolLocalStore } from '../../types/api';
import { createKeyedLocks, KeyedLock, withKeyedLock } from '../../utils/keyed-lock';
import { originLockScope, withOriginLock } from '../../utils/origin-lock';

export {};

/** The longest wait for a session lock or a device-list sync lock. */
const RECORD_LOCK_TIMEOUT_MS = 5000;
let recordLockTimeoutMs = RECORD_LOCK_TIMEOUT_MS;

/**
 * Override the record lock wait timeout in internal tests so contention matrices
 * exercise real timeout rejections without sleeping 5 seconds per case.
 */
export function setRecordLockTimeoutMsForTest(timeoutMs?: number): void {
  recordLockTimeoutMs = timeoutMs ?? RECORD_LOCK_TIMEOUT_MS;
}

/** A lock keyed by a string. Operations with one key run one at a time. */
export interface RecordLock {
  acquire<T>(key: string, operation: () => Promise<T>): Promise<T>;
}

const sessionLocks = new WeakMap<object, KeyedLock>();
const sessionRecordLocks = new WeakMap<object, RecordLock>();
const userRecordLocks = createKeyedLocks();
const deviceListSyncLocks = new WeakMap<object, KeyedLock>();

function keyedLockFor(locks: WeakMap<object, KeyedLock>, store: object): KeyedLock {
  let lock = locks.get(store);
  if (!lock) {
    lock = new KeyedLock({
      timeoutMs: recordLockTimeoutMs, // prevents deadlocks
      maxPending: 1000, // Max 1000 queued operations per key
    });
    locks.set(store, lock);
  }
  return lock;
}

/** The Web Lock name of `key` in `store`, or null for the in-process lock. */
function originLockName(store: object, key: string): string | null {
  const scope = originLockScope(store);
  return scope === null ? null : `open-e2ee:session:${scope}:${key}`;
}

/**
 * The session lock of `store`. Every caller with the same store gets one
 * lock. Each acquire chooses the Web Lock or the in-process lock again.
 */
export function sessionLockFor(store: object): RecordLock {
  let lock = sessionRecordLocks.get(store);
  if (!lock) {
    lock = {
      acquire: <T>(key: string, operation: () => Promise<T>): Promise<T> => {
        const name = originLockName(store, key);
        if (name === null) {
          return keyedLockFor(sessionLocks, store).acquire(key, operation, {
            timeoutMs: recordLockTimeoutMs,
          });
        }
        return withOriginLock(name, operation, { timeoutMs: recordLockTimeoutMs });
      },
    };
    sessionRecordLocks.set(store, lock);
  }
  return lock;
}

/** The session lock key of one protocol address. */
export function sessionLockKey(address: ProtocolAddress): string {
  return `session:${ProtocolAddress.toString(address)}`;
}

/** Run `operation` under the session lock of `address`. */
export function withSessionLock<T>(
  store: object,
  address: ProtocolAddress,
  operation: () => Promise<T>
): Promise<T> {
  return sessionLockFor(store).acquire(sessionLockKey(address), operation);
}

/**
 * Run `operation` under the session lock of each address in `addresses`. The
 * locks are taken one at a time in the lexical order of their keys, so two
 * operations over overlapping sets cannot wait for each other in a cycle.
 * The caller must hold none of these locks and no user lock.
 */
export function withSessionLocks<T>(
  store: object,
  addresses: readonly ProtocolAddress[],
  operation: () => Promise<T>
): Promise<T> {
  const lock = sessionLockFor(store);
  const keys = [...new Set(addresses.map(sessionLockKey))].sort();
  const enter = (index: number): Promise<T> =>
    index === keys.length ? operation() : lock.acquire(keys[index]!, () => enter(index + 1));
  return enter(0);
}

/**
 * Run `operation` under the session lock of each stored session of `userId`
 * and of each address in `also`, in the lexical order of their keys, and
 * then under the user lock. A first session of an address commits under the
 * user lock, so a list of the sessions under the user lock holds every
 * session that can change before the operation ends. When that list holds a
 * session that the locks do not cover, the locks are released and taken
 * again for the longer list, at most `attempts` times.
 *
 * @param lockWaitFailure - Maps the rejection of a session lock wait, a
 *   timeout or a refusal, to the error that the call rejects with. An error
 *   of `operation` or of a store read rejects unchanged.
 * @returns The result of `operation`, or null when the sessions of the user
 *   changed in each attempt.
 */
export async function withSessionLocksOfUser<T>(
  store: Pick<SignalProtocolLocalStore, 'getSessionsForUser'>,
  userId: string,
  also: readonly ProtocolAddress[],
  attempts: number,
  lockWaitFailure: (error: unknown) => unknown,
  operation: () => Promise<T>
): Promise<{ value: T } | null> {
  for (let attempt = 1; attempt <= attempts; attempt++) {
    const addresses = [...(await sessionAddressesOfUser(store, userId)), ...also];
    const locked = new Set(addresses.map(ProtocolAddress.toString));
    let entered = false;
    let result: { value: T } | null;
    try {
      result = await withSessionLocks(store, addresses, () => {
        entered = true;
        return withUserRecordLock(store, userId, async () => {
          const now = await sessionAddressesOfUser(store, userId);
          if (now.some((address) => !locked.has(ProtocolAddress.toString(address)))) return null;
          return { value: await operation() };
        });
      });
    } catch (error) {
      throw entered ? error : lockWaitFailure(error);
    }
    if (result !== null) return result;
  }
  return null;
}

/**
 * The address of each stored session of `userId`: the remote address of the
 * current state and of each archived state of the user.
 */
async function sessionAddressesOfUser(
  store: Pick<SignalProtocolLocalStore, 'getSessionsForUser'>,
  userId: string
): Promise<ProtocolAddress[]> {
  const addresses = new Map<string, ProtocolAddress>();
  for (const record of await store.getSessionsForUser(userId)) {
    const states = [record.currentSession, ...Object.values(record.archivedSessions)];
    for (const state of states) {
      const address = state?.remoteAddress;
      if (address?.userId !== userId) continue;
      addresses.set(ProtocolAddress.toString(address), address);
    }
  }
  return [...addresses.values()];
}

/**
 * Run a read-modify-write of one user's SESAME records under the user lock.
 * The operation must not write a session that it read before the lock.
 */
export function withUserRecordLock<T>(
  store: object,
  userId: string,
  operation: () => Promise<T>
): Promise<T> {
  const name = originLockName(store, `user:${userId}`);
  if (name !== null) return withOriginLock(name, operation);
  return withKeyedLock(userRecordLocks, store, userId, operation);
}

/**
 * Run a read-modify-write of one device record and its session under the
 * session lock of the device and then the user lock of its user.
 */
export function withDeviceRecordLocks<T>(
  store: object,
  userId: string,
  deviceId: number,
  operation: () => Promise<T>
): Promise<T> {
  return withSessionLock(store, { userId, deviceId }, () =>
    withUserRecordLock(store, userId, operation)
  );
}

/**
 * Run one device-list sync of `userId` under the device-list sync lock, so
 * two syncs of one user do not interleave. The operation can take the session
 * lock and the user lock. Syncs of different users run in parallel.
 */
export function withDeviceListSyncLock<T>(
  store: object,
  userId: string,
  operation: () => Promise<T>
): Promise<T> {
  const key = `device-list:${userId}`;
  const name = originLockName(store, key);
  if (name !== null) return withOriginLock(name, operation, { timeoutMs: recordLockTimeoutMs });
  return keyedLockFor(deviceListSyncLocks, store).acquire(key, operation, {
    timeoutMs: recordLockTimeoutMs,
  });
}
