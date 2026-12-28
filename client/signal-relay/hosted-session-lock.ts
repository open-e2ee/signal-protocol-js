/**
 * Per-storage locks for Signal Protocol Relay session persistence and prekey
 * publication.
 *
 * Separating the outer prekey publication lock (held across network reads and
 * `/prekeys/publish`) from the short-lived session persistence lock (held only
 * across in-memory session merge + local store write) prevents token refreshes
 * triggered inside a publication from deadlocking while guaranteeing that
 * concurrent `refreshToken()` and `acceptPublicationStatus()` calls can never
 * overwrite each other's committed fields.
 */

import { KeyedLock } from '../../internal/concurrency/keyed-lock';
import type { SignalProtocolLocalStore } from '../../types';


interface StorageLocks {
  readonly publication: KeyedLock;
  readonly sessionPersist: KeyedLock;
}

const locksByStorage = new WeakMap<SignalProtocolLocalStore, StorageLocks>();

function locksForStorage(storage: SignalProtocolLocalStore): StorageLocks {
  let entry = locksByStorage.get(storage);
  if (!entry) {
    entry = {
      publication: new KeyedLock({ maxPending: 100 }),
      sessionPersist: new KeyedLock({ maxPending: 100 }),
    };
    locksByStorage.set(storage, entry);
  }
  return entry;
}

function accountDeviceKey(accountId: string, deviceId: number): string {
  return `${accountId}:${String(deviceId)}`;
}

/** Serialize prekey publication for one `(storage, accountId, deviceId)`. */
export function withPreKeyPublicationLock<T>(
  storage: SignalProtocolLocalStore,
  accountId: string,
  deviceId: number,
  operation: () => Promise<T>
): Promise<T> {
  return locksForStorage(storage).publication.acquire(
    accountDeviceKey(accountId, deviceId),
    operation
  );
}

/** Serialize atomic session merge + persist for one `(storage, accountId, deviceId)`. */
export function withSessionPersistLock<T>(
  storage: SignalProtocolLocalStore,
  accountId: string,
  deviceId: number,
  operation: () => Promise<T>
): Promise<T> {
  return locksForStorage(storage).sessionPersist.acquire(
    accountDeviceKey(accountId, deviceId),
    operation
  );
}
