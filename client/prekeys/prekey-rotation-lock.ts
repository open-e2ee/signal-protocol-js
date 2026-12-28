/**
 * Per-storage prekey rotation lock shared by background/periodic rotation
 * (`key-rotation-core.ts`) and forced regeneration (`prekeys.ts`).
 *
 * Scoped by `(storage, userId, deviceId, identityType)` so separate stores in
 * the same process never contend while concurrent rotation paths for the same
 * device identity are serialized.
 */

import { KeyedLock } from '../../internal/concurrency/keyed-lock';
import type { IdentityType } from '../../keys/types';
import type { SignalProtocolLocalStore } from '../../types';


const locksByStorage = new WeakMap<SignalProtocolLocalStore, KeyedLock>();

function lockForStorage(storage: SignalProtocolLocalStore): KeyedLock {
  let lock = locksByStorage.get(storage);
  if (!lock) {
    lock = new KeyedLock({
      timeoutMs: 60000,
      maxPending: 10,
    });
    locksByStorage.set(storage, lock);
  }
  return lock;
}

/**
 * Serialize a prekey rotation or regeneration step for one device identity on
 * one local store.
 */
export function withPreKeyRotationLock<T>(
  storage: SignalProtocolLocalStore,
  userId: string,
  deviceId: number,
  identityType: IdentityType,
  operation: () => Promise<T>
): Promise<T> {
  const key = `${userId}:${deviceId}:rotation:${identityType}`;
  return lockForStorage(storage).acquire(key, operation);
}
