import { KeyedLock } from '../../internal/concurrency/keyed-lock';
import type { SignalProtocolLocalStore } from '../../types';
import { extractGroupId } from '../../internal/groups/group-id';
import { originLockScope, withOriginLock } from '../../internal/concurrency/origin-lock';
import { acquireUntilStopped, SignalProtocolRelayWorkStopped } from '../signal-relay-wire/signal-relay-work';

const storageLocks = new WeakMap<SignalProtocolLocalStore, KeyedLock>();

/**
 * Serialize a client's Sender Key operations under the canonical group ID.
 *
 * When `navigator.locks.request` exists and the store sets `storeIdentity`,
 * the operation runs under the Web Lock
 * `open-e2ee:group-send:<store identity>:<lock key>`, so the tabs, workers,
 * and clients of one origin that share the store run one operation of a group
 * at a time. Otherwise the clients that share one store object share a
 * process-local lock, and separate store objects or processes need exclusive
 * access from the application.
 */
export class GroupSenderKeyOperations {
  private readonly lock: KeyedLock;

  constructor(
    private readonly storage: SignalProtocolLocalStore,
    private readonly userId: string,
    private readonly deviceId: number
  ) {
    let lock = storageLocks.get(storage);
    if (!lock) {
      lock = new KeyedLock();
      storageLocks.set(storage, lock);
    }
    this.lock = lock;
  }

  /**
   * Run `operation` under the lock of the group. A stop that ends the wait
   * rejects with SignalProtocolRelayWorkStopped, and the operation does not run. The
   * operation must not acquire this group's lock again.
   */
  run<T>(
    groupId: string,
    operation: (rawGroupId: string) => Promise<T>,
    stopSignal?: AbortSignal
  ): Promise<T> {
    const rawGroupId = extractGroupId(groupId);
    const key = JSON.stringify([this.userId, this.deviceId, rawGroupId]);
    const task = () => operation(rawGroupId);
    const scope = originLockScope(this.storage);
    if (scope !== null) {
      return withOriginLock(`open-e2ee:group-send:${scope}:${key}`, task, {
        signal: stopSignal,
        stopped: () => new SignalProtocolRelayWorkStopped(),
      });
    }
    return acquireUntilStopped(this.lock, key, task, stopSignal);
  }
}
