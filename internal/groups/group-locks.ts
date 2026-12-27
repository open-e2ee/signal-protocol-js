/**
 * Per-group mutation coordination and structured server error classification.
 *
 * When `navigator.locks.request` exists and the group store (or its backing
 * local store) exposes `storeIdentity`, mutations for a group serialize under
 * the Web Lock `open-e2ee:group-mutation:<store identity>:<rawGroupId>`.
 * Otherwise they serialize under an in-process keyed lock owned by the store
 * (or its backing local store).
 */

import { createKeyedLocks, withKeyedLock } from '../../utils/keyed-lock';
import { originLockScope, withOriginLock } from '../../utils/origin-lock';

export {};

/** Map group-store adapters to their backing local store so sibling adapters share locks. */
const groupLockOwners = new WeakMap<object, object>();
const groupMutationLocks = createKeyedLocks();

/** Associate a group-state store adapter with its backing storage for lock sharing. */
export function registerGroupLockOwner(store: object, owner: object): void {
  groupLockOwners.set(store, owner);
}

function lockOwnerOf(store: object): object {
  return groupLockOwners.get(store) ?? store;
}

/**
 * Serialize state-mutating operations (`syncGroup`, `applyCarriedGroupChange`,
 * `submitChange`, `joinViaInviteLink`, `retryPendingSenderKeyRotation`) for
 * one group. Non-reentrant.
 */
export function withGroupMutationLock<T>(
  store: object,
  rawGroupId: string,
  operation: () => Promise<T>
): Promise<T> {
  const owner = lockOwnerOf(store);
  const scope = originLockScope(store) ?? originLockScope(owner);
  if (scope !== null) {
    return withOriginLock(`open-e2ee:group-mutation:${scope}:${rawGroupId}`, operation);
  }
  return withKeyedLock(groupMutationLocks, owner, rawGroupId, operation);
}

/**
 * Whether a server error represents an `UNAUTHORIZED` credential rejection
 * eligible for a single credential-cache refresh retry.
 *
 * Prefers structured error codes (`error.data.code` or `error.code`). Falls
 * back to an exact `UNAUTHORIZED` message prefix only when no structured code
 * is present, so unrelated errors such as `UNAUTHORIZED_CHANGE` or `FORBIDDEN`
 * never trigger credential refresh retries.
 */
export function isUnauthorizedServerError(error: unknown): boolean {
  if (error !== null && typeof error === 'object') {
    const data =
      'data' in error
        ? (error as { data?: { code?: unknown } }).data
        : undefined;
    if (data !== null && typeof data === 'object' && typeof data.code === 'string') {
      return data.code === 'UNAUTHORIZED';
    }
    if ('code' in error && typeof (error as { code?: unknown }).code === 'string') {
      return (error as { code: string }).code === 'UNAUTHORIZED';
    }
  }
  return error instanceof Error && /^UNAUTHORIZED(?::|$)/.test(error.message);
}
