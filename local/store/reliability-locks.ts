/**
 * Cross-tab origin locks with bounded timeouts and CAS metadata updates for
 * reliability ledgers (`local/store/reliability.ts`).
 */

import { createKeyedLocks, withKeyedLock } from '../../internal/concurrency/keyed-lock';
import { originLockScope, withOriginLock } from '../../internal/concurrency/origin-lock';


const DEFAULT_RELIABILITY_LOCK_TIMEOUT_MS = 30_000;
const MAX_METADATA_CAS_ATTEMPTS = 32;

let reliabilityLockTimeoutMs = DEFAULT_RELIABILITY_LOCK_TIMEOUT_MS;

const mutationTails = new WeakMap<object, Promise<void>>();
const incomingEnvelopeLocks = createKeyedLocks();

/** Override reliability Web Lock wait timeout in tests so timeout rejections run promptly. */
export function setReliabilityLockTimeoutMsForTest(timeoutMs?: number): void {
  reliabilityLockTimeoutMs = timeoutMs ?? DEFAULT_RELIABILITY_LOCK_TIMEOUT_MS;
}

/** Run `operation` under a bounded origin Web Lock. */
export function withReliabilityOriginLock<T>(
  name: string,
  operation: () => Promise<T>
): Promise<T> {
  return withOriginLock(name, operation, { timeoutMs: reliabilityLockTimeoutMs });
}

/**
 * Serialize ledger mutations for `store`.
 *
 * Uses the origin Web Lock `open-e2ee:reliability-mutation:<storeIdentity>`
 * when `navigator.locks.request` exists and the store sets `storeIdentity` so
 * concurrent browser tabs never drop day-bucket or manifest index updates.
 * Otherwise serializes in-process per store instance.
 */
export async function serializeReliabilityMutation<T>(
  store: object,
  operation: () => Promise<T>
): Promise<T> {
  const scope = originLockScope(store);
  if (scope !== null) {
    return withReliabilityOriginLock(`open-e2ee:reliability-mutation:${scope}`, operation);
  }
  const previous = mutationTails.get(store) ?? Promise.resolve();
  const current = previous.catch(() => undefined).then(operation);
  mutationTails.set(
    store,
    current.then(
      () => undefined,
      () => undefined
    )
  );
  return current;
}

/**
 * Serialize processed-envelope checks for one envelope ID across tabs (when
 * `storeIdentity` + Web Locks are present) or in-process.
 */
export function withProcessedEnvelopeOriginLock<T>(
  store: object,
  envelopeId: string,
  operation: () => Promise<T>
): Promise<T> {
  const scope = originLockScope(store);
  if (scope !== null) {
    return withReliabilityOriginLock(
      `open-e2ee:processed-envelope:${scope}:${envelopeId}`,
      operation
    );
  }
  return withKeyedLock(incomingEnvelopeLocks, store, envelopeId, operation);
}

export interface CasMetadataStore {
  getMetadata(key: string): Promise<string | null>;
  setMetadata(key: string, value: string): Promise<void>;
  deleteMetadata(key: string): Promise<void>;
  compareAndSetMetadata?(
    key: string,
    expectedValue: string | null,
    nextValue: string | null
  ): Promise<boolean>;
}

/**
 * Update a JSON-encoded metadata value using `compareAndSetMetadata` when the
 * store provides it (defending against concurrent non-Web-Lock writers), and
 * falling back to `getMetadata`/`setMetadata` on buffered or minimal stores.
 */
export async function casUpdateMetadataJson<T>(
  store: CasMetadataStore,
  key: string,
  fallback: T,
  update: (current: T) => { readonly value: T | null; readonly changed: boolean }
): Promise<void> {
  const cas = store.compareAndSetMetadata?.bind(store);
  if (!cas) {
    const raw = await store.getMetadata(key);
    const current = raw === null ? fallback : (JSON.parse(raw) as T);
    const { value, changed } = update(current);
    if (!changed) return;
    if (value === null) {
      await store.deleteMetadata(key);
    } else {
      await store.setMetadata(key, JSON.stringify(value));
    }
    return;
  }

  for (let attempt = 0; attempt < MAX_METADATA_CAS_ATTEMPTS; attempt += 1) {
    const raw = await store.getMetadata(key);
    const current = raw === null ? fallback : (JSON.parse(raw) as T);
    const { value, changed } = update(current);
    if (!changed) return;
    const encoded = value === null ? null : JSON.stringify(value);
    if (await cas(key, raw, encoded)) return;
  }
  throw new Error(
    `RELIABILITY_STORE_CONFLICT: Failed to update ${key} after ${MAX_METADATA_CAS_ATTEMPTS} concurrent attempts`
  );
}
