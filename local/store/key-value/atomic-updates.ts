/**
 * Format-version refusal and compare-and-swap (CAS) mutation helpers for
 * `KeyValueSignalProtocolStore`.
 */

import { EncryptionError, EncryptionErrorCode } from '../../../types/errors';
import { isQuotaExceededError } from '../quota-error';
import type { KeyValueOperation, KeyValueStorage } from './storage';

export {};

/** Key holding the KV store format version written by newer SDK releases. */
export const KV_FORMAT_VERSION_KEY = '@signal:format_version';

/** Maximum KV store format version supported by this SDK release. */
export const MAX_SUPPORTED_KV_FORMAT_VERSION = 1;

const MAX_KV_CAS_ATTEMPTS = 32;

/**
 * Refuse to open a key-value store written by a newer SDK format version.
 * Runs before any write or migration so zero rows are modified or deleted.
 */
export async function assertSupportedKvFormatVersion(
  storage: KeyValueStorage
): Promise<void> {
  const raw = await storage.getItem(KV_FORMAT_VERSION_KEY);
  if (raw === null) return;
  const parsed = /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new EncryptionError(
      `Key-value store has invalid ${KV_FORMAT_VERSION_KEY} value: ${JSON.stringify(raw)}`,
      EncryptionErrorCode.KEY_STORAGE_ERROR,
      { operation: 'initialize' }
    );
  }
  if (parsed > MAX_SUPPORTED_KV_FORMAT_VERSION) {
    throw new EncryptionError(
      `Key-value store formatVersion ${parsed} is newer than this SDK supports (max ${MAX_SUPPORTED_KV_FORMAT_VERSION}). Upgrade @open-e2ee/signal-protocol-sdk before opening this store.`,
      EncryptionErrorCode.KEY_STORAGE_ERROR,
      { operation: 'initialize' }
    );
  }
}

export interface KeyValueCasMutation<T> {
  readonly backend: KeyValueStorage;
  readonly key: string;
  readonly decrypt: (encrypted: string) => Promise<string>;
  readonly encrypt: (plaintext: string) => Promise<string>;
  readonly parse: (decrypted: string | null) => T;
  readonly apply: (current: T) => {
    readonly next: NonNullable<T> | null;
    readonly extraOperations?: readonly KeyValueOperation[];
  };
  readonly serialize: (next: NonNullable<T>) => string;
}

/**
 * Execute an optimistic compare-and-swap update on a single key-value entry,
 * retrying up to {@link MAX_KV_CAS_ATTEMPTS} times on concurrent modification.
 */
export async function casUpdateKeyValue<T>(
  mutation: KeyValueCasMutation<T>
): Promise<void> {
  const { backend, key, decrypt, encrypt, parse, apply, serialize } = mutation;
  for (let attempt = 0; attempt < MAX_KV_CAS_ATTEMPTS; attempt += 1) {
    const stored = await backend.getItem(key);
    const current = parse(stored === null ? null : await decrypt(stored));
    const { next, extraOperations = [] } = apply(current);
    const primaryOp: KeyValueOperation =
      next === null
        ? { type: 'remove', key }
        : { type: 'set', key, value: await encrypt(serialize(next)) };
    try {
      await backend.atomicWrite([
        { type: 'check', key, expectedValue: stored },
        ...extraOperations,
        primaryOp,
      ]);
      return;
    } catch (error) {
      if (isQuotaExceededError(error)) throw error;
      if ((await backend.getItem(key)) !== stored) {
        continue;
      }
      throw error;
    }
  }
  throw new EncryptionError(
    `Key-value store update for ${key} exceeded ${MAX_KV_CAS_ATTEMPTS} concurrent retry attempts`,
    EncryptionErrorCode.KEY_STORAGE_ERROR,
    { operation: 'casUpdateKeyValue' }
  );
}

/** Convenience CAS helper for JSON array entries (such as prekey lists). */
export function casUpdateJsonArray<T>(
  backend: KeyValueStorage,
  key: string,
  cipher: { decrypt: (encrypted: string) => Promise<string>; encrypt: (plaintext: string) => Promise<string> },
  update: (current: T[]) => T[]
): Promise<void> {
  return casUpdateKeyValue<T[]>({
    backend,
    key,
    decrypt: cipher.decrypt,
    encrypt: cipher.encrypt,
    parse: (d) => (d === null ? [] : (JSON.parse(d) as T[])),
    apply: (current) => ({ next: update(current) }),
    serialize: (next) => JSON.stringify(next),
  });
}
