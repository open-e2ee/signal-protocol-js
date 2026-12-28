/**
 * Format-version refusal and compare-and-swap (CAS) mutation helpers for
 * `KeyValueSignalProtocolStore`.
 */

import { EncryptionError, EncryptionErrorCode } from '../../../types/errors';
import type { SignalProtocolLocalSecretVault } from '../../../types/api';
import { isQuotaExceededError } from '../quota-error';
import type { KeyValueOperation, KeyValueStorage } from './storage';


/** Key holding the KV store format version written by newer SDK releases. */
export const KV_FORMAT_VERSION_KEY = '@signal:format_version';

/**
 * OS secret-vault flag set by 15.5.0+ once every record in a KV store has been
 * rewrapped into RecordCipher v2 with key-bound AAD. Stored outside the
 * attacker-writable KV backend so deleting rows cannot downgrade authentication.
 */
export const KV_CIPHER_V2_SEALED_SECRET_NAME = 'signal_kv_cipher_v2_sealed';

/** Maximum KV store format version supported by this SDK release. */
export const MAX_SUPPORTED_KV_FORMAT_VERSION = 2;

const MAX_KV_CAS_ATTEMPTS = 32;

/**
 * Refuse to open a key-value store written by a newer SDK format version.
 * Runs before any write or migration so zero rows are modified or deleted.
 * Returns the observed format version (`1` when unset, or `1..MAX_SUPPORTED_KV_FORMAT_VERSION`).
 */
export async function assertSupportedKvFormatVersion(
  storage: KeyValueStorage
): Promise<number> {
  const raw = await storage.getItem(KV_FORMAT_VERSION_KEY);
  if (raw === null) return 1;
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
  return parsed;
}

/**
 * Read whether the OS secret vault carries the v2 cipher seal flag.
 * Never creates or clears the secret.
 */
export async function readKvVaultSealState(
  vault: SignalProtocolLocalSecretVault
): Promise<boolean> {
  let flag: Uint8Array | null;
  try {
    flag = await vault.getSecret(KV_CIPHER_V2_SEALED_SECRET_NAME);
  } catch (error) {
    throw new EncryptionError(
      'Failed to read the KV cipher seal flag from the secret vault',
      EncryptionErrorCode.KEY_STORAGE_ERROR,
      { originalError: error as Error }
    );
  }
  return flag !== null && flag.byteLength > 0;
}

/**
 * Persist the v2 cipher seal flag inside the OS secret vault once every record
 * in the KV backend has been rewrapped into RecordCipher v2 with key-bound AAD.
 */
export async function writeKvVaultSealState(
  vault: SignalProtocolLocalSecretVault
): Promise<void> {
  try {
    await vault.setSecret(KV_CIPHER_V2_SEALED_SECRET_NAME, new Uint8Array([1]));
  } catch (error) {
    throw new EncryptionError(
      'Failed to write the KV cipher seal flag to the secret vault',
      EncryptionErrorCode.KEY_STORAGE_ERROR,
      { originalError: error as Error }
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
