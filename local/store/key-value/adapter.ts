/**
 * Key-Value Storage Adapter (Bare Workflow)
 *
 * Composes `LocalStoreEngine` with `KeyValueStoreDriver` over an
 * application-supplied transactional `KeyValueStorage` backend and an OS
 * `SignalProtocolLocalSecretVault`, preserving KV Format v2, per-key OTKs,
 * OS vault seal `signal_kv_cipher_v2_sealed`, `RecordCipher` v2, and boundary
 * quota-error mapping.
 *
 * @example
 * ```typescript
 * const storage = await KeyValueSignalProtocolStore.create({
 *   storage: yourPersistentKeyValueStorage,
 *   vault: yourPlatformSecretVault,
 * });
 *
 * // Store identity key
 * await storage.storeIdentityKey(keyPair);
 * ```
 */

import type { Logger } from '../../../logger';
import type { SignalProtocolLocalSecretVault } from '../../../types/api';
import { LocalStoreEngine } from '../engine';
import { mapQuotaFailuresAtBoundary } from '../quota-error';
import { KeyValueStoreDriver } from './driver';
import type { KeyValueStorage } from './storage';

/** The two custody media of a key-value store. */
export interface KeyValueSignalProtocolStoreOptions {
  /** The persistent key-value backend that holds the encrypted records. */
  storage: KeyValueStorage;
  /**
   * The platform secret vault that holds the 32-byte value key. It must be a
   * different medium from `storage`, so that a copy of the data is not also a
   * copy of its key.
   */
  vault: SignalProtocolLocalSecretVault;
}

const KV_DRIVER = Symbol('keyValueStoreDriver');

function kvDriverOf(store: KeyValueSignalProtocolStore): KeyValueStoreDriver {
  return (store as unknown as Record<typeof KV_DRIVER, KeyValueStoreDriver>)[KV_DRIVER];
}

/**
 * Key-value storage adapter implementation
 *
 * Provides secure storage for Signal Protocol keys using an injected
 * application-supplied key-value backend, an injected secret vault, and the SDK
 * secure random seam.
 */
export class KeyValueSignalProtocolStore extends LocalStoreEngine {
  private constructor(options: KeyValueSignalProtocolStoreOptions, operation: string) {
    const driver = new KeyValueStoreDriver(options.storage, options.vault, operation);
    super(driver);
    Object.defineProperty(this, KV_DRIVER, { value: driver });
    driver.bindStore(this);
    mapQuotaFailuresAtBoundary(this);
  }

  private get storageBackend(): KeyValueStorage {
    return kvDriverOf(this).currentStorageBackend;
  }

  private get databaseKey(): Uint8Array | null {
    return kvDriverOf(this).currentDatabaseKey;
  }

  private get logger(): Required<Logger> {
    return kvDriverOf(this).currentLogger;
  }

  private set logger(next: Required<Logger>) {
    kvDriverOf(this).currentLogger = next;
  }

  private encrypt(plaintext: string, key: string): Promise<string> {
    return kvDriverOf(this).encrypt(plaintext, key);
  }

  private sealMetadataValue(value: string, storageKey: string): Promise<string> {
    return kvDriverOf(this).sealMetadataValue(value, storageKey);
  }

  /**
   * Open the store. On first use it creates the value key in the vault.
   *
   * @throws EncryptionError with `LOCAL_STORE_KEY_LOST` when the backend
   *   holds store data and the vault holds no key. Restore the vault entry,
   *   or call {@link KeyValueSignalProtocolStore.reset}.
   * @throws EncryptionError with `KEY_STORAGE_ERROR` when the vault fails or
   *   holds a key of the wrong size.
   * @throws EncryptionError with `SECRET_VAULT_REQUIRED` when `vault` is absent.
   */
  static async create(
    options: KeyValueSignalProtocolStoreOptions
  ): Promise<KeyValueSignalProtocolStore> {
    const store = new KeyValueSignalProtocolStore(options, 'KeyValueSignalProtocolStore.create');
    await kvDriverOf(store).initialize();
    return store;
  }

  /**
   * Delete every store record, then create a new value key, and return the
   * open, empty store. This is the only way to open a store whose key is lost.
   */
  static async reset(
    options: KeyValueSignalProtocolStoreOptions
  ): Promise<KeyValueSignalProtocolStore> {
    const store = new KeyValueSignalProtocolStore(options, 'KeyValueSignalProtocolStore.reset');
    await kvDriverOf(store).resetData();
    return store;
  }

  /**
   * Close the store and zero the in-memory database key.
   */
  close(): void {
    kvDriverOf(this).close();
  }

  /**
   * Get the database encryption key.
   *
   * @returns 32-byte AES-256 key
   * @throws Error if not initialized
   */
  getDatabaseKey(): Promise<Uint8Array> {
    return kvDriverOf(this).getDatabaseKey();
  }
}
