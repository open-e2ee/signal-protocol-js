/**
 * Web Storage Adapter
 *
 * Storage adapter for web browsers using IndexedDB and Web Crypto API.
 * Composes `LocalStoreEngine` with `IndexedDbStoreDriver` over IDB v13 and
 * `RecordCipher` v2, preserving multi-tab origin locking, transactional crash
 * safety, and boundary quota-error mapping.
 *
 * @example
 * ```typescript
 * const storage = new IndexedDbSignalProtocolStore();
 * await storage.initialize();
 *
 * // Store identity key
 * await storage.storeIdentityKey(keyPair);
 * ```
 */

import type { Logger } from '../../../logger';
import type { ProtocolAddress } from '../../../types/address';
import { LocalStoreEngine } from '../engine';
import { mapQuotaFailuresAtBoundary } from '../quota-error';
import type { IdbEncryptedRecord } from '../record-cipher';
import { IndexedDbStoreDriver } from './driver';

/**
 * The log code of an open that an open connection of an older version blocks.
 * The open waits until that connection closes.
 */
export const INDEXEDDB_OPEN_BLOCKED = 'INDEXEDDB_OPEN_BLOCKED';

const WEB_DRIVER = Symbol('indexedDbStoreDriver');

function webDriverOf(store: IndexedDbSignalProtocolStore): IndexedDbStoreDriver {
  return (store as unknown as Record<typeof WEB_DRIVER, IndexedDbStoreDriver>)[WEB_DRIVER];
}

/**
 * Web storage adapter using IndexedDB and Web Crypto API
 *
 * Implements SignalProtocolLocalStore for web browsers with:
 * - IndexedDB for persistent storage
 * - Web Crypto API for AES-256-GCM encryption
 * - All sensitive data encrypted at rest
 * - TOFU (Trust On First Use) for contact verification
 */
export class IndexedDbSignalProtocolStore extends LocalStoreEngine {
  /** The database name. The tabs and workers of the origin share its locks. */
  readonly storeIdentity: string;

  constructor() {
    const driver = new IndexedDbStoreDriver();
    super(driver);
    Object.defineProperty(this, WEB_DRIVER, { value: driver });
    this.storeIdentity = driver.dbName;
    driver.bindStore(this);
    mapQuotaFailuresAtBoundary(this);
  }

  private get db(): unknown {
    return webDriverOf(this).currentDb;
  }

  private get databaseKey(): Uint8Array | null {
    return webDriverOf(this).currentDatabaseKey;
  }

  private get logger(): Required<Logger> {
    return webDriverOf(this).currentLogger;
  }

  private set logger(next: Required<Logger>) {
    webDriverOf(this).currentLogger = next;
  }

  private serializeAddress(address: ProtocolAddress): string {
    return `${address.userId}.${address.deviceId}`;
  }

  private encrypt(plaintext: string, storeName: string, key: string): Promise<IdbEncryptedRecord> {
    return webDriverOf(this).encrypt(plaintext, storeName, key);
  }

  private sealMetadataValue(value: string, storageKey: string): Promise<IdbEncryptedRecord> {
    return webDriverOf(this).sealMetadataValue(value, storageKey);
  }

  /**
   * Initialize the storage adapter.
   *
   * - Opens IndexedDB database (IDB v13)
   * - Creates object stores if needed
   * - Generates or retrieves database encryption key
   *
   * @throws Error if IndexedDB is not available
   */
  initialize(): Promise<void> {
    return webDriverOf(this).initialize();
  }

  /**
   * Close the underlying IndexedDB connection and drop the in-memory copy of
   * the database key.
   */
  close(): void {
    webDriverOf(this).close();
  }

  /**
   * Get the database encryption key.
   *
   * @returns 32-byte AES-256 key
   * @throws Error if not initialized
   */
  getDatabaseKey(): Promise<Uint8Array> {
    return webDriverOf(this).getDatabaseKey();
  }
}
