/**
 * In-Memory Storage Adapter
 *
 * Storage adapter for local development.
 * Uses Map/Set for fast storage without any external dependencies.
 *
 * WARNING: All data is lost when the adapter is destroyed.
 * DO NOT use in production.
 */

import { LocalStoreEngine } from '../engine';
import { MemoryStoreDriver } from './driver';
import type { StoreFailureController, StoreFailureOptions } from './failures';

export interface InMemorySignalProtocolStoreOptions {
  failures?: StoreFailureOptions;
}

/**
 * In-memory storage adapter for local development
 *
 * Provides in-memory storage with the same interface as production adapters.
 * Useful when persistent storage is intentionally unnecessary.
 *
 * @example
 * ```typescript
 * const storage = new InMemorySignalProtocolStore();
 *
 * // Use like any other storage adapter
 * await storage.storeIdentityKey(keyPair);
 * const retrieved = await storage.getIdentityKey();
 * ```
 */
const MEMORY_DRIVER = Symbol('memoryStoreDriver');

function memoryDriverOf(store: InMemorySignalProtocolStore): MemoryStoreDriver {
  return (store as unknown as Record<typeof MEMORY_DRIVER, MemoryStoreDriver>)[MEMORY_DRIVER];
}

export class InMemorySignalProtocolStore extends LocalStoreEngine {
  readonly failures: StoreFailureController;

  // Backing collections shared with MemoryStoreDriver (keeps own-property
  // inspection in in-memory diagnostic/corruption tests accurate without
  // duplicating them under a nested enumerable driver property).
  private readonly identityKeys: MemoryStoreDriver['identityKeys'];
  private readonly sessionRecords: MemoryStoreDriver['sessionRecords'];
  private readonly sesameUserRecords: MemoryStoreDriver['sesameUserRecords'];
  private readonly senderKeys: MemoryStoreDriver['senderKeys'];
  private readonly senderKeyRecords: MemoryStoreDriver['senderKeyRecords'];
  private readonly messageRecords: MemoryStoreDriver['messageRecords'];
  private readonly sendLog: MemoryStoreDriver['sendLog'];
  private readonly senderKeyHandoffs: MemoryStoreDriver['senderKeyHandoffs'];
  private readonly _metadata: MemoryStoreDriver['metadata'];
  private readonly receiveWork: MemoryStoreDriver['receiveWork'];

  constructor(options: InMemorySignalProtocolStoreOptions = {}) {
    const driver = new MemoryStoreDriver(options.failures);
    super(driver);
    Object.defineProperty(this, MEMORY_DRIVER, { value: driver });
    this.failures = driver.failures;
    this.identityKeys = driver.identityKeys;
    this.sessionRecords = driver.sessionRecords;
    this.sesameUserRecords = driver.sesameUserRecords;
    this.senderKeys = driver.senderKeys;
    this.senderKeyRecords = driver.senderKeyRecords;
    this.messageRecords = driver.messageRecords;
    this.sendLog = driver.sendLog;
    this.senderKeyHandoffs = driver.senderKeyHandoffs;
    this._metadata = driver.metadata;
    this.receiveWork = driver.receiveWork;
    Object.defineProperty(this, 'skippedSenderKeys', {
      enumerable: true,
      get: () => driver.skippedSenderKeys,
    });
  }

  getDatabaseKey(): Promise<Uint8Array> {
    return memoryDriverOf(this).getDatabaseKey();
  }
}
