/**
 * The Signal Protocol local store over one SQLite executor.
 *
 * Composes `LocalStoreEngine` with `SqliteStoreDriver` over one SQLite
 * executor, preserving the SQLite v8 schema and platform subclass contract.
 */

import type { IdentityType } from '../../../keys';
import { resolveSignalProtocolLogger, type Logger } from '../../../logger';
import type { LocalStoreProtection, SessionState } from '../../../types';
import { LocalStoreEngine } from '../engine';
import { sweepLegacyReceivedContent } from '../receive-work';
import type { SqliteExecutor } from './driver';
import type { SqliteRootExecutor } from './executor';
import { SqliteKeyStorage, type SqliteKeyStorageOptions } from './key-storage';
import { SqliteStoreDriver } from './store-driver';

export interface SqliteSignalProtocolStoreOptions extends SqliteKeyStorageOptions {
  /**
   * The protection that the platform entry read when it opened the database.
   * Default: no encryption and no key.
   */
  protection?: LocalStoreProtection;
}

const UNPROTECTED: LocalStoreProtection = Object.freeze({ atRest: 'none', keyCustody: 'none' });

/**
 * @category Key Storage
 * @see {@link SignalProtocolLocalStore} for interface documentation
 */
export class SqliteSignalProtocolStore extends LocalStoreEngine {
  protected readonly storage: SqliteKeyStorage;
  protected logger: Required<Logger>;
  private readonly sqliteDriver: SqliteStoreDriver;

  constructor(db: SqliteExecutor, options: SqliteSignalProtocolStoreOptions = {}) {
    const protection = options.protection ? Object.freeze({ ...options.protection }) : UNPROTECTED;
    const logger = resolveSignalProtocolLogger(options.logger);
    const driver = new SqliteStoreDriver(db, protection, logger);
    super(driver);
    this.sqliteDriver = driver;
    this.storage = driver.storage;
    this.logger = logger;
  }

  /** The executor that every operation of this store uses. */
  protected get db(): SqliteExecutor {
    return this.storage.db;
  }

  setLogger(providedLogger?: Logger): void {
    this.logger = resolveSignalProtocolLogger(providedLogger);
    this.sqliteDriver.setLogger(this.logger);
  }

  async deleteIdentityKey(identityType?: IdentityType): Promise<void> {
    await this.storage.deleteIdentityKey(identityType);
  }

  // ============================================================================
  // Legacy Session API (Deprecated)
  // ============================================================================

  async storeSession(sessionId: string, session: SessionState): Promise<void> {
    await this.storage.storeSession(sessionId, session);
  }

  async getSession(sessionId: string): Promise<SessionState | null> {
    return this.storage.getSession(sessionId);
  }

  async deleteSession(sessionId: string): Promise<void> {
    await this.storage.deleteSession(sessionId);
  }
}

/**
 * The legacy rows of a SQLite store: metadata keys `received-content:<id>`,
 * each value the JSON of one SDK 11 received content.
 */
function sqliteLegacyReceivedContentRows(
  store: SqliteSignalProtocolStore
): Parameters<typeof sweepLegacyReceivedContent>[1] {
  return {
    async listKeys(prefix) {
      const keys: string[] = [];
      for (;;) {
        const page = await store.listMetadataKeys({ prefix, after: keys.at(-1) });
        if (page.length === 0) return keys;
        keys.push(...page);
      }
    },
    read: (key) => store.getMetadata(key),
    delete: (key) => store.deleteMetadata(key),
  };
}

/**
 * Sweep the legacy received content of a store that a platform entry opened,
 * then return the store. See `sweepLegacyReceivedContent`. The count line goes
 * through the logger of the store. A failure closes the database, so the
 * failed open holds no file.
 */
export async function sweepSqliteLegacyReceivedContent<Store extends SqliteSignalProtocolStore>(
  store: Store,
  database: SqliteRootExecutor
): Promise<Store> {
  // The logger is protected. The store routes its other diagnostics through
  // it, and setLogger can replace it, so the report reads it at the call.
  const logger = {
    warn: (message: string, data?: unknown) =>
      (store as unknown as { logger: Required<Logger> }).logger.warn(message, data),
  };
  try {
    await sweepLegacyReceivedContent(store, sqliteLegacyReceivedContentRows(store), logger);
  } catch (error) {
    await database.close().catch(() => undefined);
    throw error;
  }
  return store;
}
