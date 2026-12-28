/**
 * Aggregate local store, secret vault, and storage protection contracts.
 */

import type { IdentityType } from '../keys';
import type { MetadataKeyQuery, ReceiveWorkMetadataWrite, ReceiveWorkQuery, ReceiveWorkRecord, ReceiveWorkUsage } from './receive-work';
import type { ProtocolStore, SenderKeyHandoffStore, SenderKeyStore, SesameStore } from './protocol-store';
import type { MessageRecordStore, SendLogStore } from './send-log';

// ============================================================================
// STORAGE PROTECTION
// ============================================================================

/**
 * How a local store encrypts its data at rest.
 *
 * - `file-cipher`: the database file is encrypted, as with SQLCipher.
 * - `record-cipher`: each stored value is encrypted.
 * - `none`: the data is stored in the clear.
 */
export type LocalStoreAtRest = 'file-cipher' | 'record-cipher' | 'none';

/**
 * Where the key of a secret vault is kept.
 *
 * - `os-keychain`: the operating system keychain or keystore.
 * - `app-vault`: a vault that the application controls and declares.
 * - `same-origin`: storage that the data shares, such as the same browser
 *   origin.
 */
export type SecretVaultCustody = 'os-keychain' | 'app-vault' | 'same-origin';

/** Where the key of a local store is kept. `none` means there is no key. */
export type LocalStoreKeyCustody = SecretVaultCustody | 'none';

/** The protection of the data in a local store. */
export interface LocalStoreProtection {
  readonly atRest: LocalStoreAtRest;
  readonly keyCustody: LocalStoreKeyCustody;
}

/**
 * Signal Protocol local store interface.
 *
 * Canonical device/browser-local persistence for Signal Protocol state:
 * - identity keys and registrations
 * - sessions and sender keys
 * - SESAME multi-device state
 * - message records and local metadata
 *
 * This is the interface that local store adapters should implement.
 *
 */
export interface SignalProtocolLocalStore
  extends
    ProtocolStore,
    SesameStore,
    SenderKeyStore,
    SenderKeyHandoffStore,
    MessageRecordStore,
    SendLogStore {
  /**
   * How this store protects its data at rest, and where its key is kept.
   */
  readonly protection: LocalStoreProtection;

  /**
   * The name of the stored data, the same in every tab, worker, and thread
   * of the origin that opens that data. When it is set and
   * `navigator.locks.request` exists, the client takes its session locks and
   * group-send locks as Web Locks under this name, so those contexts do not
   * change one session or one sender key at the same time. Without it, the
   * locks order the clients of one store object in one JavaScript context
   * only. The web SQLite store and the IndexedDB store give their database
   * names.
   */
  readonly storeIdentity?: string;
  /** Get one receive record, or null. */
  getReceiveWork(workId: string): Promise<ReceiveWorkRecord | null>;
  /**
   * Write one receive record. With `expectedRevision` null, the write
   * inserts and fails when a record exists. Otherwise it replaces the record
   * with that revision. Return false without writing on a mismatch.
   */
  putReceiveWork(record: ReceiveWorkRecord, expectedRevision: number | null): Promise<boolean>;
  /**
   * List receive records in ascending `(arrivalSeq, workId)` order. The
   * order compares `workId` values by UTF-16 code unit. With `after`, a
   * record passes when its `arrivalSeq` is above the cursor `arrivalSeq`,
   * or equal to it with a `workId` above the cursor `workId`. Return at
   * most `limit` records, 100 when not set.
   */
  listReceiveWork(query?: ReceiveWorkQuery): Promise<ReceiveWorkRecord[]>;
  /**
   * Count receive records. With `groupId`, count only the records of that
   * group that wait for a group update.
   */
  receiveWorkUsage(query?: { groupId?: string }): Promise<ReceiveWorkUsage>;
  /**
   * Delete one receive record and apply the metadata writes in one atomic
   * write. Return false without writing when the stored revision is not
   * `expectedRevision`.
   */
  completeReceiveWork(
    workId: string,
    expectedRevision: number,
    metadata?: readonly ReceiveWorkMetadataWrite[]
  ): Promise<boolean>;
  /**
   * Clear all encryption keys (use with caution!).
   *
   * Use this only for:
   * - Account deletion
   * - Reset after security incident
   * - Local development
   */
  clearAllKeys(): Promise<void>;

  // ============================================================================
  // Key Recovery Methods (Bug #7 - Identifier Collision Recovery)
  // Per PQXDH §4.13: "Identifier collisions can cause MAC verification failures"
  // ============================================================================

  /**
   * Get the maximum EC signed prekey ID in storage.
   * Used to generate new keyIds that will not collide with existing ones.
   *
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   * @returns The highest EC signed prekey ID, or 0 if none exist
   */
  getEcSignedPreKeyMaxId(identityType?: IdentityType): Promise<number>;

  /**
   * Get the maximum Kyber prekey ID in storage.
   * Used to generate new keyIds that will not collide with existing ones.
   *
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   * @returns The highest Kyber prekey ID, or 0 if none exist
   */
  getKyberPreKeyMaxId(identityType?: IdentityType): Promise<number>;

  /**
   * Delete all prekeys from storage (preserves identity keys and sessions).
   * Used for recovery from identifier collision per PQXDH §4.13.
   *
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   * @returns Counts of deleted prekeys by type
   */
  deleteAllPreKeys(
    identityType?: IdentityType
  ): Promise<{
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
  }>;

  /**
   * Clear all sessions from storage.
   * Used during force key reset.
   */
  clearAllSessions(): Promise<void>;

  /**
   * Get detailed statistics about stored data.
   */
  getDetailedStats(): Promise<{
    sessions: number;
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
    users: number;
  }>;

  // ============================================================================
  // Metadata storage
  // ============================================================================

  /**
   * Get a metadata value by key.
   * Used for persisting operational timestamps (e.g., lastForcedPreKeyRotation).
   */
  getMetadata(key: string): Promise<string | null>;

  /**
   * Set a metadata value by key.
   */
  setMetadata(key: string, value: string): Promise<void>;

  /**
   * Compare and replace one metadata value in the backing store's atomic write.
   * Null means absent or deletion. Return false without writing on a mismatch.
   * Reads and comparisons must use current backing state, not an adapter cache.
   */
  compareAndSetMetadata(
    key: string,
    expected: string | null,
    value: string | null
  ): Promise<boolean>;

  /** Delete one metadata value. */
  deleteMetadata(key: string): Promise<void>;

  /**
   * List the metadata keys that start with `prefix`, in ascending UTF-16
   * code unit order. With `after`, return only keys above it. Return at most
   * `limit` keys, 100 when not set.
   *
   * This method is optional. Without it, the SDK does not replay open sends
   * by itself.
   */
  listMetadataKeys?(query: MetadataKeyQuery): Promise<string[]>;
}

/**
 * Small local secret vault used to bootstrap a local Signal Protocol store.
 *
 * This interface is intentionally narrow: it exists for secrets that must
 * remain outside the main local store, such as a database encryption key.
 * It is not a second general-purpose Signal Protocol data store.
 */
export interface SignalProtocolLocalSecretVault {
  /**
   * Where this vault keeps its secrets. A vault that does not declare it
   * counts as `same-origin`.
   */
  readonly custody?: SecretVaultCustody;

  /**
   * Read a named secret from local secure storage.
   */
  getSecret(name: string): Promise<Uint8Array | null>;

  /**
   * Persist a named secret to local secure storage.
   */
  setSecret(name: string, value: Uint8Array): Promise<void>;

  /**
   * Delete a named secret from local secure storage.
   */
  deleteSecret(name: string): Promise<void>;
}
