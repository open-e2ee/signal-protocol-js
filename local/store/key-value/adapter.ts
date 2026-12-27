import { isQuotaExceededError } from '../quota-error';
import { assertSupportedKvFormatVersion, casUpdateJsonArray, casUpdateKeyValue } from './atomic-updates';
/**
 * Key-Value Storage Adapter (Bare Workflow)
 *
 * Storage adapter for React Native applications without Expo.
 * Uses:
 * - a caller-provided persistent key-value backend
 * - a caller-provided secret vault that holds the 32-byte value key
 * - the SDK secure random seam, which reads the global crypto.getRandomValues.
 *   The app installs react-native-get-random-values 2.x or
 *   react-native-quick-crypto and loads it before the first SDK call.
 * - Signal Protocol crypto module for AES-256-GCM encryption. It uses Web Crypto
 *   when `crypto.subtle` exists and the bundled Noble AES otherwise.
 *
 * Security Considerations:
 * - All sensitive data encrypted with AES-256-GCM (128-bit auth tag)
 * - The value key lives only in the secret vault, never in the key-value backend
 * - Data without its key is an error (`LOCAL_STORE_KEY_LOST`), never a silent reset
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

import { utf8Decode } from '../../../internal/platform';
import type { SenderKeyReceiveCommit } from '../../../types';
import * as SignalProtocolCrypto from '../../../internal/crypto';
import { MAX_UNACKNOWLEDGED_SESSION_AGE_MS } from '../../../types/protocol-config';
import type {
  SignalProtocolLocalStore,
  MessageRecord,
  NewSendLogPayload,
  SendLogDevice,
  SendLogEntry,
  SendLogRecipient,
  SendLogResendJob,
  SendLogResendJobState,
  UserRecord,
  DeviceRecord,
  SkippedSenderMessageKey,
  SessionTrustCommit,
  SenderKeyHandoffDevice,
  SenderKeyHandoffRecord,
  SenderKeyRecordWriteOptions,
  SetDeviceRecordOptions,
} from '../../../types';
import type {
  MetadataKeyQuery,
  ReceiveWorkMetadataWrite,
  ReceiveWorkQuery,
  ReceiveWorkRecord,
  ReceiveWorkUsage,
} from '../../../types/api';
import { assertCurrentSessionRecord, type SessionRecord } from '../../../types/session';
import type {
  IdentityKeyPair,
  EcSignedPreKey,
  EcOneTimePreKey,
  KyberPreKey,
  KemOneTimePreKey,
} from '../../../keys';
import type { CompositeIdentityV1, ContactIdentityRecord, IdentityType } from '../../../keys/types';
import {
  acceptContactIdentityRotation as acceptRotation,
  createUnverifiedContactIdentityRecord,
  evaluateContactIdentityCandidate,
  unverifyContactIdentityRecord,
  validateContactIdentityRecord,
  verifyContactIdentityRecord,
} from '../../../keys/identity';
import type { SessionState } from '../../../types';
import { ProtocolAddress } from '../../../types/address';
import { IdentityKeyChange, StorageQuotaExceededError, TrustDirection } from '../../../types';
import type { LocalStoreProtection, SignalProtocolLocalSecretVault } from '../../../types/api';
import { secretVaultCustody } from '../../vault/custody';
import { requireSecretVault } from '../../vault/require';
import { asBase64, type Base64 } from '../../../types/utils';
import type { SenderKeyState } from '../../../internal/protocol/sender-keys/manager';
import type { KeyValueOperation, KeyValueStorage } from './storage';
import { withDeviceRecordLocks } from '../../../internal/session/record-locks';
import { writeAfterWipes } from '../../../internal/session/wipe-epoch';
import { isExpiredRemovedDevice } from '../../../internal/sesame/types';
import { withSession } from '../device-record';
import { decodeUserRecord, encodeUserRecord } from './device-record';
import { deleteDataThenReplaceValueKey, openValueKey } from './value-key';
import { KeyValueSendLog } from './send-log';
import { KeyValueSenderKeyHandoffs } from './sender-key-handoff';
import { deserializeSessionRecord, serializeSessionRecord } from '../session-codec';
import { sweepLegacyReceivedContent } from '../receive-work';
import { selectMetadataKeys } from '../metadata-keys';
import { KeyValueReceiveWork } from './receive-work';
import { resolveSignalProtocolLogger, type Logger } from '../../../logger';
import {
  createKyberPreKeyState,
  createKyberPreKeyInstanceId,
  getCurrentKyberPreKey,
  getRetainedKyberPreKey,
  recordKyberPreKeyUse,
  recordKyberPreKeyUseById,
  type RetainedKyberPreKey,
  retainKyberPreKey,
  type StoredKyberPreKeyState,
} from '../kyber-prekey-lifecycle';

/**
 * Storage keys for the injected key-value backend
 */
export {};
const STORAGE_KEYS = {
  IDENTITY_KEY_PREFIX: '@signal:identity:keyPair:',
  REGISTRATION_ID_PREFIX: '@signal:metadata:registrationId:',
  METADATA_PREFIX: '@signal:metadata:value:',
  // Set after every clear metadata value is encrypted.
  METADATA_CIPHER_MARKER: '@signal:metadata-cipher-version',
  CONTACT_PREFIX: '@signal:contacts:',
  CONTACT_V1_PREFIX: '@signal:contacts:v1:',
  PREKEY_PREFIX: '@signal:prekeys:',
  SESSION_PREFIX: '@signal:sessions:',
  SESAME_USER_PREFIX: '@signal:sesame:user:',
  SENDER_KEY_RECORD_PREFIX: '@signal:sender-key-record:',
  // Maps an opaque `senderKeyId` to the record that holds it. A received group
  // message names its sender key by that id and nothing else. This backend is
  // a flat key-value store with no secondary indexes, so the reverse lookup
  // has to be a stored pointer. The pointer value is a record key, not key
  // material. The ids in it already travel unencrypted on the wire.
  //
  // The pointer is scoped by sender, not by id alone. A sender chooses its own
  // id and announces it in a distribution message. Two senders can therefore
  // name the same one, by accident or deliberately, after reading a shared
  // group's distribution. A single global slot per id would let the second
  // writer silently take over the first's pointer. Every subsequent message
  // from the first sender would then fail to resolve.
  // See `getSenderKeyIdPointerKey`.
  SENDER_KEY_ID_INDEX_PREFIX: '@signal:sender-key-id:',
  SKIPPED_SENDER_KEY_PREFIX: '@signal:skipped-sender-key:',
  MESSAGE_RECORD_PREFIX: '@signal:message-record:',
  SECURITY_EVENTS: '@signal:security-events',
} as const;

/**
 * The version tag of an encrypted metadata value. The record cipher's base64
 * output follows it. A value without the tag is a clear value that an older
 * SDK wrote.
 */
const METADATA_CIPHER_TAG = 'sealed:v1:';

/** The marker value. The marker is the last write of the migration. */
const METADATA_CIPHER_VERSION = '1';

/**
 * The number of times a read decodes one session row whose value a writer
 * changes while the read deletes an obsolete record there.
 */
const OBSOLETE_SESSION_ROW_READS = 3;

/**
 * Escape a value so it cannot contain the `:` that joins composite keys.
 *
 * Composite keys in this backend are `:`-joined strings. The components are
 * identifiers the adapter does not get to choose. They are group IDs, sender
 * key IDs read straight off the wire, and user IDs handed over by the host
 * application's identify hook.
 *
 * None of them are validated, and a tenant-scoped `tenant:alice` is an
 * ordinary thing for a host to produce. So "components contain no `:`" is an
 * assumption rather than a fact, and the encoding has to make it one.
 *
 * `%` is escaped first so the escape character itself round-trips: without it
 * a literal `%3A` in an identifier would unescape into a separator. Values
 * containing neither character escape to themselves, so an existing
 * deployment whose IDs are already well behaved keeps the keys it has.
 */
function escapeKeyComponent(value: string): string {
  return value.replace(/%/g, '%25').replace(/:/g, '%3A');
}

/** Inverse of {@link escapeKeyComponent}. It unescapes in the opposite order. */
function unescapeKeyComponent(value: string): string {
  return value.replace(/%3A/g, ':').replace(/%25/g, '%');
}

/**
 * A write the injected backend rejects for want of space fails with an error
 * named `QuotaExceededError`. Checked by name rather than instanceof, as in
 * the web adapter. The backend is application-supplied, so no error class is
 * shared with it, and the name is the documented signal.
 */

function mapQuotaFailure(operation: string, error: unknown): unknown {
  if (!isQuotaExceededError(error)) return error;
  // The failure is Error-shaped by the name check above, but not always
  // instanceof Error: a backend may surface a platform exception object.
  return new StorageQuotaExceededError(operation, error as Error);
}

/**
 * Rebinds every method of the store so a QuotaExceededError from the
 * injected backend crosses the adapter boundary as the typed
 * StorageQuotaExceededError. Quota exhaustion can surface from any setItem
 * or atomicWrite the backend runs. The mapping therefore lives at this one
 * seam, instead of inside each of the adapter's write paths. A method added
 * later is covered without a wrapper of its own. The backend contract
 * commits nothing from a rejected write, so the typed error always means
 * the write did not persist.
 *
 * Wrapping runs inside the private constructor, and `create` and `reset` are
 * the only construction paths, so every caller-visible instance is wrapped
 * before any method can run.
 */
function mapQuotaFailuresAtBoundary(store: KeyValueSignalProtocolStore): void {
  const methods = new Map<string, (this: unknown, ...args: unknown[]) => unknown>();
  for (
    let prototype: object | null = Object.getPrototypeOf(store) as object | null;
    prototype !== null && prototype !== Object.prototype;
    prototype = Object.getPrototypeOf(prototype) as object | null
  ) {
    for (const name of Object.getOwnPropertyNames(prototype)) {
      // First found wins: the walk goes most-derived first.
      if (name === 'constructor' || methods.has(name)) continue;
      const descriptor = Object.getOwnPropertyDescriptor(prototype, name);
      if (typeof descriptor?.value !== 'function') continue;
      methods.set(name, descriptor.value as (this: unknown, ...args: unknown[]) => unknown);
    }
  }
  for (const [name, method] of methods) {
    (store as unknown as Record<string, unknown>)[name] = function mapped(
      this: unknown,
      ...args: unknown[]
    ): unknown {
      let result: unknown;
      try {
        result = method.apply(this, args);
      } catch (error) {
        throw mapQuotaFailure(name, error);
      }
      // Duck-typed rather than instanceof Promise so a cross-realm
      // promise or plain thenable from an override maps too.
      if (
        result !== null &&
        typeof result === 'object' &&
        typeof (result as { then?: unknown }).then === 'function'
      ) {
        return Promise.resolve(result).catch((error: unknown) => {
          throw mapQuotaFailure(name, error);
        });
      }
      return result;
    };
  }
}

/**
 * Session storage record
 */
interface StoredSessionRecord {
  userId: string;
  deviceId: number;
  data: string; // Base64 encrypted SessionRecord
  updatedAt: number;
}

/**
 * Security event record
 */
interface SecurityEvent {
  type: string;
  userId: string;
  deviceId?: number;
  oldKey?: string;
  newKey?: string;
  detectedAt: number;
}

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

/**
 * Key-value storage adapter implementation
 *
 * Provides secure storage for Signal Protocol keys using an injected
 * application-supplied key-value backend, an injected secret vault, and the SDK
 * secure random seam.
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
 *
 * // Get identity key
 * const keyPair = await storage.getIdentityKey();
 * ```
 */
export class KeyValueSignalProtocolStore implements SignalProtocolLocalStore {
  /** Each value is encrypted with the value key, which the vault holds. */
  readonly protection: LocalStoreProtection;
  private databaseKey: Uint8Array | null = null;
  private initialized = false;
  private readonly storageBackend: KeyValueStorage;
  private readonly vault: SignalProtocolLocalSecretVault;
  private readonly sendLog: KeyValueSendLog;
  private readonly senderKeyHandoffs: KeyValueSenderKeyHandoffs;
  private readonly receiveWork: KeyValueReceiveWork;
  /** The logger of the open-time diagnostics: the default logger of the package. */
  private readonly logger: Required<Logger> = resolveSignalProtocolLogger();

  private constructor(options: KeyValueSignalProtocolStoreOptions, operation: string) {
    this.storageBackend = options.storage;
    this.vault = requireSecretVault(options.vault, operation);
    this.sendLog = new KeyValueSendLog(this.storageBackend, {
      encrypt: (plaintext) => this.encrypt(plaintext),
      decrypt: (encrypted) => this.decrypt(encrypted),
    });
    this.receiveWork = new KeyValueReceiveWork(this.storageBackend, {
      encrypt: (plaintext) => this.encrypt(plaintext),
      decrypt: (encrypted) => this.decrypt(encrypted),
      databaseKey: () => this.getDatabaseKey(),
    });
    this.senderKeyHandoffs = new KeyValueSenderKeyHandoffs(this.storageBackend, {
      encrypt: (plaintext) => this.encrypt(plaintext),
      decrypt: (encrypted) => this.decrypt(encrypted),
      databaseKey: () => this.getDatabaseKey(),
    });
    this.protection = Object.freeze({
      atRest: 'record-cipher',
      keyCustody: secretVaultCustody(this.vault),
    });
    mapQuotaFailuresAtBoundary(this);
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
    await store.initialize();
    return store;
  }

  /**
   * Delete every store record, then create a new value key, and return the
   * open, empty store. This is the only way to open a store whose key is lost.
   *
   * The deletion is one `atomicWrite`, so it commits all or nothing. When the
   * process stops after the deletion and before the vault write, the backend
   * holds no store data and the vault holds the old key or none. The next
   * {@link KeyValueSignalProtocolStore.create} then opens an empty store
   * and never reports a lost key.
   */
  static async reset(
    options: KeyValueSignalProtocolStoreOptions
  ): Promise<KeyValueSignalProtocolStore> {
    const store = new KeyValueSignalProtocolStore(options, 'KeyValueSignalProtocolStore.reset');
    await store.resetData();
    return store;
  }

  // ============================================================================
  // Initialization
  // ============================================================================

  /** Load the value key, or create it for an empty backend. See `openValueKey`. */
  private async initialize(): Promise<void> {
    if (this.initialized) return;
    await assertSupportedKvFormatVersion(this.storageBackend);
    this.databaseKey = await openValueKey(this.storageBackend, this.vault);
    await this.encryptClearMetadata();
    this.initialized = true;
    await sweepLegacyReceivedContent(this, this.legacyReceivedContentRows(), this.logger);
  }

  /** Delete the store data, then replace the value key. See `deleteDataThenReplaceValueKey`. */
  private async resetData(): Promise<void> {
    const previousKey = this.databaseKey;
    try {
      this.databaseKey = await deleteDataThenReplaceValueKey(this.storageBackend, this.vault);
      this.initialized = true;
    } finally {
      if (previousKey) SignalProtocolCrypto.secureZeroBytes(previousKey);
    }
  }

  /**
   * Close the store and zero the in-memory database key.
   */
  close(): void {
    if (this.databaseKey) {
      SignalProtocolCrypto.secureZeroBytes(this.databaseKey);
      this.databaseKey = null;
    }
    this.initialized = false;
  }

  /**
   * Get the database encryption key
   *
   * @returns 32-byte AES-256 key
   * @throws Error if not initialized
   */
  async getDatabaseKey(): Promise<Uint8Array> {
    this.ensureInitialized();
    return this.databaseKey!.slice();
  }

  // ============================================================================
  // Identity Key Management - Own Keys
  // ============================================================================

  async storeIdentityKey(keyPair: IdentityKeyPair, identityType?: IdentityType): Promise<void> {
    this.ensureInitialized();
    const encrypted = await this.encrypt(JSON.stringify(keyPair));
    await this.storageBackend.setItem(this.getIdentityKeyStorageKey(identityType), encrypted);
  }

  async getIdentityKey(identityType?: IdentityType): Promise<IdentityKeyPair | null> {
    this.ensureInitialized();
    const encrypted = await this.storageBackend.getItem(
      this.getIdentityKeyStorageKey(identityType)
    );
    if (!encrypted) return null;

    const decrypted = await this.decrypt(encrypted);
    return JSON.parse(decrypted);
  }

  async hasIdentityKey(identityType?: IdentityType): Promise<boolean> {
    this.ensureInitialized();
    const key = await this.storageBackend.getItem(this.getIdentityKeyStorageKey(identityType));
    return key !== null;
  }

  async getLocalRegistrationId(identityType?: IdentityType): Promise<number> {
    this.ensureInitialized();
    const id = await this.storageBackend.getItem(this.getRegistrationIdStorageKey(identityType));
    if (!id) return 0;
    return parseInt(id, 10);
  }

  async setLocalRegistrationId(id: number, identityType?: IdentityType): Promise<void> {
    this.ensureInitialized();
    await this.storageBackend.setItem(
      this.getRegistrationIdStorageKey(identityType),
      id.toString()
    );
  }

  // ============================================================================
  // Identity Verification - Contact Keys (TOFU)
  // ============================================================================

  async saveContactIdentity(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType,
    suppliedCommitment?: Uint8Array
  ): Promise<IdentityKeyChange> {
    this.ensureInitialized();
    const storageKey = this.getContactStorageKey(address, identityType);
    const existing = await this.readContactRecord(address, identityType);
    const status = evaluateContactIdentityCandidate(existing, identity, suppliedCommitment);
    if (status === 'NEW') {
      await this.writeContactRecord(
        storageKey,
        createUnverifiedContactIdentityRecord(identity, Date.now())
      );
      return IdentityKeyChange.NEW_IDENTITY;
    }
    if (status === 'MATCH') return IdentityKeyChange.UNCHANGED;
    if (status === 'ROLLBACK') return IdentityKeyChange.ROLLBACK;
    return IdentityKeyChange.CHANGED;
  }

  async getContactIdentity(
    address: ProtocolAddress,
    identityType?: IdentityType
  ): Promise<ContactIdentityRecord | null> {
    this.ensureInitialized();
    return await this.readContactRecord(address, identityType);
  }

  async acceptContactIdentityRotation(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType,
    suppliedCommitment?: Uint8Array
  ): Promise<ContactIdentityRecord> {
    return await this.acceptContactIdentityRotationAndDeleteSessions(
      address,
      identity,
      identityType,
      suppliedCommitment
    );
  }

  async acceptContactIdentityRotationAndDeleteSessions(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType,
    suppliedCommitment?: Uint8Array
  ): Promise<ContactIdentityRecord> {
    this.ensureInitialized();
    const contactKey = this.getContactStorageKey(address, identityType);
    const existingValue = await this.storageBackend.getItem(contactKey);
    if (!existingValue) throw new Error('Cannot rotate an unseen identity');
    const existing = JSON.parse(await this.decrypt(existingValue)) as ContactIdentityRecord;
    validateContactIdentityRecord(existing);
    const replacement = acceptRotation(existing, identity, Date.now(), suppliedCommitment);
    validateContactIdentityRecord(replacement);
    await this.storageBackend.atomicWrite([
      { type: 'check', key: contactKey, expectedValue: existingValue },
      { type: 'set', key: contactKey, value: await this.encrypt(JSON.stringify(replacement)) },
      {
        type: 'removeSessionsForUser',
        keyPrefix: STORAGE_KEYS.SESSION_PREFIX,
        userId: address.userId,
      },
      await this.senderKeyHandoffs.removeAccount(address.userId),
    ]);
    return replacement;
  }

  async verifyContactIdentity(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType,
    suppliedCommitment?: Uint8Array
  ): Promise<ContactIdentityRecord> {
    this.ensureInitialized();
    const contactKey = this.getContactStorageKey(address, identityType);
    const existingValue = await this.storageBackend.getItem(contactKey);
    const existing = existingValue
      ? (JSON.parse(await this.decrypt(existingValue)) as ContactIdentityRecord)
      : null;
    if (!existing) throw new Error('Cannot verify an unseen identity');
    validateContactIdentityRecord(existing);
    const verified = verifyContactIdentityRecord(
      existing,
      identity,
      Date.now(),
      suppliedCommitment
    );
    await this.storageBackend.atomicWrite([
      { type: 'check', key: contactKey, expectedValue: existingValue },
      { type: 'set', key: contactKey, value: await this.encrypt(JSON.stringify(verified)) },
    ]);
    return verified;
  }

  async unverifyContactIdentity(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType
  ): Promise<ContactIdentityRecord> {
    this.ensureInitialized();
    const contactKey = this.getContactStorageKey(address, identityType);
    const existingValue = await this.storageBackend.getItem(contactKey);
    const existing = existingValue
      ? (JSON.parse(await this.decrypt(existingValue)) as ContactIdentityRecord)
      : null;
    if (!existing) throw new Error('Cannot clear the verification of an unseen identity');
    validateContactIdentityRecord(existing);
    const unverified = unverifyContactIdentityRecord(existing, identity, Date.now());
    if (unverified === existing) return existing;
    await this.storageBackend.atomicWrite([
      { type: 'check', key: contactKey, expectedValue: existingValue },
      { type: 'set', key: contactKey, value: await this.encrypt(JSON.stringify(unverified)) },
    ]);
    return unverified;
  }

  async isTrustedIdentity(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    _direction: TrustDirection,
    identityType?: IdentityType
  ): Promise<boolean> {
    this.ensureInitialized();
    const status = evaluateContactIdentityCandidate(
      await this.readContactRecord(address, identityType),
      identity
    );
    return status === 'NEW' || status === 'MATCH';
  }

  // ============================================================================
  // PreKey Management
  // ============================================================================

  async storeEcSignedPreKey(
    signedPreKey: EcSignedPreKey,
    identityType?: IdentityType
  ): Promise<void> {
    this.ensureInitialized();
    const cipher = { decrypt: (e: string) => this.decrypt(e), encrypt: (p: string) => this.encrypt(p) };
    await casUpdateJsonArray<EcSignedPreKey>(this.storageBackend, this.getSignedPreKeyStorageKey(identityType), cipher, (all) => {
      const next = all.slice();
      const idx = next.findIndex((k) => k.keyId === signedPreKey.keyId);
      if (idx >= 0) next[idx] = signedPreKey;
      else next.push(signedPreKey);
      const cutoff = Date.now() - MAX_UNACKNOWLEDGED_SESSION_AGE_MS;
      const newest = next.reduce((a, b) => (a.keyId > b.keyId ? a : b));
      return next.filter((k) => k.keyId === newest.keyId || (k.timestamp && k.timestamp > cutoff));
    });
  }

  async getEcSignedPreKey(
    keyId?: number,
    identityType?: IdentityType
  ): Promise<EcSignedPreKey | null> {
    this.ensureInitialized();
    const allPrekeys = await this.getAllEcSignedPreKeys(identityType);
    if (allPrekeys.length === 0) return null;

    if (keyId !== undefined) {
      // Look up by specific keyId
      return allPrekeys.find((k) => k.keyId === keyId) ?? null;
    }

    // Return the most recent (highest keyId)
    return allPrekeys.reduce((latest, current) =>
      current.keyId > latest.keyId ? current : latest
    );
  }

  async getAllEcSignedPreKeys(identityType?: IdentityType): Promise<EcSignedPreKey[]> {
    this.ensureInitialized();
    const encrypted = await this.storageBackend.getItem(
      this.getSignedPreKeyStorageKey(identityType)
    );
    if (!encrypted) {
      return [];
    }
    const decrypted = await this.decrypt(encrypted);
    return JSON.parse(decrypted);
  }

  async removeEcSignedPreKey(keyId: number, identityType?: IdentityType): Promise<void> {
    this.ensureInitialized();
    const cipher = { decrypt: (e: string) => this.decrypt(e), encrypt: (p: string) => this.encrypt(p) };
    await casUpdateJsonArray<EcSignedPreKey>(this.storageBackend, this.getSignedPreKeyStorageKey(identityType), cipher, (all) =>
      all.filter((k) => k.keyId !== keyId)
    );
  }

  async storeEcOneTimePreKeys(prekeys: EcOneTimePreKey[], identityType?: IdentityType): Promise<void> {
    this.ensureInitialized();
    const cipher = { decrypt: (e: string) => this.decrypt(e), encrypt: (p: string) => this.encrypt(p) };
    await casUpdateJsonArray<EcOneTimePreKey>(this.storageBackend, this.getEcOneTimePreKeyStorageKey(identityType), cipher, (existing) => [
      ...existing,
      ...prekeys,
    ]);
  }

  async getEcOneTimePreKeys(identityType?: IdentityType): Promise<EcOneTimePreKey[]> {
    this.ensureInitialized();
    const encrypted = await this.storageBackend.getItem(this.getEcOneTimePreKeyStorageKey(identityType));
    return encrypted ? JSON.parse(await this.decrypt(encrypted)) : [];
  }

  async removeEcOneTimePreKey(preKeyId: number, identityType?: IdentityType): Promise<void> {
    this.ensureInitialized();
    const cipher = { decrypt: (e: string) => this.decrypt(e), encrypt: (p: string) => this.encrypt(p) };
    await casUpdateJsonArray<EcOneTimePreKey>(this.storageBackend, this.getEcOneTimePreKeyStorageKey(identityType), cipher, (existing) =>
      existing.filter((pk) => pk.keyId !== preKeyId)
    );
  }

  async storeKyberPreKey(kyberPreKey: KyberPreKey, identityType?: IdentityType): Promise<void> {
    this.ensureInitialized();
    const it = identityType ?? 'aci';
    const storageKey = this.getKyberPreKeyStorageKey(it);
    const stored = await this.storageBackend.getItem(storageKey);
    const state = stored
      ? (JSON.parse(await this.decrypt(stored)) as StoredKyberPreKeyState)
      : createKyberPreKeyState();
    const instanceId = await createKyberPreKeyInstanceId();
    if (!retainKyberPreKey(state, kyberPreKey, it, Date.now(), instanceId)) return;
    await this.storageBackend.atomicWrite([
      { type: 'check', key: storageKey, expectedValue: stored },
      { type: 'set', key: storageKey, value: await this.encrypt(JSON.stringify(state)) },
    ]);
  }

  async getKyberPreKey(identityType?: IdentityType): Promise<KyberPreKey | null> {
    this.ensureInitialized();
    const encrypted = await this.storageBackend.getItem(
      this.getKyberPreKeyStorageKey(identityType)
    );
    if (!encrypted) return null;

    const decrypted = await this.decrypt(encrypted);
    return getCurrentKyberPreKey(JSON.parse(decrypted) as StoredKyberPreKeyState);
  }

  async getKyberPreKeyById(
    keyId: number,
    identityType?: IdentityType
  ): Promise<RetainedKyberPreKey | null> {
    this.ensureInitialized();
    const encrypted = await this.storageBackend.getItem(
      this.getKyberPreKeyStorageKey(identityType)
    );
    if (!encrypted) return null;
    return getRetainedKyberPreKey(
      JSON.parse(await this.decrypt(encrypted)) as StoredKyberPreKeyState,
      keyId
    );
  }

  async markKyberPreKeyUsed(
    kyberPreKeyId: number,
    signedPreKeyId: number,
    baseKeyBytes: Uint8Array,
    identityType?: IdentityType
  ): Promise<void> {
    this.ensureInitialized();
    const it = identityType ?? 'aci';
    const storageKey = this.getKyberPreKeyStorageKey(it);
    const stored = await this.storageBackend.getItem(storageKey);
    const state = stored
      ? (JSON.parse(await this.decrypt(stored)) as StoredKyberPreKeyState)
      : null;
    recordKyberPreKeyUseById(state, it, { kyberPreKeyId, signedPreKeyId, baseKeyBytes });
    await this.storageBackend.atomicWrite([
      { type: 'check', key: storageKey, expectedValue: stored },
      { type: 'set', key: storageKey, value: await this.encrypt(JSON.stringify(state)) },
    ]);
  }

  // ============================================================================
  // KEM One-Time PreKey Management (Per-Session Post-Quantum Forward Secrecy)
  // ============================================================================
  // NOTE: This adapter runs over an application-supplied key-value engine.
  // Expo and bare React Native apps should prefer the SDK-owned SQLite stores.

  async storeKemOneTimePreKeys(prekeys: KemOneTimePreKey[], identityType?: IdentityType): Promise<void> {
    this.ensureInitialized();
    const cipher = { decrypt: (e: string) => this.decrypt(e), encrypt: (p: string) => this.encrypt(p) };
    await casUpdateJsonArray<KemOneTimePreKey>(this.storageBackend, this.getKemOneTimePreKeyStorageKey(identityType), cipher, (existing) => [
      ...existing,
      ...prekeys,
    ]);
  }

  async getKemOneTimePreKeys(identityType?: IdentityType): Promise<KemOneTimePreKey[]> {
    this.ensureInitialized();
    const encrypted = await this.storageBackend.getItem(this.getKemOneTimePreKeyStorageKey(identityType));
    return encrypted ? JSON.parse(await this.decrypt(encrypted)) : [];
  }

  async getKemOneTimePreKey(keyId: number, identityType?: IdentityType): Promise<KemOneTimePreKey | null> {
    const prekeys = await this.getKemOneTimePreKeys(identityType);
    return prekeys.find((prekey) => prekey.keyId === keyId) ?? null;
  }

  async removeKemOneTimePreKey(keyId: number, identityType?: IdentityType): Promise<void> {
    this.ensureInitialized();
    const cipher = { decrypt: (e: string) => this.decrypt(e), encrypt: (p: string) => this.encrypt(p) };
    await casUpdateJsonArray<KemOneTimePreKey>(this.storageBackend, this.getKemOneTimePreKeyStorageKey(identityType), cipher, (existing) =>
      existing.filter((prekey) => prekey.keyId !== keyId)
    );
  }

  async getKemOneTimePreKeyCount(identityType?: IdentityType): Promise<number> {
    const prekeys = await this.getKemOneTimePreKeys(identityType);
    return prekeys.length;
  }

  // ============================================================================
  // Session Management - Modern API
  // ============================================================================

  async storeSessionRecord(address: ProtocolAddress, record: SessionRecord): Promise<void> {
    this.ensureInitialized();
    const write = await this.sessionRecordWrite(address, record);
    await this.storageBackend.setItem(write.key, write.value);
  }

  /** The write of one session record, for a batch that commits it with other changes. */
  private async sessionRecordWrite(
    address: ProtocolAddress,
    record: SessionRecord
  ): Promise<{ type: 'set'; key: string; value: string }> {
    assertCurrentSessionRecord(record);
    const addressKey = this.serializeAddress(address);
    const storageKey = `${STORAGE_KEYS.SESSION_PREFIX}${addressKey}`;
    const encrypted = await this.encrypt(serializeSessionRecord(record));

    const storedRecord: StoredSessionRecord = {
      userId: address.userId,
      deviceId: address.deviceId,
      data: encrypted,
      updatedAt: Date.now(),
    };

    return { type: 'set', key: storageKey, value: JSON.stringify(storedRecord) };
  }

  async getSessionRecord(address: ProtocolAddress): Promise<SessionRecord | null> {
    this.ensureInitialized();
    const addressKey = this.serializeAddress(address);
    const storageKey = `${STORAGE_KEYS.SESSION_PREFIX}${addressKey}`;
    const storedJson = await this.storageBackend.getItem(storageKey);
    if (!storedJson) return null;
    return this.readSessionRow(storageKey, storedJson);
  }

  /**
   * The session record of a stored session row. A row that holds a record of
   * an obsolete format is deleted only while it holds the value that was
   * read, so a record that a writer stored after the read stays, and the row
   * is then read again.
   */
  private async readSessionRow(key: string, storedJson: string): Promise<SessionRecord | null> {
    let value: string | null = storedJson;
    for (let read = 0; value !== null && read < OBSOLETE_SESSION_ROW_READS; read++) {
      const stored = JSON.parse(value) as StoredSessionRecord;
      const decrypted = await this.decrypt(stored.data);
      try {
        return deserializeSessionRecord(decrypted);
      } catch {
        // An obsolete record. The delete below applies only to this value.
      }
      try {
        await this.storageBackend.atomicWrite([
          { type: 'check', key, expectedValue: value },
          { type: 'remove', key },
        ]);
        return null;
      } catch (error) {
        const now = await this.storageBackend.getItem(key);
        if (now === value) throw error;
        value = now;
      }
    }
    return null;
  }

  async commitSessionTrust(commit: SessionTrustCommit): Promise<void> {
    this.ensureInitialized();
    assertCurrentSessionRecord(commit.record);
    const addressKey = this.serializeAddress(commit.address);
    const contactStorageKey = this.getContactStorageKey(commit.address, commit.contactIdentityType);
    const existingContactValue = await this.storageBackend.getItem(contactStorageKey);
    const existingContact = existingContactValue
      ? (JSON.parse(await this.decrypt(existingContactValue)) as ContactIdentityRecord)
      : null;
    if (existingContact) validateContactIdentityRecord(existingContact);
    const contactStatus = evaluateContactIdentityCandidate(existingContact, commit.contactIdentity);
    if (contactStatus !== 'NEW' && contactStatus !== 'MATCH') {
      throw new Error(
        `Atomic session/trust commit rejected contact identity status ${contactStatus}`
      );
    }
    const sessionStorageKey = `${STORAGE_KEYS.SESSION_PREFIX}${addressKey}`;
    const sessionValue = JSON.stringify({
      userId: commit.address.userId,
      deviceId: commit.address.deviceId,
      data: await this.encrypt(serializeSessionRecord(commit.record)),
      updatedAt: Date.now(),
    } satisfies StoredSessionRecord);

    const ecStorageKey = this.getEcOneTimePreKeyStorageKey(commit.localIdentityType);
    const kemStorageKey = this.getKemOneTimePreKeyStorageKey(commit.localIdentityType);
    const ecPrekeyValue =
      commit.oneTimePreKeyId === undefined ? null : await this.storageBackend.getItem(ecStorageKey);
    const kemPrekeyValue =
      commit.kemOneTimePreKeyId === undefined
        ? null
        : await this.storageBackend.getItem(kemStorageKey);
    const kyberStorageKey = this.getKyberPreKeyStorageKey(commit.localIdentityType);
    const kyberStateValue = commit.kyberPreKeyUse
      ? await this.storageBackend.getItem(kyberStorageKey)
      : null;
    const ecPrekeys = ecPrekeyValue
      ? (JSON.parse(await this.decrypt(ecPrekeyValue)) as EcOneTimePreKey[])
      : [];
    const kemPrekeys = kemPrekeyValue
      ? (JSON.parse(await this.decrypt(kemPrekeyValue)) as KemOneTimePreKey[])
      : [];
    if (
      commit.oneTimePreKeyId !== undefined &&
      !ecPrekeys.some((key) => key.keyId === commit.oneTimePreKeyId)
    ) {
      throw new Error('Atomic session/trust commit cannot consume a missing EC one-time prekey');
    }
    if (
      commit.kemOneTimePreKeyId !== undefined &&
      !kemPrekeys.some((key) => key.keyId === commit.kemOneTimePreKeyId)
    ) {
      throw new Error('Atomic session/trust commit cannot consume a missing KEM one-time prekey');
    }
    let updatedKyberStateValue: string | null = null;
    if (commit.kyberPreKeyUse) {
      const state = kyberStateValue
        ? (JSON.parse(await this.decrypt(kyberStateValue)) as StoredKyberPreKeyState)
        : null;
      recordKyberPreKeyUse(state, commit.localIdentityType, commit.kyberPreKeyUse);
      updatedKyberStateValue = await this.encrypt(JSON.stringify(state));
    }
    const operations: KeyValueOperation[] = [
      { type: 'check', key: contactStorageKey, expectedValue: existingContactValue },
      { type: 'set', key: sessionStorageKey, value: sessionValue },
    ];
    if (contactStatus === 'NEW') {
      const newContact = createUnverifiedContactIdentityRecord(commit.contactIdentity, Date.now());
      operations.push({
        type: 'set',
        key: contactStorageKey,
        value: await this.encrypt(JSON.stringify(newContact)),
      });
    }
    if (commit.oneTimePreKeyId !== undefined) {
      operations.push({ type: 'check', key: ecStorageKey, expectedValue: ecPrekeyValue });
      operations.push({
        type: 'set',
        key: ecStorageKey,
        value: await this.encrypt(
          JSON.stringify(ecPrekeys.filter((key) => key.keyId !== commit.oneTimePreKeyId))
        ),
      });
    }
    if (commit.kemOneTimePreKeyId !== undefined) {
      operations.push({ type: 'check', key: kemStorageKey, expectedValue: kemPrekeyValue });
      operations.push({
        type: 'set',
        key: kemStorageKey,
        value: await this.encrypt(
          JSON.stringify(kemPrekeys.filter((key) => key.keyId !== commit.kemOneTimePreKeyId))
        ),
      });
    }
    if (commit.kyberPreKeyUse && updatedKyberStateValue) {
      operations.push({ type: 'check', key: kyberStorageKey, expectedValue: kyberStateValue });
      operations.push({ type: 'set', key: kyberStorageKey, value: updatedKyberStateValue });
    }
    if (commit.receiveWork) operations.push(await this.receiveWork.seal(commit.receiveWork));
    if (commit.senderKeyHandoffInvalidation) {
      operations.push(
        await this.senderKeyHandoffs.removeDevice(commit.senderKeyHandoffInvalidation)
      );
    }
    await this.storageBackend.atomicWrite(operations);
  }

  async deleteSessionRecord(address: ProtocolAddress): Promise<void> {
    this.ensureInitialized();
    const addressKey = this.serializeAddress(address);
    const storageKey = `${STORAGE_KEYS.SESSION_PREFIX}${addressKey}`;
    await this.storageBackend.atomicWrite([
      { type: 'remove', key: storageKey },
      await this.senderKeyHandoffs.removeDevice(address),
    ]);
  }

  async archiveCurrentSession(
    address: ProtocolAddress,
    newSession?: SessionState | null
  ): Promise<void> {
    this.ensureInitialized();

    // With SessionRecord, archiving is handled at the DeviceRecord level
    // This method updates or replaces the session state. The handoff rows of
    // the device go in the same batch.
    const operations: KeyValueOperation[] = [];
    if (newSession) {
      const record = await this.getSessionRecord(address);

      if (record) {
        // Update existing session with new state
        record.currentSession = newSession;
        if (record.metadata) {
          record.metadata.lastSentAt = Date.now();
        }
        operations.push(await this.sessionRecordWrite(address, record));
      }
    } else {
      // If no new session, just delete the old one
      operations.push({
        type: 'remove',
        key: `${STORAGE_KEYS.SESSION_PREFIX}${this.serializeAddress(address)}`,
      });
    }
    operations.push(await this.senderKeyHandoffs.removeDevice(address));
    await this.storageBackend.atomicWrite(operations);
  }

  async getSessionsForUser(userId: string): Promise<SessionRecord[]> {
    this.ensureInitialized();
    // Get all keys with session prefix
    const allKeys = await this.storageBackend.getAllKeys();
    const sessionKeys = allKeys.filter((key) => key.startsWith(STORAGE_KEYS.SESSION_PREFIX));

    const sessions: SessionRecord[] = [];
    for (const key of sessionKeys) {
      const storedJson = await this.storageBackend.getItem(key);
      if (storedJson) {
        const stored = JSON.parse(storedJson) as StoredSessionRecord;
        if (stored.userId === userId) {
          const record = await this.readSessionRow(key, storedJson);
          if (record) sessions.push(record);
        }
      }
    }

    return sessions;
  }

  async hasSession(address: ProtocolAddress): Promise<boolean> {
    this.ensureInitialized();
    const record = await this.getSessionRecord(address);
    return record !== null && record.currentSession !== null;
  }

  // ============================================================================
  // Utility
  // ============================================================================

  async getSessionCount(): Promise<number> {
    this.ensureInitialized();

    // Get all session keys
    const allKeys = await this.storageBackend.getAllKeys();
    const sessionKeys = allKeys.filter((key) => key.startsWith(STORAGE_KEYS.SESSION_PREFIX));
    return sessionKeys.length;
  }

  /** Delete every store record, then replace the value key, as {@link KeyValueSignalProtocolStore.reset} does. */
  async clearAllKeys(): Promise<void> {
    this.ensureInitialized();
    await this.resetData();
  }

  // ============================================================================
  // Metadata storage
  // ============================================================================

  async getMetadata(key: string): Promise<string | null> {
    this.ensureInitialized();
    return this.openMetadataValue(
      await this.storageBackend.getItem(this.getMetadataStorageKey(key))
    );
  }

  async setMetadata(key: string, value: string): Promise<void> {
    this.ensureInitialized();
    await this.storageBackend.setItem(
      this.getMetadataStorageKey(key),
      await this.sealMetadataValue(value)
    );
  }

  async deleteMetadata(key: string): Promise<void> {
    this.ensureInitialized();
    await this.storageBackend.removeItem(this.getMetadataStorageKey(key));
  }

  async listMetadataKeys(query: MetadataKeyQuery): Promise<string[]> {
    this.ensureInitialized();
    const prefix = this.getMetadataStorageKey('');
    const keys = (await this.storageBackend.getAllKeys())
      .filter((key) => key.startsWith(prefix))
      .map((key) => key.slice(prefix.length));
    return selectMetadataKeys(keys, query);
  }

  async compareAndSetMetadata(
    key: string,
    expected: string | null,
    value: string | null
  ): Promise<boolean> {
    this.ensureInitialized();
    const storageKey = this.getMetadataStorageKey(key);
    // Compare the decrypted value, then check the raw value that was read.
    // The cipher draws a new IV for each write, so a writer that changed the
    // value since the read fails the check, even when it wrote equal text.
    const observed = await this.storageBackend.getItem(storageKey);
    if ((await this.openMetadataValue(observed)) !== expected) return false;
    try {
      await this.storageBackend.atomicWrite([
        { type: 'check', key: storageKey, expectedValue: observed },
        value === null
          ? { type: 'remove', key: storageKey }
          : { type: 'set', key: storageKey, value: await this.sealMetadataValue(value) },
      ]);
      return true;
    } catch (error) {
      // A failed batch commits nothing. Do not report capacity failure as contention.
      if (
        error &&
        typeof error === 'object' &&
        'name' in error &&
        error.name === 'QuotaExceededError'
      )
        throw error;
      if ((await this.storageBackend.getItem(storageKey)) !== observed) return false;
      throw error;
    }
  }

  // ============================================================================
  // Receive records
  // ============================================================================

  async getReceiveWork(workId: string): Promise<ReceiveWorkRecord | null> {
    this.ensureInitialized();
    return this.receiveWork.get(workId);
  }

  async putReceiveWork(
    record: ReceiveWorkRecord,
    expectedRevision: number | null
  ): Promise<boolean> {
    this.ensureInitialized();
    return this.receiveWork.put(record, expectedRevision);
  }

  async listReceiveWork(query?: ReceiveWorkQuery): Promise<ReceiveWorkRecord[]> {
    this.ensureInitialized();
    return this.receiveWork.list(query);
  }

  async receiveWorkUsage(query?: { groupId?: string }): Promise<ReceiveWorkUsage> {
    this.ensureInitialized();
    return this.receiveWork.usage(query);
  }

  async completeReceiveWork(
    workId: string,
    expectedRevision: number,
    metadata: readonly ReceiveWorkMetadataWrite[] = []
  ): Promise<boolean> {
    this.ensureInitialized();
    const writes: KeyValueOperation[] = [];
    for (const { key, value } of metadata) {
      const storageKey = this.getMetadataStorageKey(key);
      writes.push(
        value === null
          ? { type: 'remove', key: storageKey }
          : { type: 'set', key: storageKey, value: await this.sealMetadataValue(value) }
      );
    }
    return this.receiveWork.complete(workId, expectedRevision, writes);
  }

  /**
   * The legacy received-content rows of this backend. A row
   * `received-content:<id>` is the backend key
   * `@signal:received-content:<id>`, and its value is encrypted.
   */
  private legacyReceivedContentRows(): Parameters<typeof sweepLegacyReceivedContent>[1] {
    const backendKey = (key: string) => `@signal:${key}`;
    return {
      listKeys: async (prefix) =>
        (await this.storageBackend.getAllKeys())
          .filter((key) => key.startsWith(backendKey(prefix)))
          .map((key) => key.slice(backendKey('').length)),
      read: async (key) => {
        const value = await this.storageBackend.getItem(backendKey(key));
        return value === null ? null : this.decrypt(value);
      },
      delete: (key) => this.storageBackend.removeItem(backendKey(key)),
    };
  }

  /** Encrypt one metadata value with the record cipher, behind its version tag. */
  private async sealMetadataValue(value: string): Promise<string> {
    return `${METADATA_CIPHER_TAG}${await this.encrypt(value)}`;
  }

  /** Read one stored metadata value, encrypted or clear. */
  private async openMetadataValue(stored: string | null): Promise<string | null> {
    if (stored === null || !stored.startsWith(METADATA_CIPHER_TAG)) return stored;
    return this.decrypt(stored.slice(METADATA_CIPHER_TAG.length));
  }

  /**
   * Encrypt every clear metadata value, then set the marker. The marker is
   * set last, so a crash partway leaves it unset and the next open runs the
   * migration again. A value that carries the tag is never sealed again, so
   * a corrupt encrypted value stays corrupt and its read fails in the cipher.
   * Each value is replaced only while it still holds the clear value that was
   * read, so a concurrent writer is never overwritten.
   *
   * A backend without metadata gets no marker, so opening an empty store
   * writes nothing. A full backend stops the migration without the marker.
   * The store still opens, because a reader accepts clear values, and the
   * next open continues the migration.
   */
  private async encryptClearMetadata(): Promise<void> {
    const backend = this.storageBackend;
    const marker = await backend.getItem(STORAGE_KEYS.METADATA_CIPHER_MARKER);
    if (marker === METADATA_CIPHER_VERSION) return;
    const keys = (await backend.getAllKeys()).filter((key) =>
      key.startsWith(STORAGE_KEYS.METADATA_PREFIX)
    );
    if (keys.length === 0) return;
    try {
      for (const key of keys) {
        const stored = await backend.getItem(key);
        if (stored === null || stored.startsWith(METADATA_CIPHER_TAG)) continue;
        const sealed = await this.sealMetadataValue(stored);
        try {
          await backend.atomicWrite([
            { type: 'check', key, expectedValue: stored },
            { type: 'set', key, value: sealed },
          ]);
        } catch (error) {
          if (isQuotaExceededError(error) || (await backend.getItem(key)) === stored) throw error;
        }
      }
      await backend.setItem(STORAGE_KEYS.METADATA_CIPHER_MARKER, METADATA_CIPHER_VERSION);
    } catch (error) {
      if (!isQuotaExceededError(error)) throw error;
    }
  }

  // ============================================================================
  // Private Helper Methods
  // ============================================================================

  /**
   * Throw when the adapter is not initialized
   * @throws Error if not initialized
   */
  private ensureInitialized(): void {
    if (!this.initialized || !this.databaseKey) {
      throw new Error(
        'KeyValueSignalProtocolStore was used before initialization completed. Create it with KeyValueSignalProtocolStore.create(...).'
      );
    }
  }

  /**
   * Serialize ProtocolAddress to string key
   */
  private serializeAddress(address: ProtocolAddress): string {
    return `${address.userId}.${address.deviceId}`;
  }

  private getContactStorageKey(address: ProtocolAddress, identityType?: IdentityType): string {
    return `${STORAGE_KEYS.CONTACT_V1_PREFIX}${address.userId}:${identityType ?? 'aci'}`;
  }

  private async readContactRecord(
    address: ProtocolAddress,
    identityType?: IdentityType
  ): Promise<ContactIdentityRecord | null> {
    const encrypted = await this.storageBackend.getItem(
      this.getContactStorageKey(address, identityType)
    );
    if (!encrypted) {
      // A miss here can still leave an obsolete single-publicKey row under the
      // unsuffixed key, which no read path can interpret. Delete it.
      await this.storageBackend.removeItem(`${STORAGE_KEYS.CONTACT_PREFIX}${address.userId}`);
      return null;
    }
    const record = JSON.parse(await this.decrypt(encrypted)) as ContactIdentityRecord;
    validateContactIdentityRecord(record);
    return record;
  }

  private async writeContactRecord(
    storageKey: string,
    record: ContactIdentityRecord
  ): Promise<void> {
    validateContactIdentityRecord(record);
    await this.storageBackend.setItem(storageKey, await this.encrypt(JSON.stringify(record)));
  }

  /**
   * Encrypt data using AES-256-GCM
   *
   * Uses the Signal Protocol crypto module.
   *
   * @param plaintext - Data to encrypt
   * @returns Base64-encoded: IV (12 bytes) + ciphertext + auth tag (16 bytes)
   */
  private async encrypt(plaintext: string): Promise<string> {
    if (!this.databaseKey) {
      throw new Error('Database key not available');
    }

    // Generate random IV (12 bytes for GCM)
    const iv = await SignalProtocolCrypto.generateRandomBytes(12);

    // Encode plaintext
    const data = new TextEncoder().encode(plaintext);

    // Encrypt using proper AES-256-GCM via Signal Protocol crypto module
    const encrypted = await this.aesGcmEncrypt(data, this.databaseKey, iv);

    // Combine IV + ciphertext and encode as base64
    const combined = new Uint8Array(12 + encrypted.length);
    combined.set(iv, 0);
    combined.set(encrypted, 12);

    return this.uint8ArrayToBase64(combined);
  }

  /**
   * Decrypt data using AES-256-GCM
   *
   * @param encrypted - Base64-encoded: IV (12 bytes) + ciphertext + auth tag (16 bytes)
   * @returns Decrypted plaintext
   */
  private async decrypt(encrypted: string): Promise<string> {
    if (!this.databaseKey) {
      throw new Error('Database key not available');
    }

    // Decode from base64
    const combined = this.base64ToUint8Array(encrypted);

    // Extract IV and ciphertext
    const iv = combined.slice(0, 12);
    const ciphertext = combined.slice(12);

    // Decrypt
    const plaintext = await this.aesGcmDecrypt(ciphertext, this.databaseKey, iv);

    // Decode plaintext
    return utf8Decode(plaintext);
  }

  /**
   * AES-256-GCM encryption
   *
   * Uses the Signal Protocol crypto module, which uses Web Crypto when
   * `crypto.subtle` exists and the bundled Noble AES otherwise.
   *
   * @param data - Plaintext to encrypt
   * @param key - 32-byte AES-256 key
   * @param iv - 12-byte initialization vector (already generated in encrypt())
   * @returns Ciphertext with appended 16-byte auth tag
   */
  private async aesGcmEncrypt(
    data: Uint8Array,
    key: Uint8Array,
    iv: Uint8Array
  ): Promise<Uint8Array> {
    // Use the Signal Protocol crypto module's AES-GCM implementation
    const result = await SignalProtocolCrypto.aesGcmEncryptWithIV(key, data, iv);

    // Combine ciphertext + authTag into single buffer
    const ciphertextBytes = SignalProtocolCrypto.base64ToBytes(result.ciphertext);
    const authTagBytes = SignalProtocolCrypto.base64ToBytes(result.authTag);

    const combined = new Uint8Array(ciphertextBytes.length + authTagBytes.length);
    combined.set(ciphertextBytes, 0);
    combined.set(authTagBytes, ciphertextBytes.length);

    return combined;
  }

  /**
   * AES-256-GCM decryption
   *
   * Uses the Signal Protocol crypto module, which uses Web Crypto when
   * `crypto.subtle` exists and the bundled Noble AES otherwise.
   *
   * @param ciphertext - Encrypted data with appended 16-byte auth tag
   * @param key - 32-byte AES-256 key
   * @param iv - 12-byte initialization vector
   * @returns Decrypted plaintext
   */
  private async aesGcmDecrypt(
    ciphertext: Uint8Array,
    key: Uint8Array,
    iv: Uint8Array
  ): Promise<Uint8Array> {
    // Validate minimum ciphertext length (must be at least 16 bytes for auth tag)
    const AES_GCM_TAG_BYTES = 16;
    if (ciphertext.length < AES_GCM_TAG_BYTES) {
      throw new Error(
        `Ciphertext too short: ${ciphertext.length} bytes (minimum ${AES_GCM_TAG_BYTES} for auth tag)`
      );
    }

    // Split ciphertext and auth tag (last 16 bytes)
    const ciphertextOnly = ciphertext.slice(0, -AES_GCM_TAG_BYTES);
    const authTag = ciphertext.slice(-AES_GCM_TAG_BYTES);

    // Use the Signal Protocol crypto module's AES-GCM implementation
    return await SignalProtocolCrypto.aesGcmDecrypt(
      key,
      SignalProtocolCrypto.bytesToBase64(ciphertextOnly),
      SignalProtocolCrypto.bytesToBase64(iv),
      SignalProtocolCrypto.bytesToBase64(authTag)
    );
  }

  /**
   * Log security event
   */
  private async logSecurityEvent(event: SecurityEvent): Promise<void> {
    const eventsJson = await this.storageBackend.getItem(STORAGE_KEYS.SECURITY_EVENTS);
    const events: SecurityEvent[] = eventsJson ? JSON.parse(eventsJson) : [];
    events.push(event);
    // Keep only last 100 events
    const trimmed = events.slice(-100);
    await this.storageBackend.setItem(STORAGE_KEYS.SECURITY_EVENTS, JSON.stringify(trimmed));
  }

  /**
   * Convert Uint8Array to base64
   */
  private uint8ArrayToBase64(bytes: Uint8Array): string {
    return SignalProtocolCrypto.bytesToBase64(bytes);
  }

  /**
   * Convert base64 to Uint8Array
   */
  private base64ToUint8Array(base64: string): Uint8Array {
    return SignalProtocolCrypto.base64ToBytes(asBase64(base64));
  }

  private getIdentityKeyStorageKey(identityType?: IdentityType): string {
    return `${STORAGE_KEYS.IDENTITY_KEY_PREFIX}${identityType ?? 'aci'}`;
  }

  private getRegistrationIdStorageKey(identityType?: IdentityType): string {
    return `${STORAGE_KEYS.REGISTRATION_ID_PREFIX}${identityType ?? 'aci'}`;
  }

  private getMetadataStorageKey(key: string): string {
    return `${STORAGE_KEYS.METADATA_PREFIX}${key}`;
  }

  private getSignedPreKeyStorageKey(identityType?: IdentityType): string {
    return `${STORAGE_KEYS.PREKEY_PREFIX}signed-all:${identityType ?? 'aci'}`;
  }

  private getEcOneTimePreKeyStorageKey(identityType?: IdentityType): string {
    return `${STORAGE_KEYS.PREKEY_PREFIX}one-time:${identityType ?? 'aci'}`;
  }

  private getKyberPreKeyStorageKey(identityType?: IdentityType): string {
    return `${STORAGE_KEYS.PREKEY_PREFIX}kyber:${identityType ?? 'aci'}`;
  }

  private getKemOneTimePreKeyStorageKey(identityType?: IdentityType): string {
    return `${STORAGE_KEYS.PREKEY_PREFIX}kem-one-time:${identityType ?? 'aci'}`;
  }

  private getSesameUserStorageKey(userId: string): string {
    return `${STORAGE_KEYS.SESAME_USER_PREFIX}${userId}`;
  }

  private getSenderKeyRecordStorageKey(groupId: string, userId: string, deviceId: number): string {
    return `${this.getSenderKeyRecordGroupPrefix(groupId)}${escapeKeyComponent(userId)}:${deviceId}`;
  }

  /** Prefix matching every sender key record stored for one group. */
  private getSenderKeyRecordGroupPrefix(groupId: string): string {
    return `${STORAGE_KEYS.SENDER_KEY_RECORD_PREFIX}${escapeKeyComponent(groupId)}:`;
  }

  /**
   * Prefix matching every skipped key of one sender in one group.
   *
   * Trailing `:` included: the chain index follows it, and without it the
   * prefix for device 1 would also match device 10's keys.
   */
  private getSkippedSenderKeyPrefix(
    groupId: string,
    senderId: string,
    senderDeviceId: number
  ): string {
    return `${this.getSkippedSenderKeyGroupPrefix(groupId)}${escapeKeyComponent(senderId)}:${senderDeviceId}:`;
  }

  /** Prefix matching every skipped key stored for one group. */
  private getSkippedSenderKeyGroupPrefix(groupId: string): string {
    return `${STORAGE_KEYS.SKIPPED_SENDER_KEY_PREFIX}${escapeKeyComponent(groupId)}:`;
  }

  private getSkippedSenderKeyStorageKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): string {
    return `${this.getSkippedSenderKeyPrefix(groupId, senderId, senderDeviceId)}${escapeKeyComponent(senderKeyId)}:${chainIndex}`;
  }

  private getMessageRecordStorageKey(sessionId: string, timestamp: number): string {
    return `${this.getMessageRecordSessionPrefix(sessionId)}${timestamp}`;
  }

  /** Prefix matching every retry record stored for one session. */
  private getMessageRecordSessionPrefix(sessionId: string): string {
    return `${STORAGE_KEYS.MESSAGE_RECORD_PREFIX}${escapeKeyComponent(sessionId)}:`;
  }

  // ============================================================================
  // SESAME Multi-Device Session Management
  // ============================================================================

  // A device's session lives only under its session key; see `./device-record`.
  async getUserRecord(userId: string): Promise<UserRecord | null> {
    const record = await this.getStoredUserRecord(userId);
    if (!record) return null;
    for (const [deviceId, device] of record.devices) {
      const session = await this.getSessionRecord(ProtocolAddress.create(userId, deviceId));
      record.devices.set(deviceId, withSession(userId, deviceId, device, session)!);
    }
    return record;
  }

  async setUserRecord(userId: string, record: UserRecord): Promise<void> {
    this.ensureInitialized();
    const encrypted = await this.encrypt(JSON.stringify(encodeUserRecord(record)));
    await this.storageBackend.setItem(this.getSesameUserStorageKey(userId), encrypted);
  }

  async getDeviceRecord(userId: string, deviceId: number): Promise<DeviceRecord | null> {
    const stored = (await this.getStoredUserRecord(userId))?.devices.get(deviceId) ?? null;
    const session = await this.getSessionRecord(ProtocolAddress.create(userId, deviceId));
    return withSession(userId, deviceId, stored, session);
  }

  async setDeviceRecord(
    userId: string,
    deviceId: number,
    record: DeviceRecord,
    options?: SetDeviceRecordOptions
  ): Promise<void> {
    this.ensureInitialized();
    const now = Date.now();
    const extraOperations: KeyValueOperation[] = [];
    if (record.session) {
      extraOperations.push({
        type: 'set',
        key: `${STORAGE_KEYS.SESSION_PREFIX}${this.serializeAddress(ProtocolAddress.create(userId, deviceId))}`,
        value: JSON.stringify({
          userId,
          deviceId,
          data: await this.encrypt(serializeSessionRecord(record.session)),
          updatedAt: now,
        } satisfies StoredSessionRecord),
      });
    }
    if (options?.senderKeyHandoffInvalidation) {
      extraOperations.push(await this.senderKeyHandoffs.removeDevice(options.senderKeyHandoffInvalidation));
    }
    await casUpdateKeyValue<UserRecord | null>({
      backend: this.storageBackend,
      key: this.getSesameUserStorageKey(userId),
      decrypt: (e) => this.decrypt(e),
      encrypt: (p) => this.encrypt(p),
      parse: (d) => (d === null ? null : decodeUserRecord(JSON.parse(d))),
      apply: (existing) => {
        const next: UserRecord = existing ?? { userId, devices: new Map(), createdAt: now, updatedAt: now };
        next.devices.set(deviceId, record);
        next.updatedAt = now;
        return { next, extraOperations };
      },
      serialize: (v) => JSON.stringify(encodeUserRecord(v)),
    });
  }

  async deleteDeviceRecord(userId: string, deviceId: number): Promise<void> {
    this.ensureInitialized();
    const removeHandoffs = await this.senderKeyHandoffs.removeDevice({ userId, deviceId });
    const sessionKey = `${STORAGE_KEYS.SESSION_PREFIX}${this.serializeAddress(ProtocolAddress.create(userId, deviceId))}`;
    await casUpdateKeyValue<UserRecord | null>({
      backend: this.storageBackend,
      key: this.getSesameUserStorageKey(userId),
      decrypt: (e) => this.decrypt(e),
      encrypt: (p) => this.encrypt(p),
      parse: (d) => (d === null ? null : decodeUserRecord(JSON.parse(d))),
      apply: (existing) => {
        if (!existing) return { next: null, extraOperations: [removeHandoffs] };
        existing.devices.delete(deviceId);
        existing.updatedAt = Date.now();
        return {
          next: existing.devices.size === 0 ? null : existing,
          extraOperations: [{ type: 'remove', key: sessionKey }, removeHandoffs],
        };
      },
      serialize: (v) => JSON.stringify(encodeUserRecord(v)),
    });
  }

  private async getStoredUserRecord(userId: string): Promise<UserRecord | null> {
    this.ensureInitialized();
    const encrypted = await this.storageBackend.getItem(this.getSesameUserStorageKey(userId));
    if (!encrypted) return null;
    return decodeUserRecord(JSON.parse(await this.decrypt(encrypted)));
  }

  async deleteStaleRecords(maxLatency: number): Promise<number> {
    const now = Date.now();
    let deletedCount = 0;

    // The scan takes no lock. Each device is decided again under the locks of
    // its records, so a write that lands after the scan is kept. The delete
    // writes back the user record, so the read through the write runs after
    // each wipe in progress, and writes back nothing that a wipe deleted.
    for (const userId of await this.getAllUserIds()) {
      const userRecord = await this.getUserRecord(userId);
      if (!userRecord) continue;

      for (const [deviceId, deviceRecord] of userRecord.devices) {
        if (!isStaleDeviceRecord(deviceRecord, now, maxLatency)) continue;
        const deleted = await withDeviceRecordLocks(this, userId, deviceId, () =>
          writeAfterWipes(this, async () => {
            const current = await this.getDeviceRecord(userId, deviceId);
            if (!current || !isStaleDeviceRecord(current, now, maxLatency)) return false;
            await this.deleteDeviceRecord(userId, deviceId);
            return true;
          })
        );
        if (deleted) deletedCount++;
      }
    }

    return deletedCount;
  }

  async cleanupExpiredSessions(maxRecv: number): Promise<number> {
    const now = Date.now();
    let deletedCount = 0;

    // The scan takes no lock. Each session is decided again under the locks
    // of its device, so a session that is written after the scan is kept.
    // The read through the write runs after each wipe in progress, so it
    // writes back nothing that a wipe deleted.
    for (const userId of await this.getAllUserIds()) {
      const userRecord = await this.getUserRecord(userId);
      if (!userRecord) continue;

      for (const [deviceId, deviceRecord] of userRecord.devices) {
        if (!deviceRecord.session) continue;
        deletedCount += await withDeviceRecordLocks(this, userId, deviceId, () =>
          writeAfterWipes(this, async () => {
            const current = await this.getDeviceRecord(userId, deviceId);
            if (!current) return 0;
            const deleted = expireDeviceSessions(current, now, maxRecv);
            if (deleted > 0) {
              current.updatedAt = Date.now();
              await this.setDeviceRecord(userId, deviceId, current);
            }
            return deleted;
          })
        );
      }
    }

    return deletedCount;
  }

  async getAllUserIds(): Promise<string[]> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    return allKeys
      .filter((key) => key.startsWith(STORAGE_KEYS.SESAME_USER_PREFIX))
      .map((key) => key.slice(STORAGE_KEYS.SESAME_USER_PREFIX.length));
  }

  async getSesameDeviceIds(userId: string): Promise<number[]> {
    const userRecord = await this.getStoredUserRecord(userId);
    return userRecord ? Array.from(userRecord.devices.keys()) : [];
  }

  async getDeviceSession(userId: string, deviceId: number): Promise<SessionRecord | null> {
    const deviceRecord = await this.getDeviceRecord(userId, deviceId);
    return deviceRecord?.session ?? null;
  }

  async setDeviceSession(userId: string, deviceId: number, session: SessionRecord): Promise<void> {
    const deviceRecord = await this.getDeviceRecord(userId, deviceId);
    if (deviceRecord) {
      deviceRecord.session = session;
      await this.setDeviceRecord(userId, deviceId, deviceRecord);
    }
  }

  // ============================================================================
  // Sender Keys Management (Group Messaging)
  // ============================================================================

  async storeSenderKey(
    groupId: string,
    userId: string,
    deviceId: number,
    state: SenderKeyState
  ): Promise<void> {
    await this.storeSenderKeyRecord(groupId, userId, deviceId, [state]);
  }

  async getSenderKey(
    groupId: string,
    userId: string,
    deviceId: number
  ): Promise<SenderKeyState | null> {
    const record = await this.getSenderKeyRecord(groupId, userId, deviceId);
    return record?.[0] ?? null;
  }

  async deleteSenderKey(
    groupId: string,
    userId: string,
    deviceId: number,
    options?: SenderKeyRecordWriteOptions
  ): Promise<void> {
    this.ensureInitialized();
    const operations: KeyValueOperation[] = [
      ...(await this.senderKeyIdPointerRemovals(groupId, userId, deviceId)),
      { type: 'remove', key: this.getSenderKeyRecordStorageKey(groupId, userId, deviceId) },
    ];
    if (options?.deleteSenderKeyHandoffs) {
      operations.push(await this.senderKeyHandoffs.removeGroup(groupId));
    }
    await this.storageBackend.atomicWrite(operations);
  }

  /**
   * Build the storage key for a `senderKeyId` pointer.
   *
   * Scoped by sender, so one sender's id can never displace another's. That
   * scoping is only worth anything if the join is injective, and a
   * `senderKeyId` is the component least entitled to trust. It is whatever
   * bytes the sender put in the frame's distribution field, validated
   * nowhere, so it is escaped rather than reasoned about. With every
   * component escaped, no choice of id can synthesize another sender's
   * `:<deviceId>:<userId>` tail.
   */
  private getSenderKeyIdPointerKey(senderKeyId: string, userId: string, deviceId: number): string {
    return `${STORAGE_KEYS.SENDER_KEY_ID_INDEX_PREFIX}${escapeKeyComponent(senderKeyId)}:${deviceId}:${escapeKeyComponent(userId)}`;
  }

  /**
   * Drop the `senderKeyId` pointers a record owns, before the record goes.
   *
   * Ordered that way deliberately. A pointer that outlives its record is
   * self-healing, because `resolveGroupForSenderKeyId` confirms and deletes
   * it. A record that outlives its pointers is simply unreachable by id.
   */
  /** The removals of the `senderKeyId` pointers of one stored record. */
  private async senderKeyIdPointerRemovals(
    groupId: string,
    userId: string,
    deviceId: number
  ): Promise<KeyValueOperation[]> {
    const record = await this.getSenderKeyRecord(groupId, userId, deviceId);
    if (!record) return [];

    return record
      .map((state) => state.senderKeyId)
      .filter(Boolean)
      .map((senderKeyId) => ({
        type: 'remove' as const,
        key: this.getSenderKeyIdPointerKey(senderKeyId, userId, deviceId),
      }));
  }

  async resolveGroupForSenderKeyId(
    senderKeyId: string,
    userId: string,
    deviceId: number
  ): Promise<string | null> {
    this.ensureInitialized();
    if (!senderKeyId) return null;

    const recordKey = await this.storageBackend.getItem(
      this.getSenderKeyIdPointerKey(senderKeyId, userId, deviceId)
    );
    if (!recordKey) return null;

    // The pointer is a cache over the records, so it is confirmed against the
    // record rather than trusted. The sender check is an invariant assertion
    // now that the pointer key is itself sender-scoped. A mismatch would mean
    // the two disagree, so resolve to nothing rather than reaching into
    // another sender's record. It is deliberately not deleted. The key
    // belongs to this sender, and a wrong value is a bug to notice, not a
    // stale entry to sweep.
    const parsed = this.parseSenderKeyRecordStorageKey(recordKey);
    if (!parsed || parsed.userId !== userId || parsed.deviceId !== deviceId) {
      return null;
    }

    const record = await this.getSenderKeyRecord(parsed.groupId, userId, deviceId);
    if (!record?.some((state) => state.senderKeyId === senderKeyId)) {
      await this.storageBackend.removeItem(
        this.getSenderKeyIdPointerKey(senderKeyId, userId, deviceId)
      );
      return null;
    }

    return parsed.groupId;
  }

  /**
   * Split a record storage key back into its parts.
   *
   * The components were escaped on the way in, so the body holds exactly three
   * `:`-separated fields and the split is unambiguous. Anything else is a key
   * this adapter did not write.
   */
  private parseSenderKeyRecordStorageKey(
    recordKey: string
  ): { groupId: string; userId: string; deviceId: number } | null {
    if (!recordKey.startsWith(STORAGE_KEYS.SENDER_KEY_RECORD_PREFIX)) return null;
    const body = recordKey.slice(STORAGE_KEYS.SENDER_KEY_RECORD_PREFIX.length);

    const parts = body.split(':');
    if (parts.length !== 3) return null;
    const [groupId, userId, device] = parts as [string, string, string];
    if (!groupId || !userId || !device) return null;

    const deviceId = Number(device);
    if (!Number.isInteger(deviceId)) return null;

    return {
      groupId: unescapeKeyComponent(groupId),
      userId: unescapeKeyComponent(userId),
      deviceId,
    };
  }

  async getAllSenderKeysForGroup(groupId: string): Promise<SenderKeyState[]> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const senderKeys = allKeys.filter((key) =>
      key.startsWith(this.getSenderKeyRecordGroupPrefix(groupId))
    );

    const states: SenderKeyState[] = [];
    for (const key of senderKeys) {
      const encrypted = await this.storageBackend.getItem(key);
      if (!encrypted) continue;
      const decrypted = await this.decrypt(encrypted);
      const record = JSON.parse(decrypted) as SenderKeyState[];
      if (record[0]) {
        states.push(record[0]);
      }
    }

    return states;
  }

  async deleteAllSenderKeysForGroup(groupId: string): Promise<number> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const senderKeys = allKeys.filter((key) =>
      key.startsWith(this.getSenderKeyRecordGroupPrefix(groupId))
    );

    const operations: KeyValueOperation[] = [];
    for (const recordKey of senderKeys) {
      const parsed = this.parseSenderKeyRecordStorageKey(recordKey);
      if (parsed) {
        operations.push(
          ...(await this.senderKeyIdPointerRemovals(parsed.groupId, parsed.userId, parsed.deviceId))
        );
      }
    }

    const skippedKeys = allKeys.filter((key) =>
      key.startsWith(this.getSkippedSenderKeyGroupPrefix(groupId))
    );
    for (const key of [...senderKeys, ...skippedKeys]) operations.push({ type: 'remove', key });
    operations.push(await this.senderKeyHandoffs.removeGroup(groupId));
    await this.storageBackend.atomicWrite(operations);
    return senderKeys.length;
  }

  async storeSenderKeyRecord(
    groupId: string,
    userId: string,
    deviceId: number,
    states: SenderKeyState[],
    receive?: SenderKeyReceiveCommit,
    options?: SenderKeyRecordWriteOptions
  ): Promise<void> {
    this.ensureInitialized();
    if (states.length === 0) {
      return;
    }

    const recordKey = this.getSenderKeyRecordStorageKey(groupId, userId, deviceId);

    // Rotation drops the oldest state out of the record. Its pointer has to go
    // with it. Otherwise a replayed message naming a discarded key still
    // resolves to a group, and fails one layer deeper than it should.
    const superseded = await this.getSenderKeyRecord(groupId, userId, deviceId);
    const retained = new Set(states.map((state) => state.senderKeyId));
    const operations: Array<Parameters<typeof this.storageBackend.atomicWrite>[0][number]> = [];
    if (superseded) {
      operations.push(
        ...superseded
          .map((state) => state.senderKeyId)
          .filter((senderKeyId) => senderKeyId && !retained.has(senderKeyId))
          .map((senderKeyId) => ({
            type: 'remove' as const,
            key: this.getSenderKeyIdPointerKey(senderKeyId, userId, deviceId),
          }))
      );
    }

    operations.push({
      type: 'set',
      key: recordKey,
      value: await this.encrypt(JSON.stringify(states)),
    });

    for (const senderKeyId of retained) {
      if (!senderKeyId) continue;
      operations.push({
        type: 'set',
        key: this.getSenderKeyIdPointerKey(senderKeyId, userId, deviceId),
        value: recordKey,
      });
    }
    if (receive) {
      if (receive.skippedKeys) {
        for (const skipped of receive.skippedKeys.keys) {
          operations.push(
            {
              type: 'pruneSkippedSenderKeys',
              keyPrefix: this.getSkippedSenderKeyPrefix(groupId, userId, deviceId),
              maxCount: Math.max(0, receive.skippedKeys.maxSkippedKeys - 1),
            },
            {
              type: 'set',
              key: this.getSkippedSenderKeyStorageKey(
                groupId,
                userId,
                deviceId,
                skipped.senderKeyId,
                skipped.chainIndex
              ),
              value: await this.encrypt(JSON.stringify(skipped.messageKey)),
            }
          );
        }
      }
      if (receive.work) operations.push(await this.receiveWork.seal(receive.work));
      if (receive.consumedSkippedKey !== undefined)
        operations.push({
          type: 'remove',
          key: this.getSkippedSenderKeyStorageKey(
            groupId,
            userId,
            deviceId,
            receive.consumedSkippedKey.senderKeyId,
            receive.consumedSkippedKey.chainIndex
          ),
        });
    }
    if (options?.deleteSenderKeyHandoffs) {
      operations.push(await this.senderKeyHandoffs.removeGroup(groupId));
    }
    await this.storageBackend.atomicWrite(operations);
  }

  // ============================================================================
  // Sender-Key Handoff Ledger
  // ============================================================================

  async recordSenderKeyHandoff(record: SenderKeyHandoffRecord): Promise<void> {
    this.ensureInitialized();
    await this.senderKeyHandoffs.record(record);
  }

  async listSenderKeyHandoffs(
    groupId: string,
    generation: number
  ): Promise<SenderKeyHandoffRecord[]> {
    this.ensureInitialized();
    return this.senderKeyHandoffs.list(groupId, generation);
  }

  async invalidateSenderKeyHandoff(
    groupId: string,
    device: SenderKeyHandoffDevice
  ): Promise<boolean> {
    this.ensureInitialized();
    return this.senderKeyHandoffs.deleteDeviceInGroup(groupId, device);
  }

  async invalidateAccountSenderKeyHandoffs(userId: string): Promise<boolean> {
    this.ensureInitialized();
    return this.senderKeyHandoffs.deleteAccount(userId);
  }

  async listSenderKeyHandoffGroupIds(): Promise<string[]> {
    this.ensureInitialized();
    return this.senderKeyHandoffs.groupIds();
  }

  async retainSenderKeyHandoffs(groupId: string, senderKeyId: string | null): Promise<number> {
    this.ensureInitialized();
    return this.senderKeyHandoffs.retain(groupId, senderKeyId);
  }

  async getSenderKeyRecord(
    groupId: string,
    userId: string,
    deviceId: number
  ): Promise<SenderKeyState[] | null> {
    this.ensureInitialized();
    const encrypted = await this.storageBackend.getItem(
      this.getSenderKeyRecordStorageKey(groupId, userId, deviceId)
    );
    if (!encrypted) {
      return null;
    }

    const decrypted = await this.decrypt(encrypted);
    return JSON.parse(decrypted);
  }

  // ============================================================================
  // Skipped Sender Keys
  // ============================================================================

  async storeSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number,
    messageKey: SkippedSenderMessageKey
  ): Promise<void> {
    this.ensureInitialized();
    await this.storageBackend.setItem(
      this.getSkippedSenderKeyStorageKey(
        groupId,
        senderId,
        senderDeviceId,
        senderKeyId,
        chainIndex
      ),
      await this.encrypt(JSON.stringify(messageKey))
    );
  }

  async getSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<SkippedSenderMessageKey | null> {
    this.ensureInitialized();
    const encrypted = await this.storageBackend.getItem(
      this.getSkippedSenderKeyStorageKey(groupId, senderId, senderDeviceId, senderKeyId, chainIndex)
    );
    if (!encrypted) {
      return null;
    }

    const decrypted = await this.decrypt(encrypted);
    return JSON.parse(decrypted);
  }

  async deleteSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<void> {
    this.ensureInitialized();
    await this.storageBackend.removeItem(
      this.getSkippedSenderKeyStorageKey(groupId, senderId, senderDeviceId, senderKeyId, chainIndex)
    );
  }

  async countSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number
  ): Promise<number> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    return allKeys.filter((key) =>
      key.startsWith(this.getSkippedSenderKeyPrefix(groupId, senderId, senderDeviceId))
    ).length;
  }

  async deleteOldestSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    count: number
  ): Promise<number> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const prefix = this.getSkippedSenderKeyPrefix(groupId, senderId, senderDeviceId);
    const matches = allKeys
      .filter((key) => key.startsWith(prefix))
      .map((key) => ({ key, chainIndex: parseInt(key.split(':').pop() ?? '0', 10) }))
      .sort((a, b) => a.chainIndex - b.chainIndex)
      .slice(0, count);

    await this.storageBackend.removeMany(matches.map(({ key }) => key));
    return matches.length;
  }

  // ============================================================================
  // Send Log (resendable group content)
  // The send log concept lives in ./send-log.ts. This store implements the
  // whole local store interface, so it keeps these delegates.
  // ============================================================================

  async storeSendLogEntry(
    payload: NewSendLogPayload,
    recipients: readonly SendLogDevice[]
  ): Promise<void> {
    this.ensureInitialized();
    return this.sendLog.storeSendLogEntry(payload, recipients);
  }

  async appendSendLogRecipients(
    clientMessageId: string,
    recipients: readonly SendLogDevice[]
  ): Promise<void> {
    this.ensureInitialized();
    return this.sendLog.appendSendLogRecipients(clientMessageId, recipients);
  }

  async markSendLogComplete(clientMessageId: string): Promise<void> {
    this.ensureInitialized();
    return this.sendLog.markSendLogComplete(clientMessageId);
  }

  async getSendLogEntry(
    clientMessageId: string,
    recipient: SendLogDevice
  ): Promise<SendLogEntry | null> {
    this.ensureInitialized();
    return this.sendLog.getSendLogEntry(clientMessageId, recipient);
  }

  async findSendLogEntries(
    recipient: SendLogDevice,
    clientTimestamp: number
  ): Promise<SendLogEntry[]> {
    this.ensureInitialized();
    return this.sendLog.findSendLogEntries(recipient, clientTimestamp);
  }

  async getSendLogRecipients(clientMessageId: string): Promise<SendLogRecipient[]> {
    this.ensureInitialized();
    return this.sendLog.getSendLogRecipients(clientMessageId);
  }

  async deleteSendLogRecipient(
    clientMessageId: string,
    recipient: SendLogDevice
  ): Promise<boolean> {
    this.ensureInitialized();
    return this.sendLog.deleteSendLogRecipient(clientMessageId, recipient);
  }

  async deleteSendLogRecipientsByTimestamp(
    recipient: SendLogDevice,
    clientTimestamps: readonly number[]
  ): Promise<number> {
    this.ensureInitialized();
    return this.sendLog.deleteSendLogRecipientsByTimestamp(recipient, clientTimestamps);
  }

  async incrementSendLogResendCount(
    clientMessageId: string,
    recipient: SendLogDevice
  ): Promise<number | null> {
    this.ensureInitialized();
    return this.sendLog.incrementSendLogResendCount(clientMessageId, recipient);
  }

  async deleteSendLogEntry(clientMessageId: string): Promise<boolean> {
    this.ensureInitialized();
    return this.sendLog.deleteSendLogEntry(clientMessageId);
  }

  async deleteExpiredSendLog(maxAgeMs: number): Promise<number> {
    this.ensureInitialized();
    return this.sendLog.deleteExpiredSendLog(maxAgeMs);
  }

  async clearSendLog(): Promise<number> {
    this.ensureInitialized();
    return this.sendLog.clearSendLog();
  }

  async storeResendJob(job: SendLogResendJob): Promise<void> {
    this.ensureInitialized();
    return this.sendLog.storeResendJob(job);
  }

  async getResendJob(jobId: string): Promise<SendLogResendJob | null> {
    this.ensureInitialized();
    return this.sendLog.getResendJob(jobId);
  }

  async getPendingResendJobs(): Promise<SendLogResendJob[]> {
    this.ensureInitialized();
    return this.sendLog.getPendingResendJobs();
  }

  async completeResendJob(
    jobId: string,
    state: Exclude<SendLogResendJobState, 'pending'>
  ): Promise<void> {
    this.ensureInitialized();
    return this.sendLog.completeResendJob(jobId, state);
  }

  // ============================================================================
  // Message Record Storage (Not Yet Implemented)
  // Retry records are indexed by the client timestamp assigned before encryption.
  // ============================================================================

  async storeMessageRecord(record: MessageRecord): Promise<void> {
    this.ensureInitialized();
    const key = this.getMessageRecordStorageKey(record.sessionId, record.timestamp);
    const stored = await this.storageBackend.getItem(key);
    const createdAt = stored
      ? (JSON.parse(await this.decrypt(stored)) as MessageRecord).createdAt
      : Date.now();
    await this.storageBackend.setItem(
      key,
      await this.encrypt(JSON.stringify({ ...record, createdAt }))
    );
  }

  async getMessageRecord(sessionId: string, timestamp: number): Promise<MessageRecord | null> {
    this.ensureInitialized();
    const encrypted = await this.storageBackend.getItem(
      this.getMessageRecordStorageKey(sessionId, timestamp)
    );
    if (!encrypted) {
      return null;
    }

    const decrypted = await this.decrypt(encrypted);
    return JSON.parse(decrypted);
  }

  async deleteMessageRecord(sessionId: string, timestamp: number): Promise<void> {
    this.ensureInitialized();
    await this.storageBackend.removeItem(this.getMessageRecordStorageKey(sessionId, timestamp));
  }

  async deleteExpiredMessageRecords(maxAgeMs: number): Promise<number> {
    this.ensureInitialized();
    const cutoff = Date.now() - maxAgeMs;
    const allKeys = await this.storageBackend.getAllKeys();
    const messageKeys = allKeys.filter((key) => key.startsWith(STORAGE_KEYS.MESSAGE_RECORD_PREFIX));

    const toDelete: string[] = [];
    for (const key of messageKeys) {
      const encrypted = await this.storageBackend.getItem(key);
      if (!encrypted) continue;
      const decrypted = await this.decrypt(encrypted);
      const record = JSON.parse(decrypted) as MessageRecord;
      if (record.createdAt < cutoff) {
        toDelete.push(key);
      }
    }

    if (toDelete.length > 0) {
      await this.storageBackend.removeMany(toDelete);
    }
    return toDelete.length;
  }

  async clearAllMessageRecords(): Promise<number> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const messageKeys = allKeys.filter((key) => key.startsWith(STORAGE_KEYS.MESSAGE_RECORD_PREFIX));
    if (messageKeys.length > 0) {
      await this.storageBackend.removeMany(messageKeys);
    }
    return messageKeys.length;
  }

  async deleteMessageRecordsForSession(sessionId: string): Promise<number> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const messageKeys = allKeys.filter((key) =>
      key.startsWith(this.getMessageRecordSessionPrefix(sessionId))
    );
    if (messageKeys.length > 0) {
      await this.storageBackend.removeMany(messageKeys);
    }
    return messageKeys.length;
  }

  /**
   * Each write checks that the record still holds the value that `rewrite`
   * read. A record that another write replaced in between stays as that
   * write left it.
   */
  async rewriteMessageRecords(rewrite: (record: MessageRecord) => string | null): Promise<number> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const messageKeys = allKeys.filter((key) => key.startsWith(STORAGE_KEYS.MESSAGE_RECORD_PREFIX));

    let changed = 0;
    for (const key of messageKeys) {
      const encrypted = await this.storageBackend.getItem(key);
      if (!encrypted) continue;
      const record = JSON.parse(await this.decrypt(encrypted)) as MessageRecord;
      const plaintext = rewrite(record);
      if (plaintext === record.plaintext) continue;
      const write =
        plaintext === null
          ? ({ type: 'remove', key } as const)
          : ({
              type: 'set',
              key,
              value: await this.encrypt(JSON.stringify({ ...record, plaintext })),
            } as const);
      try {
        await this.storageBackend.atomicWrite([
          { type: 'check', key, expectedValue: encrypted },
          write,
        ]);
        changed++;
      } catch (error) {
        if ((await this.storageBackend.getItem(key)) === encrypted) throw error;
      }
    }
    return changed;
  }

  // ============================================================================
  // Key Recovery Methods (Bug #7 - Identifier Collision Recovery)
  // ============================================================================

  async getEcSignedPreKeyMaxId(identityType?: IdentityType): Promise<number> {
    const prekeys = await this.getAllEcSignedPreKeys(identityType);
    return prekeys.reduce((max, prekey) => Math.max(max, prekey.keyId), 0);
  }

  async getKyberPreKeyMaxId(identityType?: IdentityType): Promise<number> {
    const stored = await this.storageBackend.getItem(this.getKyberPreKeyStorageKey(identityType));
    if (!stored) return 0;
    const state = JSON.parse(await this.decrypt(stored)) as StoredKyberPreKeyState;
    return Object.keys(state.instances).reduce((max, id) => Math.max(max, Number(id)), 0);
  }

  async deleteAllPreKeys(
    identityType?: IdentityType
  ): Promise<{
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
  }> {
    this.ensureInitialized();
    const signedPreKeys = await this.getAllEcSignedPreKeys(identityType);
    const ecOneTimePreKeys = await this.getEcOneTimePreKeys(identityType);
    const kyberStateValue = await this.storageBackend.getItem(
      this.getKyberPreKeyStorageKey(identityType)
    );
    const kyberPreKeyCount = kyberStateValue
      ? Object.keys(
          (JSON.parse(await this.decrypt(kyberStateValue)) as StoredKyberPreKeyState).instances
        ).length
      : 0;
    const kemOneTimePreKeys = await this.getKemOneTimePreKeys(identityType);
    const it = identityType ?? 'aci';

    await this.storageBackend.removeMany([
      this.getSignedPreKeyStorageKey(identityType),
      this.getEcOneTimePreKeyStorageKey(identityType),
      this.getKyberPreKeyStorageKey(identityType),
      this.getKemOneTimePreKeyStorageKey(identityType),
    ]);

    const allKeys = await this.storageBackend.getAllKeys();
    const kyberUsageKeys = allKeys.filter((key) =>
      key.startsWith(`${STORAGE_KEYS.PREKEY_PREFIX}kyber-usage:${it}:`)
    );
    if (kyberUsageKeys.length > 0) {
      await this.storageBackend.removeMany(kyberUsageKeys);
    }

    return {
      ecSignedPreKeys: signedPreKeys.length,
      ecOneTimePreKeys: ecOneTimePreKeys.length,
      kyberPreKeys: kyberPreKeyCount,
      kemOneTimePreKeys: kemOneTimePreKeys.length,
    };
  }

  async clearAllSessions(): Promise<void> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const sessionKeys = allKeys.filter(
      (key) =>
        key.startsWith(STORAGE_KEYS.SESSION_PREFIX) ||
        key.startsWith(STORAGE_KEYS.SESAME_USER_PREFIX)
    );
    if (sessionKeys.length > 0) {
      await this.storageBackend.removeMany(sessionKeys);
    }
  }

  async getDetailedStats(): Promise<{
    sessions: number;
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
    users: number;
  }> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    return {
      sessions: allKeys.filter((key) => key.startsWith(STORAGE_KEYS.SESSION_PREFIX)).length,
      ecSignedPreKeys:
        (await this.getAllEcSignedPreKeys('aci')).length +
        (await this.getAllEcSignedPreKeys('pni')).length,
      ecOneTimePreKeys:
        (await this.getEcOneTimePreKeys('aci')).length +
        (await this.getEcOneTimePreKeys('pni')).length,
      kyberPreKeys:
        ((await this.getKyberPreKey('aci')) ? 1 : 0) + ((await this.getKyberPreKey('pni')) ? 1 : 0),
      kemOneTimePreKeys:
        (await this.getKemOneTimePreKeys('aci')).length +
        (await this.getKemOneTimePreKeys('pni')).length,
      users: allKeys.filter((key) => key.startsWith(STORAGE_KEYS.SESAME_USER_PREFIX)).length,
    };
  }
}

/**
 * A device record is stale when it has no current session and no archived
 * session, and it has not been updated within `maxLatency`, or when its
 * removal is older than `maxLatency`.
 */
function isStaleDeviceRecord(record: DeviceRecord, now: number, maxLatency: number): boolean {
  const hasNoSessions =
    !record.session ||
    (!record.session.currentSession && Object.keys(record.session.archivedSessions).length === 0);
  return (
    (hasNoSessions && now - record.updatedAt > maxLatency) ||
    isExpiredRemovedDevice(record, now, maxLatency)
  );
}

/**
 * Delete the sessions of `record` that are older than `maxRecv`, and return
 * how many it deleted. The age of the current session comes from the session
 * metadata when it has a creation time.
 */
function expireDeviceSessions(record: DeviceRecord, now: number, maxRecv: number): number {
  const session = record.session;
  if (!session) return 0;
  let deleted = 0;

  if (session.currentSession) {
    const createdAt = session.metadata?.createdAt ?? session.currentSession.createdAt;
    if (now - createdAt > maxRecv) {
      session.currentSession = null;
      deleted++;
    }
  }

  for (const baseKey of Object.keys(session.archivedSessions) as Base64[]) {
    const archived = session.archivedSessions[baseKey];
    if (archived && now - archived.createdAt > maxRecv) {
      delete session.archivedSessions[baseKey];
      deleted++;
    }
  }

  return deleted;
}
