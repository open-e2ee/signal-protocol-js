/**
 * Key-Value Storage Driver (`KeyValueStoreDriver`)
 *
 * Implements `LocalStoreDriver` over an application-supplied transactional
 * `KeyValueStorage` backend + OS `SignalProtocolLocalSecretVault`, delegating
 * 2-phase atomic batch assembly to `./atomic-batch.ts` and prekey storage to
 * `./prekeys.ts`.
 */

import * as SignalProtocolCrypto from '../../../internal/crypto';
import type { SenderKeyState } from '../../../internal/protocol/sender-keys/manager';
import type {
  ContactIdentityRecord,
  EcOneTimePreKey,
  EcSignedPreKey,
  IdentityKeyPair,
  IdentityType,
  KemOneTimePreKey,
  KyberPreKey,
} from '../../../keys';
import { validateContactIdentityRecord } from '../../../keys/identity';
import { resolveSignalProtocolLogger, type Logger } from '../../../logger';
import type {
  DeviceRecord,
  LocalStoreProtection,
  MessageRecord,
  MetadataKeyQuery,
  NewSendLogPayload,
  ReceiveWorkMetadataWrite,
  ReceiveWorkQuery,
  ReceiveWorkRecord,
  ReceiveWorkUsage,
  RetainedKyberPreKey,
  SendLogDevice,
  SendLogEntry,
  SendLogRecipient,
  SendLogResendJob,
  SendLogResendJobState,
  SenderKeyHandoffDevice,
  SenderKeyHandoffRecord,
  SenderKeyRecordWriteOptions,
  SessionRecord,
  SessionState,
  SetDeviceRecordOptions,
  SignalProtocolLocalSecretVault,
  SkippedSenderMessageKey,
  UserRecord,
} from '../../../types';
import { ProtocolAddress } from '../../../types/address';
import { assertCurrentSessionRecord } from '../../../types/session';
import { secretVaultCustody } from '../../vault/custody';
import { requireSecretVault } from '../../vault/require';
import {
  expireDeviceSessionsInRecord,
  storeSenderKeyRecordWithDriver,
  type AtomicCheck,
  type AtomicOp,
  type LocalStoreDriver,
  type LocalStoreEngine,
  type PreparedAtomicBatch,
  type VersionedContactIdentity,
} from '../engine';
import { selectMetadataKeys } from '../metadata-keys';
import { sweepLegacyReceivedContent } from '../receive-work';
import {
  clearRecordCipherForKey,
  decryptKvMetadata,
  decryptKvRecord,
  encryptKvMetadataV2,
  encryptKvRecordV2,
  encryptV1RecordBase64,
} from '../record-cipher';
import { deserializeSessionRecord, serializeSessionRecord } from '../session-codec';
import { prepareKvAtomicBatch } from './atomic-batch';
import {
  assertSupportedKvFormatVersion,
  casUpdateKeyValue,
  readKvVaultSealState,
  writeKvVaultSealState,
} from './atomic-updates';
import { decodeUserRecord, encodeUserRecord } from './device-record';
import {
  getContactStorageKey,
  getIdentityKeyStorageKey,
  getMessageRecordSessionPrefix,
  getMessageRecordStorageKey,
  getMetadataStorageKey,
  getRegistrationIdStorageKey,
  getSenderKeyIdPointerKey,
  getSenderKeyRecordGroupPrefix,
  getSenderKeyRecordStorageKey,
  getSesameUserStorageKey,
  getSkippedSenderKeyGroupPrefix,
  getSkippedSenderKeyPrefix,
  getSkippedSenderKeyStorageKey,
  METADATA_CIPHER_TAG,
  OBSOLETE_SESSION_ROW_READS,
  parseSenderKeyRecordStorageKey,
  serializeAddress,
  STORAGE_KEYS,
  type StoredSessionRecord,
} from './keys';
import { ensureKvFormatVersion2, upgradeKvStoreToV2 } from './migrate-v2';
import { KeyValuePreKeys } from './prekeys';
import { KeyValueReceiveWork } from './receive-work';
import { KeyValueSendLog } from './send-log';
import { KeyValueSenderKeyHandoffs } from './sender-key-handoff';
import type { KeyValueOperation, KeyValueStorage } from './storage';
import { deleteDataThenReplaceValueKey, openValueKey } from './value-key';

export class KeyValueStoreDriver implements LocalStoreDriver {
  readonly protection: LocalStoreProtection;
  readonly setDeviceSessionIgnoresMissing = true;
  readonly staleDeviceRecordUsesUpdatedAt = true;

  private databaseKey: Uint8Array | null = null;
  private initialized = false;
  private useV2Format = true;
  private vaultSealed = false;
  private formatVersionWritten = false;
  private store: LocalStoreEngine | null = null;

  private readonly storageBackend: KeyValueStorage;
  private readonly vault: SignalProtocolLocalSecretVault;
  private readonly prekeys: KeyValuePreKeys;
  private readonly sendLog: KeyValueSendLog;
  private readonly senderKeyHandoffs: KeyValueSenderKeyHandoffs;
  private readonly receiveWork: KeyValueReceiveWork;
  private logger: Required<Logger> = resolveSignalProtocolLogger();

  constructor(storage: KeyValueStorage, vault: SignalProtocolLocalSecretVault, operation: string) {
    this.storageBackend = storage;
    this.vault = requireSecretVault(vault, operation);
    this.prekeys = new KeyValuePreKeys({
      storageBackend: this.storageBackend,
      get useV2Format() {
        return true;
      },
      ensureInitialized: () => this.ensureInitialized(),
      encrypt: (plaintext, key) => this.encrypt(plaintext, key),
      decrypt: (encrypted, key) => this.decrypt(encrypted, key),
      keyedCipher: () => this.keyedCipher(),
    });
    this.sendLog = new KeyValueSendLog(this.storageBackend, {
      encrypt: (plaintext, key) => this.encrypt(plaintext, key),
      decrypt: (encrypted, key) => this.decrypt(encrypted, key),
    });
    this.receiveWork = new KeyValueReceiveWork(this.storageBackend, {
      encrypt: (plaintext, key) => this.encrypt(plaintext, key),
      decrypt: (encrypted, key) => this.decrypt(encrypted, key),
      databaseKey: () => this.getDatabaseKey(),
    });
    this.senderKeyHandoffs = new KeyValueSenderKeyHandoffs(this.storageBackend, {
      encrypt: (plaintext, key) => this.encrypt(plaintext, key),
      decrypt: (encrypted, key) => this.decrypt(encrypted, key),
      databaseKey: () => this.getDatabaseKey(),
    });
    this.protection = Object.freeze({
      atRest: 'record-cipher',
      keyCustody: secretVaultCustody(this.vault),
    });
  }

  bindStore(store: LocalStoreEngine): void {
    this.store = store;
  }

  get currentStorageBackend(): KeyValueStorage {
    return this.storageBackend;
  }

  get currentDatabaseKey(): Uint8Array | null {
    return this.databaseKey;
  }

  get currentLogger(): Required<Logger> {
    return this.logger;
  }

  set currentLogger(next: Required<Logger>) {
    this.logger = next;
  }

  ensureInitialized(): void {
    if (!this.initialized || !this.databaseKey) {
      throw new Error(
        'KeyValueSignalProtocolStore was used before initialization completed. Create it with KeyValueSignalProtocolStore.create(...).'
      );
    }
  }

  async initialize(): Promise<void> {
    if (this.initialized) return;
    const formatVersion = await assertSupportedKvFormatVersion(this.storageBackend);
    this.databaseKey = await openValueKey(this.storageBackend, this.vault);
    const initialSeal = await readKvVaultSealState(this.vault);
    this.useV2Format = true;
    const upgraded = await upgradeKvStoreToV2(
      this.storageBackend,
      this.vault,
      this.databaseKey,
      initialSeal,
      formatVersion
    );
    this.vaultSealed = upgraded.vaultSealed;
    this.formatVersionWritten = upgraded.formatVersionWritten;
    this.initialized = true;
    if (this.store) {
      await sweepLegacyReceivedContent(this.store, this.legacyReceivedContentRows(), this.logger);
    }
  }

  async resetData(): Promise<void> {
    const previousKey = this.databaseKey;
    clearRecordCipherForKey(previousKey);
    try {
      this.databaseKey = await deleteDataThenReplaceValueKey(this.storageBackend, this.vault);
      await writeKvVaultSealState(this.vault);
      this.vaultSealed = true;
      this.useV2Format = true;
      this.formatVersionWritten = false;
      this.initialized = true;
    } finally {
      if (previousKey) SignalProtocolCrypto.secureZeroBytes(previousKey);
    }
  }

  close(): void {
    if (this.databaseKey) {
      clearRecordCipherForKey(this.databaseKey);
      SignalProtocolCrypto.secureZeroBytes(this.databaseKey);
      this.databaseKey = null;
    }
    this.initialized = false;
  }

  async getDatabaseKey(): Promise<Uint8Array> {
    this.ensureInitialized();
    return this.databaseKey!.slice();
  }

  // ---- 2-Phase Atomic Commit ----

  prepareAtomic(
    checks: readonly AtomicCheck[],
    ops: readonly AtomicOp[],
    operation?: string
  ): Promise<PreparedAtomicBatch> {
    this.ensureInitialized();
    return prepareKvAtomicBatch(
      {
        storageBackend: this.storageBackend,
        receiveWork: this.receiveWork,
        senderKeyHandoffs: this.senderKeyHandoffs,
        keyedCipher: () => this.keyedCipher(),
        encrypt: (plaintext, key) => this.encrypt(plaintext, key),
        decrypt: (encrypted, key) => this.decrypt(encrypted, key),
        sessionRecordWrite: (address, record) => this.sessionRecordWrite(address, record),
        getSenderKeyRecord: (groupId, userId, deviceId) =>
          this.getSenderKeyRecord(groupId, userId, deviceId),
      },
      checks,
      ops,
      operation
    );
  }

  async atomicApply(batch: PreparedAtomicBatch): Promise<void> {
    this.ensureInitialized();
    const operations = batch.driverState as KeyValueOperation[];
    if (operations.length === 0) return;
    await this.storageBackend.atomicWrite(operations);
  }

  // ---- Own Identity & Registration ----

  async storeIdentityKey(keyPair: IdentityKeyPair, identityType: IdentityType): Promise<void> {
    this.ensureInitialized();
    const key = getIdentityKeyStorageKey(identityType);
    await this.storageBackend.setItem(key, await this.encrypt(JSON.stringify(keyPair), key));
  }

  async getIdentityKey(identityType: IdentityType): Promise<IdentityKeyPair | null> {
    this.ensureInitialized();
    const key = getIdentityKeyStorageKey(identityType);
    const encrypted = await this.storageBackend.getItem(key);
    if (!encrypted) return null;
    return JSON.parse(await this.decrypt(encrypted, key));
  }

  async hasIdentityKey(identityType: IdentityType): Promise<boolean> {
    this.ensureInitialized();
    return (await this.storageBackend.getItem(getIdentityKeyStorageKey(identityType))) !== null;
  }

  async getLocalRegistrationId(identityType: IdentityType): Promise<number> {
    this.ensureInitialized();
    const id = await this.storageBackend.getItem(getRegistrationIdStorageKey(identityType));
    return id ? parseInt(id, 10) : 0;
  }

  async setLocalRegistrationId(id: number, identityType: IdentityType): Promise<void> {
    this.ensureInitialized();
    await this.storageBackend.setItem(getRegistrationIdStorageKey(identityType), id.toString());
  }

  // ---- Contact Identities ----

  async getVersionedContactIdentity(
    userId: string,
    identityType: IdentityType
  ): Promise<VersionedContactIdentity> {
    this.ensureInitialized();
    const storageKey = getContactStorageKey(userId, identityType);
    const encrypted = await this.storageBackend.getItem(storageKey);
    if (!encrypted) {
      await this.storageBackend.removeItem(`${STORAGE_KEYS.CONTACT_PREFIX}${userId}`);
      return { record: null, token: null };
    }
    const record = JSON.parse(await this.decrypt(encrypted, storageKey)) as ContactIdentityRecord;
    validateContactIdentityRecord(record);
    return { record, token: encrypted };
  }

  async putContactIdentity(
    userId: string,
    identityType: IdentityType,
    record: ContactIdentityRecord,
    expectedToken?: unknown,
    purpose?: 'create' | 'verify' | 'unverify'
  ): Promise<boolean | void> {
    this.ensureInitialized();
    validateContactIdentityRecord(record);
    const storageKey = getContactStorageKey(userId, identityType);
    const encrypted = await this.encrypt(JSON.stringify(record), storageKey);
    if (purpose === 'create') {
      await this.storageBackend.setItem(storageKey, encrypted);
      return true;
    }
    await this.storageBackend.atomicWrite([
      {
        type: 'check',
        key: storageKey,
        expectedValue: (expectedToken as string | null | undefined) ?? null,
      },
      { type: 'set', key: storageKey, value: encrypted },
    ]);
    return true;
  }

  // ---- PreKeys (delegated to ./prekeys.ts) ----

  storeEcSignedPreKey(signedPreKey: EcSignedPreKey, identityType: IdentityType): Promise<void> {
    return this.prekeys.storeEcSignedPreKey(signedPreKey, identityType);
  }
  getEcSignedPreKey(keyId: number | undefined, identityType: IdentityType): Promise<EcSignedPreKey | null> {
    return this.prekeys.getEcSignedPreKey(keyId, identityType);
  }
  getAllEcSignedPreKeys(identityType: IdentityType): Promise<EcSignedPreKey[]> {
    return this.prekeys.getAllEcSignedPreKeys(identityType);
  }
  removeEcSignedPreKey(keyId: number, identityType: IdentityType): Promise<void> {
    return this.prekeys.removeEcSignedPreKey(keyId, identityType);
  }
  storeEcOneTimePreKeys(prekeys: EcOneTimePreKey[], identityType: IdentityType): Promise<void> {
    return this.prekeys.storeEcOneTimePreKeys(prekeys, identityType);
  }
  getEcOneTimePreKeys(identityType: IdentityType): Promise<EcOneTimePreKey[]> {
    return this.prekeys.getEcOneTimePreKeys(identityType);
  }
  removeEcOneTimePreKey(preKeyId: number, identityType: IdentityType): Promise<void> {
    return this.prekeys.removeEcOneTimePreKey(preKeyId, identityType);
  }
  storeKyberPreKey(kyberPreKey: KyberPreKey, identityType: IdentityType): Promise<void> {
    return this.prekeys.storeKyberPreKey(kyberPreKey, identityType);
  }
  getKyberPreKey(identityType: IdentityType): Promise<KyberPreKey | null> {
    return this.prekeys.getKyberPreKey(identityType);
  }
  getKyberPreKeyById(keyId: number, identityType: IdentityType): Promise<RetainedKyberPreKey | null> {
    return this.prekeys.getKyberPreKeyById(keyId, identityType);
  }
  markKyberPreKeyUsed(
    kyberPreKeyId: number,
    signedPreKeyId: number,
    baseKeyBytes: Uint8Array,
    identityType: IdentityType
  ): Promise<void> {
    return this.prekeys.markKyberPreKeyUsed(kyberPreKeyId, signedPreKeyId, baseKeyBytes, identityType);
  }
  storeKemOneTimePreKeys(prekeys: KemOneTimePreKey[], identityType: IdentityType): Promise<void> {
    return this.prekeys.storeKemOneTimePreKeys(prekeys, identityType);
  }
  getKemOneTimePreKeys(identityType: IdentityType): Promise<KemOneTimePreKey[]> {
    return this.prekeys.getKemOneTimePreKeys(identityType);
  }
  getKemOneTimePreKey(keyId: number, identityType: IdentityType): Promise<KemOneTimePreKey | null> {
    return this.prekeys.getKemOneTimePreKey(keyId, identityType);
  }
  removeKemOneTimePreKey(keyId: number, identityType: IdentityType): Promise<void> {
    return this.prekeys.removeKemOneTimePreKey(keyId, identityType);
  }
  getKemOneTimePreKeyCount(identityType: IdentityType): Promise<number> {
    return this.prekeys.getKemOneTimePreKeyCount(identityType);
  }
  getEcSignedPreKeyMaxId(identityType: IdentityType): Promise<number> {
    return this.prekeys.getEcSignedPreKeyMaxId(identityType);
  }
  getKyberPreKeyMaxId(identityType: IdentityType): Promise<number> {
    return this.prekeys.getKyberPreKeyMaxId(identityType);
  }
  deleteAllPreKeys(identityType: IdentityType) {
    return this.prekeys.deleteAllPreKeys(identityType);
  }

  // ---- Sessions ----

  async storeSessionRecord(address: ProtocolAddress, record: SessionRecord): Promise<void> {
    this.ensureInitialized();
    const write = await this.sessionRecordWrite(address, record);
    await this.storageBackend.setItem(write.key, write.value);
  }

  private async sessionRecordWrite(
    address: ProtocolAddress,
    record: SessionRecord
  ): Promise<{ type: 'set'; key: string; value: string }> {
    assertCurrentSessionRecord(record);
    const storageKey = `${STORAGE_KEYS.SESSION_PREFIX}${serializeAddress(address)}`;
    const storedRecord: StoredSessionRecord = {
      userId: address.userId,
      deviceId: address.deviceId,
      data: await this.encrypt(this.serializeSession(record), storageKey),
      updatedAt: Date.now(),
    };
    return { type: 'set', key: storageKey, value: JSON.stringify(storedRecord) };
  }

  async getSessionRecord(address: ProtocolAddress): Promise<SessionRecord | null> {
    this.ensureInitialized();
    const storageKey = `${STORAGE_KEYS.SESSION_PREFIX}${serializeAddress(address)}`;
    const storedJson = await this.storageBackend.getItem(storageKey);
    if (!storedJson) return null;
    return this.readSessionRow(storageKey, storedJson);
  }

  private async readSessionRow(key: string, storedJson: string): Promise<SessionRecord | null> {
    let value: string | null = storedJson;
    for (let read = 0; value !== null && read < OBSOLETE_SESSION_ROW_READS; read++) {
      const stored = JSON.parse(value) as StoredSessionRecord;
      const decrypted = await this.decrypt(stored.data, key);
      try {
        return deserializeSessionRecord(decrypted);
      } catch {
        // Obsolete record; delete below only while row still matches `value`.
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

  async deleteSessionRecordAndHandoffs(address: ProtocolAddress): Promise<void> {
    this.ensureInitialized();
    const storageKey = `${STORAGE_KEYS.SESSION_PREFIX}${serializeAddress(address)}`;
    await this.storageBackend.atomicWrite([
      { type: 'remove', key: storageKey },
      await this.senderKeyHandoffs.removeDevice(address),
    ]);
  }

  async archiveCurrentSessionAndInvalidateHandoffs(
    address: ProtocolAddress,
    newSession?: SessionState | null
  ): Promise<void> {
    this.ensureInitialized();
    const operations: KeyValueOperation[] = [];
    if (newSession) {
      const record = await this.getSessionRecord(address);
      if (record) {
        record.currentSession = newSession;
        if (record.metadata) {
          record.metadata.lastSentAt = Date.now();
        }
        operations.push(await this.sessionRecordWrite(address, record));
      }
    } else {
      operations.push({
        type: 'remove',
        key: `${STORAGE_KEYS.SESSION_PREFIX}${serializeAddress(address)}`,
      });
    }
    operations.push(await this.senderKeyHandoffs.removeDevice(address));
    await this.storageBackend.atomicWrite(operations);
  }

  async getSessionsForUser(userId: string): Promise<SessionRecord[]> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const sessionKeys = allKeys.filter((key) => key.startsWith(STORAGE_KEYS.SESSION_PREFIX));
    const sessions: SessionRecord[] = [];
    for (const key of sessionKeys) {
      const storedJson = await this.storageBackend.getItem(key);
      if (!storedJson) continue;
      const stored = JSON.parse(storedJson) as StoredSessionRecord;
      if (stored.userId === userId) {
        const record = await this.readSessionRow(key, storedJson);
        if (record) sessions.push(record);
      }
    }
    return sessions;
  }

  async hasSession(address: ProtocolAddress): Promise<boolean> {
    this.ensureInitialized();
    const record = await this.getSessionRecord(address);
    return record !== null && record.currentSession !== null;
  }

  async getSessionCount(): Promise<number> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    return allKeys.filter((key) => key.startsWith(STORAGE_KEYS.SESSION_PREFIX)).length;
  }

  async clearAllSessions(): Promise<void> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const sessionKeys = allKeys.filter(
      (key) =>
        key.startsWith(STORAGE_KEYS.SESSION_PREFIX) ||
        key.startsWith(STORAGE_KEYS.SESAME_USER_PREFIX)
    );
    if (sessionKeys.length > 0) await this.storageBackend.removeMany(sessionKeys);
  }

  // ---- SESAME User & Device Records ----

  async getStoredUserRecord(userId: string): Promise<UserRecord | null> {
    this.ensureInitialized();
    const key = getSesameUserStorageKey(userId);
    const encrypted = await this.storageBackend.getItem(key);
    if (!encrypted) return null;
    return decodeUserRecord(JSON.parse(await this.decrypt(encrypted, key)));
  }

  async getUserRecord(userId: string): Promise<UserRecord | null> {
    return this.getStoredUserRecord(userId);
  }

  async getStoredDeviceRecord(userId: string, deviceId: number): Promise<DeviceRecord | null> {
    return (await this.getStoredUserRecord(userId))?.devices.get(deviceId) ?? null;
  }

  async setUserRecord(userId: string, record: UserRecord): Promise<void> {
    this.ensureInitialized();
    const key = getSesameUserStorageKey(userId);
    await this.storageBackend.setItem(key, await this.encrypt(JSON.stringify(encodeUserRecord(record)), key));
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
      const sessionKey = `${STORAGE_KEYS.SESSION_PREFIX}${serializeAddress(ProtocolAddress.create(userId, deviceId))}`;
      extraOperations.push({
        type: 'set',
        key: sessionKey,
        value: JSON.stringify({
          userId,
          deviceId,
          data: await this.encrypt(this.serializeSession(record.session), sessionKey),
          updatedAt: now,
        } satisfies StoredSessionRecord),
      });
    }
    if (options?.senderKeyHandoffInvalidation) {
      extraOperations.push(await this.senderKeyHandoffs.removeDevice(options.senderKeyHandoffInvalidation));
    }
    const userKey = getSesameUserStorageKey(userId);
    await casUpdateKeyValue<UserRecord | null>({
      backend: this.storageBackend,
      key: userKey,
      decrypt: (e) => this.decrypt(e, userKey),
      encrypt: (p) => this.encrypt(p, userKey),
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
    const sessionKey = `${STORAGE_KEYS.SESSION_PREFIX}${serializeAddress(ProtocolAddress.create(userId, deviceId))}`;
    const userKey = getSesameUserStorageKey(userId);
    await casUpdateKeyValue<UserRecord | null>({
      backend: this.storageBackend,
      key: userKey,
      decrypt: (e) => this.decrypt(e, userKey),
      encrypt: (p) => this.encrypt(p, userKey),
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

  async expireDeviceSessions(
    userId: string,
    deviceId: number,
    now: number,
    maxRecv: number
  ): Promise<number> {
    if (!this.store) return 0;
    const current = await this.store.getDeviceRecord(userId, deviceId);
    if (!current) return 0;
    const deleted = expireDeviceSessionsInRecord(current, now, maxRecv);
    if (deleted > 0) {
      current.updatedAt = Date.now();
      await this.store.setDeviceRecord(userId, deviceId, current);
    }
    return deleted;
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

  // ---- Sender Keys & Skipped Sender Keys ----

  storeSenderKey(
    groupId: string,
    userId: string,
    deviceId: number,
    state: SenderKeyState
  ): Promise<void> {
    return storeSenderKeyRecordWithDriver(this, groupId, userId, deviceId, [state]);
  }

  async getSenderKey(
    groupId: string,
    userId: string,
    deviceId: number
  ): Promise<SenderKeyState | null> {
    const record = await this.getSenderKeyRecord(groupId, userId, deviceId);
    return record?.[0] ?? null;
  }

  async getSenderKeyRecord(
    groupId: string,
    userId: string,
    deviceId: number
  ): Promise<SenderKeyState[] | null> {
    this.ensureInitialized();
    const key = getSenderKeyRecordStorageKey(groupId, userId, deviceId);
    const encrypted = await this.storageBackend.getItem(key);
    return encrypted ? JSON.parse(await this.decrypt(encrypted, key)) : null;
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
      { type: 'remove', key: getSenderKeyRecordStorageKey(groupId, userId, deviceId) },
    ];
    if (options?.deleteSenderKeyHandoffs) {
      operations.push(await this.senderKeyHandoffs.removeGroup(groupId));
    }
    await this.storageBackend.atomicWrite(operations);
  }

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
        key: getSenderKeyIdPointerKey(senderKeyId, userId, deviceId),
      }));
  }

  async resolveGroupForSenderKeyId(
    senderKeyId: string,
    userId: string,
    deviceId: number
  ): Promise<string | null> {
    this.ensureInitialized();
    if (!senderKeyId) return null;
    const pointerKey = getSenderKeyIdPointerKey(senderKeyId, userId, deviceId);
    const recordKey = await this.storageBackend.getItem(pointerKey);
    if (!recordKey) return null;

    const parsed = parseSenderKeyRecordStorageKey(recordKey);
    if (!parsed || parsed.userId !== userId || parsed.deviceId !== deviceId) return null;

    const record = await this.getSenderKeyRecord(parsed.groupId, userId, deviceId);
    if (!record?.some((state) => state.senderKeyId === senderKeyId)) {
      await this.storageBackend.removeItem(pointerKey);
      return null;
    }
    return parsed.groupId;
  }

  async getAllSenderKeysForGroup(groupId: string): Promise<SenderKeyState[]> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const senderKeys = allKeys.filter((key) => key.startsWith(getSenderKeyRecordGroupPrefix(groupId)));
    const states: SenderKeyState[] = [];
    for (const key of senderKeys) {
      const encrypted = await this.storageBackend.getItem(key);
      if (!encrypted) continue;
      const record = JSON.parse(await this.decrypt(encrypted, key)) as SenderKeyState[];
      if (record[0]) states.push(record[0]);
    }
    return states;
  }

  async deleteAllSenderKeysForGroup(groupId: string): Promise<number> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const senderKeys = allKeys.filter((key) => key.startsWith(getSenderKeyRecordGroupPrefix(groupId)));
    const operations: KeyValueOperation[] = [];
    for (const recordKey of senderKeys) {
      const parsed = parseSenderKeyRecordStorageKey(recordKey);
      if (parsed) {
        operations.push(
          ...(await this.senderKeyIdPointerRemovals(parsed.groupId, parsed.userId, parsed.deviceId))
        );
      }
    }
    const skippedKeys = allKeys.filter((key) =>
      key.startsWith(getSkippedSenderKeyGroupPrefix(groupId))
    );
    for (const key of [...senderKeys, ...skippedKeys]) operations.push({ type: 'remove', key });
    operations.push(await this.senderKeyHandoffs.removeGroup(groupId));
    await this.storageBackend.atomicWrite(operations);
    return senderKeys.length;
  }

  async storeSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number,
    messageKey: SkippedSenderMessageKey
  ): Promise<void> {
    this.ensureInitialized();
    const key = getSkippedSenderKeyStorageKey(
      groupId,
      senderId,
      senderDeviceId,
      senderKeyId,
      chainIndex
    );
    await this.storageBackend.setItem(key, await this.encrypt(JSON.stringify(messageKey), key));
  }

  async getSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<SkippedSenderMessageKey | null> {
    this.ensureInitialized();
    const key = getSkippedSenderKeyStorageKey(
      groupId,
      senderId,
      senderDeviceId,
      senderKeyId,
      chainIndex
    );
    const encrypted = await this.storageBackend.getItem(key);
    return encrypted ? JSON.parse(await this.decrypt(encrypted, key)) : null;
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
      getSkippedSenderKeyStorageKey(groupId, senderId, senderDeviceId, senderKeyId, chainIndex)
    );
  }

  async countSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number
  ): Promise<number> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const prefix = getSkippedSenderKeyPrefix(groupId, senderId, senderDeviceId);
    return allKeys.filter((key) => key.startsWith(prefix)).length;
  }

  async deleteOldestSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    count: number
  ): Promise<number> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const prefix = getSkippedSenderKeyPrefix(groupId, senderId, senderDeviceId);
    const matches = allKeys
      .filter((key) => key.startsWith(prefix))
      .map((key) => ({ key, chainIndex: parseInt(key.split(':').pop() ?? '0', 10) }))
      .sort((a, b) => a.chainIndex - b.chainIndex)
      .slice(0, count);
    await this.storageBackend.removeMany(matches.map(({ key }) => key));
    return matches.length;
  }

  // ---- Sender-Key Handoffs ----

  async recordSenderKeyHandoff(record: SenderKeyHandoffRecord): Promise<void> {
    this.ensureInitialized();
    await this.senderKeyHandoffs.record(record);
  }
  async listSenderKeyHandoffs(groupId: string, generation: number): Promise<SenderKeyHandoffRecord[]> {
    this.ensureInitialized();
    return this.senderKeyHandoffs.list(groupId, generation);
  }
  async invalidateSenderKeyHandoff(groupId: string, device: SenderKeyHandoffDevice): Promise<boolean> {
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

  // ---- Receive Work ----

  async getReceiveWork(workId: string): Promise<ReceiveWorkRecord | null> {
    this.ensureInitialized();
    return this.receiveWork.get(workId);
  }
  async putReceiveWork(record: ReceiveWorkRecord, expectedRevision: number | null): Promise<boolean> {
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
      const storageKey = getMetadataStorageKey(key);
      writes.push(
        value === null
          ? { type: 'remove', key: storageKey }
          : {
              type: 'set',
              key: storageKey,
              value: await this.sealMetadataThroughStore(value, storageKey),
            }
      );
    }
    return this.receiveWork.complete(workId, expectedRevision, writes);
  }

  // ---- Message Records ----

  async storeMessageRecord(record: MessageRecord): Promise<void> {
    this.ensureInitialized();
    const key = getMessageRecordStorageKey(record.sessionId, record.timestamp);
    const stored = await this.storageBackend.getItem(key);
    const createdAt = stored
      ? (JSON.parse(await this.decrypt(stored, key)) as MessageRecord).createdAt
      : Date.now();
    await this.storageBackend.setItem(
      key,
      await this.encrypt(JSON.stringify({ ...record, createdAt }), key)
    );
  }

  async getMessageRecord(sessionId: string, timestamp: number): Promise<MessageRecord | null> {
    this.ensureInitialized();
    const key = getMessageRecordStorageKey(sessionId, timestamp);
    const encrypted = await this.storageBackend.getItem(key);
    return encrypted ? JSON.parse(await this.decrypt(encrypted, key)) : null;
  }

  async deleteMessageRecord(sessionId: string, timestamp: number): Promise<void> {
    this.ensureInitialized();
    await this.storageBackend.removeItem(getMessageRecordStorageKey(sessionId, timestamp));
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
      const record = JSON.parse(await this.decrypt(encrypted, key)) as MessageRecord;
      if (record.createdAt < cutoff) toDelete.push(key);
    }
    if (toDelete.length > 0) await this.storageBackend.removeMany(toDelete);
    return toDelete.length;
  }

  async clearAllMessageRecords(): Promise<number> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const messageKeys = allKeys.filter((key) => key.startsWith(STORAGE_KEYS.MESSAGE_RECORD_PREFIX));
    if (messageKeys.length > 0) await this.storageBackend.removeMany(messageKeys);
    return messageKeys.length;
  }

  async deleteMessageRecordsForSession(sessionId: string): Promise<number> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const prefix = getMessageRecordSessionPrefix(sessionId);
    const messageKeys = allKeys.filter((key) => key.startsWith(prefix));
    if (messageKeys.length > 0) await this.storageBackend.removeMany(messageKeys);
    return messageKeys.length;
  }

  async rewriteMessageRecords(rewrite: (record: MessageRecord) => string | null): Promise<number> {
    this.ensureInitialized();
    const allKeys = await this.storageBackend.getAllKeys();
    const messageKeys = allKeys.filter((key) => key.startsWith(STORAGE_KEYS.MESSAGE_RECORD_PREFIX));
    let changed = 0;
    for (const key of messageKeys) {
      const encrypted = await this.storageBackend.getItem(key);
      if (!encrypted) continue;
      const record = JSON.parse(await this.decrypt(encrypted, key)) as MessageRecord;
      const plaintext = rewrite(record);
      if (plaintext === record.plaintext) continue;
      const write =
        plaintext === null
          ? ({ type: 'remove', key } as const)
          : ({
              type: 'set',
              key,
              value: await this.encrypt(JSON.stringify({ ...record, plaintext }), key),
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

  // ---- Send Log & Resend Jobs ----

  async storeSendLogEntry(payload: NewSendLogPayload, recipients: readonly SendLogDevice[]): Promise<void> {
    this.ensureInitialized();
    return this.sendLog.storeSendLogEntry(payload, recipients);
  }
  async appendSendLogRecipients(clientMessageId: string, recipients: readonly SendLogDevice[]): Promise<void> {
    this.ensureInitialized();
    return this.sendLog.appendSendLogRecipients(clientMessageId, recipients);
  }
  async markSendLogComplete(clientMessageId: string): Promise<void> {
    this.ensureInitialized();
    return this.sendLog.markSendLogComplete(clientMessageId);
  }
  async getSendLogEntry(clientMessageId: string, recipient: SendLogDevice): Promise<SendLogEntry | null> {
    this.ensureInitialized();
    return this.sendLog.getSendLogEntry(clientMessageId, recipient);
  }
  async findSendLogEntries(recipient: SendLogDevice, clientTimestamp: number): Promise<SendLogEntry[]> {
    this.ensureInitialized();
    return this.sendLog.findSendLogEntries(recipient, clientTimestamp);
  }
  async getSendLogRecipients(clientMessageId: string): Promise<SendLogRecipient[]> {
    this.ensureInitialized();
    return this.sendLog.getSendLogRecipients(clientMessageId);
  }
  async deleteSendLogRecipient(clientMessageId: string, recipient: SendLogDevice): Promise<boolean> {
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
  async incrementSendLogResendCount(clientMessageId: string, recipient: SendLogDevice): Promise<number | null> {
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

  // ---- Metadata & Account Lifecycle ----

  async getMetadata(key: string): Promise<string | null> {
    this.ensureInitialized();
    const storageKey = getMetadataStorageKey(key);
    return this.openMetadataValue(storageKey, await this.storageBackend.getItem(storageKey));
  }

  async setMetadata(key: string, value: string): Promise<void> {
    this.ensureInitialized();
    const storageKey = getMetadataStorageKey(key);
    await this.storageBackend.setItem(
      storageKey,
      await this.sealMetadataThroughStore(value, storageKey)
    );
  }

  async deleteMetadata(key: string): Promise<void> {
    this.ensureInitialized();
    await this.storageBackend.removeItem(getMetadataStorageKey(key));
  }

  async listMetadataKeys(query: MetadataKeyQuery): Promise<string[]> {
    this.ensureInitialized();
    const prefix = getMetadataStorageKey('');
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
    const storageKey = getMetadataStorageKey(key);
    const observed = await this.storageBackend.getItem(storageKey);
    if ((await this.openMetadataValue(storageKey, observed)) !== expected) return false;
    try {
      await this.storageBackend.atomicWrite([
        { type: 'check', key: storageKey, expectedValue: observed },
        value === null
          ? { type: 'remove', key: storageKey }
          : {
              type: 'set',
              key: storageKey,
              value: await this.sealMetadataThroughStore(value, storageKey),
            },
      ]);
      return true;
    } catch (error) {
      if (
        error &&
        typeof error === 'object' &&
        'name' in error &&
        error.name === 'QuotaExceededError'
      ) {
        throw error;
      }
      if ((await this.storageBackend.getItem(storageKey)) !== observed) return false;
      throw error;
    }
  }

  async clearAllKeys(): Promise<void> {
    this.ensureInitialized();
    await this.resetData();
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

  // ---- Internal Encryption & Helpers ----

  private serializeSession(record: SessionRecord): string {
    return this.useV2Format
      ? serializeSessionRecord(record, { binaryEncoding: 'uint8array_b64' })
      : serializeSessionRecord(record);
  }

  private keyedCipher() {
    return {
      encrypt: (plaintext: string, key: string) => this.encrypt(plaintext, key),
      decrypt: (encrypted: string, key: string) => this.decrypt(encrypted, key),
    };
  }

  async encrypt(plaintext: string, key: string): Promise<string> {
    if (!this.databaseKey) throw new Error('Database key not available');
    if (this.useV2Format) {
      if (!this.formatVersionWritten) {
        await ensureKvFormatVersion2(this.storageBackend);
        this.formatVersionWritten = true;
      }
      return encryptKvRecordV2(this.databaseKey, 'kv', key, plaintext);
    }
    return encryptV1RecordBase64(this.databaseKey, plaintext);
  }

  private async decrypt(encrypted: string, key: string): Promise<string> {
    if (!this.databaseKey) throw new Error('Database key not available');
    return decryptKvRecord(this.databaseKey, 'kv', key, encrypted, { rejectV1: this.vaultSealed });
  }

  async sealMetadataValue(value: string, storageKey: string): Promise<string> {
    if (!this.databaseKey) throw new Error('Database key not available');
    if (this.useV2Format) {
      if (!this.formatVersionWritten) {
        await ensureKvFormatVersion2(this.storageBackend);
        this.formatVersionWritten = true;
      }
      return encryptKvMetadataV2(this.databaseKey, storageKey, value);
    }
    return `${METADATA_CIPHER_TAG}${await encryptV1RecordBase64(this.databaseKey, value)}`;
  }

  private sealMetadataThroughStore(value: string, storageKey: string): Promise<string> {
    const storeHook = this.store as unknown as {
      sealMetadataValue?: (v: string, k: string) => Promise<string>;
    } | null;
    return storeHook?.sealMetadataValue
      ? storeHook.sealMetadataValue(value, storageKey)
      : this.sealMetadataValue(value, storageKey);
  }

  private async openMetadataValue(storageKey: string, stored: string | null): Promise<string | null> {
    if (!this.databaseKey) throw new Error('Database key not available');
    return decryptKvMetadata(this.databaseKey, storageKey, stored, { rejectV1: this.vaultSealed });
  }

  private legacyReceivedContentRows(): Parameters<typeof sweepLegacyReceivedContent>[1] {
    const backendKey = (key: string) => `@signal:${key}`;
    return {
      listKeys: async (prefix) =>
        (await this.storageBackend.getAllKeys())
          .filter((key) => key.startsWith(backendKey(prefix)))
          .map((key) => key.slice(backendKey('').length)),
      read: async (key) => {
        const storageKey = backendKey(key);
        const value = await this.storageBackend.getItem(storageKey);
        return value === null ? null : this.decrypt(value, storageKey);
      },
      delete: (key) => this.storageBackend.removeItem(backendKey(key)),
    };
  }
}
