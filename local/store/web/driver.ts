/**
 * IndexedDB Storage Driver (`IndexedDbStoreDriver`)
 *
 * Implements `LocalStoreDriver` over IndexedDB + Web Crypto (`RecordCipher` v2
 * on IDB v13), delegating 2-phase atomic batches to `./atomic-batch.ts` and
 * prekey operations to `./prekeys.ts`.
 */

import { type IDBPDatabase, unwrap } from 'idb';
import { generateRandomBytes } from '../../../internal/crypto/random';
import { secureZeroBytes } from '../../../internal/crypto/utils';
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
  SkippedSenderMessageKey,
  UserRecord,
} from '../../../types';
import { ProtocolAddress } from '../../../types/address';
import { assertCurrentSessionRecord } from '../../../types/session';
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
import { metadataKeyLimit } from '../metadata-keys';
import { sweepLegacyReceivedContent } from '../receive-work';
import {
  clearRecordCipherForKey,
  decryptIdbRecord,
  encryptedRecordValuesEqual,
  encryptV1RecordBytes,
  encryptV2RecordBox,
  isRecordCipherV2Box,
  type IdbEncryptedRecord,
} from '../record-cipher';
import { deserializeSessionRecord, serializeSessionRecord } from '../session-codec';
import { applyIdbAtomicBatch, prepareIdbAtomicBatch } from './atomic-batch';
import { decodeUserRecord, encodeUserRecord } from './device-record';
import { withIdbUserRecordLock } from './device-record-locks';
import { upgradeIndexedDbStoreToV13 } from './migrate-v13';
import { openIndexedDbWithCompat } from './open-db';
import { IndexedDbPreKeys } from './prekeys';
import { IndexedDbReceiveWork } from './receive-work';
import {
  commitTransaction,
  INDEXEDDB_OPEN_BLOCKED,
  isConstraintError,
  METADATA_CIPHER_VERSION,
  metadataStorageKey,
  receiveWorkView,
  sameStoredMetadata,
  senderKeyHandoffView,
  sendLogView,
  upgradeSignalProtocolDbSchema,
  type SenderKeyRecordId,
  type SignalProtocolDBSchema,
  type SkippedSenderKeyId,
} from './schema';
import { IndexedDbSendLog, SEND_LOG_STORE_NAMES } from './send-log';
import { IndexedDbSenderKeyHandoffs } from './sender-key-handoff';

export class IndexedDbStoreDriver implements LocalStoreDriver {
  readonly protection: LocalStoreProtection = Object.freeze({
    atRest: 'record-cipher',
    keyCustody: 'same-origin',
  });
  readonly setDeviceSessionIgnoresMissing = true;
  readonly staleDeviceRecordUsesUpdatedAt = true;
  readonly dbName = 'signal-protocol-storage';
  readonly dbVersion = 13;

  private db: IDBPDatabase<SignalProtocolDBSchema> | null = null;
  private databaseKey: Uint8Array | null = null;
  private useV2Format = false;
  private store: LocalStoreEngine | null = null;
  private logger: Required<Logger> = resolveSignalProtocolLogger();

  private readonly prekeys = new IndexedDbPreKeys({
    ensureDb: () => {
      this.ensureInitialized();
      return this.db!;
    },
    encrypt: (plaintext, storeName, key) => this.encrypt(plaintext, storeName, key),
    decrypt: (encrypted, storeName, key) => this.decrypt(encrypted, storeName, key),
  });
  private readonly senderKeyHandoffs = new IndexedDbSenderKeyHandoffs(
    () => senderKeyHandoffView(this.db!),
    {
      encrypt: (plaintext, key) => this.encrypt(plaintext, 'senderKeyHandoff', key),
      decrypt: (encrypted, key) => this.decrypt(encrypted, 'senderKeyHandoff', key),
      databaseKey: () => this.getDatabaseKey(),
    }
  );
  private readonly sendLog = new IndexedDbSendLog(() => sendLogView(this.db!), {
    encrypt: (plaintext, key) => this.encrypt(plaintext, 'sendLogPayloads', key),
    decrypt: (encrypted, key) => this.decrypt(encrypted, 'sendLogPayloads', key),
  });
  private readonly receiveWork = new IndexedDbReceiveWork(() => receiveWorkView(this.db!), {
    encrypt: (plaintext, key) => this.encrypt(plaintext, 'receiveWork', key),
    decrypt: (encrypted, key) => this.decrypt(encrypted, 'receiveWork', key),
    databaseKey: () => this.getDatabaseKey(),
  });

  bindStore(store: LocalStoreEngine): void {
    this.store = store;
  }

  get currentDb(): IDBPDatabase<SignalProtocolDBSchema> | null {
    return this.db;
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
    if (!this.db || !this.databaseKey) {
      throw new Error('IndexedDbSignalProtocolStore not initialized - call initialize() first');
    }
  }

  async initialize(): Promise<void> {
    if (typeof indexedDB === 'undefined') {
      throw new Error('IndexedDB is not available in this environment');
    }

    const opened = await openIndexedDbWithCompat<SignalProtocolDBSchema>(this.dbName, {
      upgrade: (db, oldVersion) => upgradeSignalProtocolDbSchema(db, oldVersion),
      blocked: () => {
        this.logger.warn(INDEXEDDB_OPEN_BLOCKED, { version: this.dbVersion });
      },
      blocking: (_currentVersion, _blockedVersion, event) => {
        const connection = event.target as IDBDatabase;
        connection.close();
        if (this.db !== null && unwrap(this.db) === connection) this.close();
      },
    });
    this.db = opened.db;
    this.useV2Format = opened.version >= 13;

    const storedKey = await this.db.get('metadata', 'databaseKey');
    if (storedKey) {
      this.databaseKey = storedKey as Uint8Array;
    } else {
      const candidate = await generateRandomBytes(32);
      try {
        await this.db.add('metadata', candidate, 'databaseKey');
        this.databaseKey = candidate;
      } catch (error) {
        if (!isConstraintError(error)) throw error;
        this.databaseKey = (await this.db.get('metadata', 'databaseKey')) as Uint8Array;
      }

      console.warn(
        '[IndexedDbSignalProtocolStore] Database encryption key stored in IndexedDB. ' +
          'Ensure Content Security Policy (CSP) is configured to mitigate XSS risks.'
      );
    }

    await upgradeIndexedDbStoreToV13(this.db as unknown as IDBPDatabase, this.databaseKey);
    if (this.store) {
      await sweepLegacyReceivedContent(this.store, this.legacyReceivedContentRows(), this.logger);
    }
  }

  close(): void {
    this.db?.close();
    this.db = null;
    if (this.databaseKey) {
      clearRecordCipherForKey(this.databaseKey);
      secureZeroBytes(this.databaseKey);
      this.databaseKey = null;
    }
  }

  async getDatabaseKey(): Promise<Uint8Array> {
    if (!this.databaseKey) {
      throw new Error('IndexedDbSignalProtocolStore not initialized - call initialize() first');
    }
    return this.databaseKey.slice();
  }

  // ---- 2-Phase Atomic Commit ----

  prepareAtomic(
    checks: readonly AtomicCheck[],
    ops: readonly AtomicOp[],
    operation?: string
  ): Promise<PreparedAtomicBatch> {
    this.ensureInitialized();
    return prepareIdbAtomicBatch(
      {
        db: this.db!,
        receiveWork: this.receiveWork,
        senderKeyHandoffs: this.senderKeyHandoffs,
        serializeAddress: (address) => this.serializeAddress(address),
        serializeSession: (record) => this.serializeSession(record),
        encrypt: (plaintext, storeName, key) => this.encrypt(plaintext, storeName, key),
        decrypt: (encrypted, storeName, key) => this.decrypt(encrypted, storeName, key),
      },
      checks,
      ops,
      operation
    );
  }

  atomicApply(batch: PreparedAtomicBatch): Promise<void> {
    this.ensureInitialized();
    return applyIdbAtomicBatch(this.db!, batch);
  }

  // ---- Own Identity & Registration ----

  async storeIdentityKey(keyPair: IdentityKeyPair, identityType: IdentityType): Promise<void> {
    this.ensureInitialized();
    const key = `keyPair:${identityType}`;
    await this.db!.put('identity', await this.encrypt(JSON.stringify(keyPair), 'identity', key), key);
  }

  async getIdentityKey(identityType: IdentityType): Promise<IdentityKeyPair | null> {
    this.ensureInitialized();
    const key = `keyPair:${identityType}`;
    const encrypted = await this.db!.get('identity', key);
    return encrypted ? JSON.parse(await this.decrypt(encrypted, 'identity', key)) : null;
  }

  async hasIdentityKey(identityType: IdentityType): Promise<boolean> {
    this.ensureInitialized();
    return (await this.db!.get('identity', `keyPair:${identityType}`)) !== undefined;
  }

  async getLocalRegistrationId(identityType: IdentityType): Promise<number> {
    this.ensureInitialized();
    const id = await this.db!.get('metadata', `registrationId:${identityType}`);
    return id === undefined ? 0 : (id as number);
  }

  async setLocalRegistrationId(id: number, identityType: IdentityType): Promise<void> {
    this.ensureInitialized();
    await this.db!.put('metadata', id, `registrationId:${identityType}`);
  }

  // ---- Contact Identities ----

  async getVersionedContactIdentity(
    userId: string,
    identityType: IdentityType
  ): Promise<VersionedContactIdentity> {
    this.ensureInitialized();
    const contactKey = `${userId}:${identityType}`;
    const existing = await this.db!.get('contacts', contactKey);
    if (!existing) return { record: null, token: null };
    const record = await this.decodeContactRecord(contactKey, existing.data);
    if (record.revision !== existing.revision) {
      throw new Error('Contact identity revision metadata does not match encrypted record');
    }
    return { record, token: existing.revision };
  }

  async putContactIdentity(
    userId: string,
    identityType: IdentityType,
    record: ContactIdentityRecord,
    expectedToken?: unknown,
    purpose?: 'create' | 'verify' | 'unverify'
  ): Promise<boolean | void> {
    this.ensureInitialized();
    const key = `${userId}:${identityType}`;
    const encrypted = await this.encrypt(JSON.stringify(record), 'contacts', key);
    if (purpose === 'create') {
      try {
        await this.db!.add('contacts', { key, userId, data: encrypted, revision: record.revision });
        return true;
      } catch (error) {
        if (isConstraintError(error)) return false;
        throw error;
      }
    }
    const tx = this.db!.transaction('contacts', 'readwrite');
    const contacts = tx.objectStore('contacts');
    const current = await contacts.get(key);
    if (expectedToken !== undefined && (!current || current.revision !== expectedToken)) {
      await tx.done;
      if (purpose === 'verify') {
        throw new Error('Contact identity changed concurrently during verification');
      }
      if (purpose === 'unverify') {
        throw new Error('Contact identity changed concurrently while its verification was cleared');
      }
      throw new Error('Contact identity changed concurrently');
    }
    await contacts.put({ key, userId, data: encrypted, revision: record.revision });
    await tx.done;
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
    const addressKey = this.serializeAddress(address);
    const encrypted = await this.encrypt(this.serializeSession(record), 'sessions', addressKey);
    await this.db!.put('sessions', {
      key: addressKey,
      userId: address.userId,
      deviceId: address.deviceId,
      data: encrypted,
      updatedAt: Date.now(),
    });
  }

  async getSessionRecord(address: ProtocolAddress): Promise<SessionRecord | null> {
    this.ensureInitialized();
    const addressKey = this.serializeAddress(address);
    const stored = await this.db!.get('sessions', addressKey);
    if (!stored) return null;
    const decrypted = await this.decrypt(stored.data, 'sessions', addressKey);
    try {
      return deserializeSessionRecord(decrypted);
    } catch {
      const cleanupTx = this.db!.transaction('sessions', 'readwrite');
      const current = await cleanupTx.store.get(addressKey);
      if (current && encryptedRecordValuesEqual(current.data, stored.data)) {
        await cleanupTx.store.delete(addressKey);
      }
      await cleanupTx.done;
      return null;
    }
  }

  async deleteSessionRecordAndHandoffs(address: ProtocolAddress): Promise<void> {
    this.ensureInitialized();
    await this.replaceSessionAndDeleteHandoffs(address, null);
  }

  async archiveCurrentSessionAndInvalidateHandoffs(
    address: ProtocolAddress,
    newSession?: SessionState | null
  ): Promise<void> {
    this.ensureInitialized();
    if (!newSession) {
      await this.replaceSessionAndDeleteHandoffs(address, null);
      return;
    }
    const record = await this.getSessionRecord(address);
    if (record) {
      record.currentSession = newSession;
      if (record.metadata) {
        record.metadata.lastSentAt = Date.now();
      }
      assertCurrentSessionRecord(record);
    }
    await this.replaceSessionAndDeleteHandoffs(
      address,
      record
        ? await this.encrypt(this.serializeSession(record), 'sessions', this.serializeAddress(address))
        : undefined
    );
  }

  private async replaceSessionAndDeleteHandoffs(
    address: ProtocolAddress,
    encrypted: IdbEncryptedRecord | null | undefined
  ): Promise<void> {
    const addressKey = this.serializeAddress(address);
    const recipientHash = (await this.senderKeyHandoffs.index()).recipient(address);
    const tx = this.db!.transaction(['sessions', 'senderKeyHandoff'], 'readwrite');
    await commitTransaction(tx, async (writes) => {
      const sessions = tx.objectStore('sessions');
      const handoffs = tx.objectStore('senderKeyHandoff');
      const doomedHandoffs = await handoffs.index('by-recipient').getAllKeys(recipientHash);
      if (encrypted) {
        writes.push(
          sessions.put({
            key: addressKey,
            userId: address.userId,
            deviceId: address.deviceId,
            data: encrypted,
            updatedAt: Date.now(),
          })
        );
      } else if (encrypted === null) {
        writes.push(sessions.delete(addressKey));
      }
      for (const handoffKey of doomedHandoffs) writes.push(handoffs.delete(handoffKey));
    });
  }

  async getSessionsForUser(userId: string): Promise<SessionRecord[]> {
    this.ensureInitialized();
    const rows: Array<{ key: string; data: IdbEncryptedRecord }> = [];
    const tx = this.db!.transaction('sessions', 'readonly');
    for await (const cursor of tx.objectStore('sessions').index('by-user').iterate(userId)) {
      rows.push({ key: cursor.primaryKey as string, data: cursor.value.data });
    }
    await tx.done;

    const records: SessionRecord[] = [];
    const corruptRows: Array<{ key: string; data: IdbEncryptedRecord }> = [];
    for (const row of rows) {
      const decrypted = await this.decrypt(row.data, 'sessions', row.key);
      try {
        records.push(deserializeSessionRecord(decrypted));
      } catch {
        corruptRows.push(row);
      }
    }

    if (corruptRows.length > 0) {
      const cleanupTx = this.db!.transaction('sessions', 'readwrite');
      const store = cleanupTx.objectStore('sessions');
      for (const row of corruptRows) {
        const current = await store.get(row.key);
        if (current && encryptedRecordValuesEqual(current.data, row.data)) {
          await store.delete(row.key);
        }
      }
      await cleanupTx.done;
    }

    return records;
  }

  async hasSession(address: ProtocolAddress): Promise<boolean> {
    this.ensureInitialized();
    return (await this.getSessionRecord(address)) !== null;
  }

  async getSessionCount(): Promise<number> {
    this.ensureInitialized();
    return await this.db!.count('sessions');
  }

  async clearAllSessions(): Promise<void> {
    this.ensureInitialized();
    await this.db!.clear('sessions');
    await this.db!.clear('sesameUsers');
  }

  // ---- SESAME User & Device Records ----

  async getStoredUserRecord(userId: string): Promise<UserRecord | null> {
    this.ensureInitialized();
    const entry = await this.db!.get('sesameUsers', userId);
    if (!entry) return null;
    return decodeUserRecord(JSON.parse(await this.decrypt(entry.data, 'sesameUsers', userId)));
  }

  async getUserRecord(userId: string): Promise<UserRecord | null> {
    return this.getStoredUserRecord(userId);
  }

  async getStoredDeviceRecord(userId: string, deviceId: number): Promise<DeviceRecord | null> {
    return (await this.getStoredUserRecord(userId))?.devices.get(deviceId) ?? null;
  }

  async setUserRecord(userId: string, record: UserRecord): Promise<void> {
    this.ensureInitialized();
    await withIdbUserRecordLock(this.store ?? this, userId, async () => {
      const encrypted = await this.encrypt(JSON.stringify(encodeUserRecord(record)), 'sesameUsers', userId);
      await this.db!.put('sesameUsers', { key: userId, data: encrypted, updatedAt: Date.now() });
    });
  }

  async setDeviceRecord(
    userId: string,
    deviceId: number,
    record: DeviceRecord,
    options?: SetDeviceRecordOptions
  ): Promise<void> {
    this.ensureInitialized();
    await withIdbUserRecordLock(this.store ?? this, userId, async () => {
      const now = Date.now();
      const userRecord = (await this.getStoredUserRecord(userId)) ?? {
        userId,
        devices: new Map(),
        createdAt: now,
        updatedAt: now,
      };
      userRecord.devices.set(deviceId, record);
      userRecord.updatedAt = now;
      const user = await this.encrypt(JSON.stringify(encodeUserRecord(userRecord)), 'sesameUsers', userId);
      const addressKey = this.serializeAddress(ProtocolAddress.create(userId, deviceId));
      const session = record.session
        ? await this.encrypt(this.serializeSession(record.session), 'sessions', addressKey)
        : null;
      const invalidation = options?.senderKeyHandoffInvalidation;
      const invalidatedHash = invalidation
        ? (await this.senderKeyHandoffs.index()).recipient(invalidation)
        : undefined;
      const tx = this.db!.transaction(['sesameUsers', 'sessions', 'senderKeyHandoff'], 'readwrite');
      await commitTransaction(tx, async (writes) => {
        const handoffs = tx.objectStore('senderKeyHandoff');
        const doomedHandoffs =
          invalidatedHash === undefined
            ? []
            : await handoffs.index('by-recipient').getAllKeys(invalidatedHash);
        writes.push(tx.objectStore('sesameUsers').put({ key: userId, data: user, updatedAt: now }));
        if (session) {
          writes.push(
            tx.objectStore('sessions').put({
              key: addressKey,
              userId,
              deviceId,
              data: session,
              updatedAt: now,
            })
          );
        }
        for (const handoffKey of doomedHandoffs) writes.push(handoffs.delete(handoffKey));
      });
    });
  }

  async deleteDeviceRecord(userId: string, deviceId: number): Promise<void> {
    this.ensureInitialized();
    await withIdbUserRecordLock(this.store ?? this, userId, async () => {
      const now = Date.now();
      const userRecord = await this.getStoredUserRecord(userId);
      userRecord?.devices.delete(deviceId);
      const user =
        userRecord && userRecord.devices.size > 0
          ? await this.encrypt(
              JSON.stringify(encodeUserRecord({ ...userRecord, updatedAt: now })),
              'sesameUsers',
              userId
            )
          : null;
      const sessionKey = this.serializeAddress(ProtocolAddress.create(userId, deviceId));
      const recipientHash = (await this.senderKeyHandoffs.index()).recipient({ userId, deviceId });
      const tx = this.db!.transaction(['sesameUsers', 'sessions', 'senderKeyHandoff'], 'readwrite');
      await commitTransaction(tx, async (writes) => {
        const users = tx.objectStore('sesameUsers');
        const handoffs = tx.objectStore('senderKeyHandoff');
        const doomedHandoffs = await handoffs.index('by-recipient').getAllKeys(recipientHash);
        writes.push(tx.objectStore('sessions').delete(sessionKey));
        if (user) writes.push(users.put({ key: userId, data: user, updatedAt: now }));
        else if (userRecord) writes.push(users.delete(userId));
        for (const handoffKey of doomedHandoffs) writes.push(handoffs.delete(handoffKey));
      });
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
    const userIds: string[] = [];
    const tx = this.db!.transaction('sesameUsers', 'readonly');
    for await (const cursor of tx.store) userIds.push(cursor.key);
    return userIds;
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
    const recordKey: SenderKeyRecordId = [groupId, userId, deviceId];
    const stored = await this.db!.get('senderKeyRecords', recordKey);
    if (!stored) return null;
    return JSON.parse(await this.decrypt(stored.data, 'senderKeyRecords', JSON.stringify(recordKey)));
  }

  async deleteSenderKey(
    groupId: string,
    userId: string,
    deviceId: number,
    options?: SenderKeyRecordWriteOptions
  ): Promise<void> {
    this.ensureInitialized();
    if (!options?.deleteSenderKeyHandoffs) {
      await this.db!.delete('senderKeyRecords', [groupId, userId, deviceId]);
      return;
    }
    const groupHash = (await this.senderKeyHandoffs.index()).group(groupId);
    const tx = this.db!.transaction(['senderKeyRecords', 'senderKeyHandoff'], 'readwrite');
    await commitTransaction(tx, async (writes) => {
      const handoffs = tx.objectStore('senderKeyHandoff');
      const doomedHandoffs = await handoffs.index('by-group').getAllKeys(groupHash);
      writes.push(tx.objectStore('senderKeyRecords').delete([groupId, userId, deviceId]));
      for (const handoffKey of doomedHandoffs) writes.push(handoffs.delete(handoffKey));
    });
  }

  async resolveGroupForSenderKeyId(
    senderKeyId: string,
    userId: string,
    deviceId: number
  ): Promise<string | null> {
    this.ensureInitialized();
    if (!senderKeyId) return null;
    const tx = this.db!.transaction('senderKeyRecords', 'readonly');
    for await (const cursor of tx.objectStore('senderKeyRecords').index('by-sender-key-id').iterate(senderKeyId)) {
      const row = cursor.value;
      if (row.userId === userId && row.deviceId === deviceId) return row.groupId;
    }
    return null;
  }

  async getAllSenderKeysForGroup(groupId: string): Promise<SenderKeyState[]> {
    this.ensureInitialized();
    const encryptedRows: Array<{ key: SenderKeyRecordId; data: IdbEncryptedRecord }> = [];
    const tx = this.db!.transaction('senderKeyRecords', 'readonly');
    for await (const cursor of tx.objectStore('senderKeyRecords').index('by-group').iterate(groupId)) {
      encryptedRows.push({ key: cursor.value.key, data: cursor.value.data });
    }
    await tx.done;

    const states: SenderKeyState[] = [];
    for (const { key, data } of encryptedRows) {
      const record = JSON.parse(await this.decrypt(data, 'senderKeyRecords', JSON.stringify(key))) as SenderKeyState[];
      if (record[0]) states.push(record[0]);
    }
    return states;
  }

  async deleteAllSenderKeysForGroup(groupId: string): Promise<number> {
    this.ensureInitialized();
    const groupHash = (await this.senderKeyHandoffs.index()).group(groupId);
    const tx = this.db!.transaction(
      ['senderKeyRecords', 'skippedSenderKeys', 'senderKeyHandoff'],
      'readwrite'
    );
    let deleted = 0;
    await commitTransaction(tx, async (writes) => {
      const senderKeyRecords = tx.objectStore('senderKeyRecords');
      const skippedSenderKeys = tx.objectStore('skippedSenderKeys');
      const handoffs = tx.objectStore('senderKeyHandoff');
      const [recordKeys, skippedKeys, handoffKeys] = await Promise.all([
        senderKeyRecords.index('by-group').getAllKeys(groupId),
        skippedSenderKeys.index('by-group').getAllKeys(groupId),
        handoffs.index('by-group').getAllKeys(groupHash),
      ]);
      deleted = recordKeys.length;
      for (const key of recordKeys) writes.push(senderKeyRecords.delete(key));
      for (const key of skippedKeys) writes.push(skippedSenderKeys.delete(key));
      for (const key of handoffKeys) writes.push(handoffs.delete(key));
    });
    return deleted;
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
    const key: SkippedSenderKeyId = [groupId, senderId, senderDeviceId, senderKeyId, chainIndex];
    const encrypted = await this.encrypt(
      JSON.stringify(messageKey),
      'skippedSenderKeys',
      JSON.stringify(key)
    );
    await this.db!.put('skippedSenderKeys', {
      key,
      groupId,
      senderKey: [groupId, senderId, senderDeviceId],
      chainIndex,
      data: encrypted,
      createdAt: Date.now(),
    });
  }

  async getSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<SkippedSenderMessageKey | null> {
    this.ensureInitialized();
    const key: SkippedSenderKeyId = [groupId, senderId, senderDeviceId, senderKeyId, chainIndex];
    const stored = await this.db!.get('skippedSenderKeys', key);
    if (!stored) return null;
    return JSON.parse(await this.decrypt(stored.data, 'skippedSenderKeys', JSON.stringify(key)));
  }

  async deleteSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<void> {
    this.ensureInitialized();
    await this.db!.delete('skippedSenderKeys', [
      groupId,
      senderId,
      senderDeviceId,
      senderKeyId,
      chainIndex,
    ]);
  }

  async countSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number
  ): Promise<number> {
    this.ensureInitialized();
    let count = 0;
    const tx = this.db!.transaction('skippedSenderKeys', 'readonly');
    for await (const cursor of tx
      .objectStore('skippedSenderKeys')
      .index('by-sender')
      .iterate([groupId, senderId, senderDeviceId])) {
      void cursor;
      count++;
    }
    return count;
  }

  async deleteOldestSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    count: number
  ): Promise<number> {
    this.ensureInitialized();
    const matches: Array<{ key: SkippedSenderKeyId; chainIndex: number }> = [];
    const tx = this.db!.transaction('skippedSenderKeys', 'readonly');
    for await (const cursor of tx
      .objectStore('skippedSenderKeys')
      .index('by-sender')
      .iterate([groupId, senderId, senderDeviceId])) {
      matches.push({ key: cursor.primaryKey, chainIndex: cursor.value.chainIndex });
    }
    matches.sort((a, b) => a.chainIndex - b.chainIndex);
    const toDelete = matches.slice(0, count);
    await Promise.all(toDelete.map(({ key }) => this.db!.delete('skippedSenderKeys', key)));
    return toDelete.length;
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
    const metadataWrites = await Promise.all(
      metadata.map(async ({ key, value }) => {
        const storageKey = metadataStorageKey(key);
        return {
          storageKey,
          sealed: value === null ? null : await this.sealMetadataThroughStore(value, storageKey),
        };
      })
    );
    const tx = this.db!.transaction(['receiveWork', 'metadata'], 'readwrite');
    let completedWork = false;
    await commitTransaction(tx, async (writes) => {
      const records = tx.objectStore('receiveWork');
      const current = await records.get(workId);
      if (current?.revision !== expectedRevision) return;
      completedWork = true;
      const metadataStore = tx.objectStore('metadata');
      writes.push(records.delete(workId));
      for (const { storageKey, sealed } of metadataWrites) {
        writes.push(
          sealed === null ? metadataStore.delete(storageKey) : metadataStore.put(sealed, storageKey)
        );
      }
    });
    return completedWork;
  }

  // ---- Message Records ----

  async storeMessageRecord(record: MessageRecord): Promise<void> {
    this.ensureInitialized();
    const key = `${record.sessionId}:${record.timestamp}`;
    const createdAt = (await this.db!.get('messageRecords', key))?.createdAt ?? Date.now();
    const encrypted = await this.encrypt(JSON.stringify({ ...record, createdAt }), 'messageRecords', key);
    await this.db!.put('messageRecords', {
      key,
      sessionId: record.sessionId,
      timestamp: record.timestamp,
      createdAt,
      data: encrypted,
    });
  }

  async getMessageRecord(sessionId: string, timestamp: number): Promise<MessageRecord | null> {
    this.ensureInitialized();
    const key = `${sessionId}:${timestamp}`;
    const stored = await this.db!.get('messageRecords', key);
    if (!stored) return null;
    return JSON.parse(await this.decrypt(stored.data, 'messageRecords', key));
  }

  async deleteMessageRecord(sessionId: string, timestamp: number): Promise<void> {
    this.ensureInitialized();
    await this.db!.delete('messageRecords', `${sessionId}:${timestamp}`);
  }

  async deleteExpiredMessageRecords(maxAgeMs: number): Promise<number> {
    this.ensureInitialized();
    const cutoff = Date.now() - maxAgeMs;
    const matches: string[] = [];
    const tx = this.db!.transaction('messageRecords', 'readonly');
    for await (const cursor of tx.objectStore('messageRecords').index('by-created').iterate()) {
      if (cursor.value.createdAt < cutoff) matches.push(cursor.primaryKey as string);
    }
    await Promise.all(matches.map((key) => this.db!.delete('messageRecords', key)));
    return matches.length;
  }

  async clearAllMessageRecords(): Promise<number> {
    this.ensureInitialized();
    const count = await this.db!.count('messageRecords');
    await this.db!.clear('messageRecords');
    return count;
  }

  async deleteMessageRecordsForSession(sessionId: string): Promise<number> {
    this.ensureInitialized();
    const matches: string[] = [];
    const tx = this.db!.transaction('messageRecords', 'readonly');
    for await (const cursor of tx.objectStore('messageRecords').index('by-session').iterate(sessionId)) {
      matches.push(cursor.primaryKey as string);
    }
    await Promise.all(matches.map((key) => this.db!.delete('messageRecords', key)));
    return matches.length;
  }

  async rewriteMessageRecords(rewrite: (record: MessageRecord) => string | null): Promise<number> {
    this.ensureInitialized();
    const selected: Array<{ key: string; data: IdbEncryptedRecord; replacement: IdbEncryptedRecord | null }> = [];
    for (const stored of await this.db!.getAll('messageRecords')) {
      const record = JSON.parse(await this.decrypt(stored.data, 'messageRecords', stored.key)) as MessageRecord;
      const plaintext = rewrite(record);
      if (plaintext === record.plaintext) continue;
      const replacement =
        plaintext === null
          ? null
          : await this.encrypt(JSON.stringify({ ...record, plaintext }), 'messageRecords', stored.key);
      selected.push({ key: stored.key, data: stored.data, replacement });
    }
    if (selected.length === 0) return 0;

    const tx = this.db!.transaction('messageRecords', 'readwrite');
    const store = tx.objectStore('messageRecords');
    let changed = 0;
    for (const { key, data, replacement } of selected) {
      const current = await store.get(key);
      if (!current || !encryptedRecordValuesEqual(current.data, data)) continue;
      if (replacement === null) await store.delete(key);
      else await store.put({ ...current, data: replacement });
      changed++;
    }
    await tx.done;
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
    const storageKey = metadataStorageKey(key);
    return this.openMetadataValue(storageKey, await this.db!.get('metadata', storageKey));
  }

  async setMetadata(key: string, value: string): Promise<void> {
    this.ensureInitialized();
    const storageKey = metadataStorageKey(key);
    await this.db!.put('metadata', await this.sealMetadataThroughStore(value, storageKey), storageKey);
  }

  async deleteMetadata(key: string): Promise<void> {
    this.ensureInitialized();
    await this.db!.delete('metadata', metadataStorageKey(key));
  }

  async listMetadataKeys(query: MetadataKeyQuery): Promise<string[]> {
    this.ensureInitialized();
    const limit = metadataKeyLimit(query);
    const prefix = metadataStorageKey(query.prefix);
    const range =
      query.after !== undefined && query.after >= query.prefix
        ? IDBKeyRange.lowerBound(metadataStorageKey(query.after), true)
        : IDBKeyRange.lowerBound(prefix);
    const keys = await this.db!.getAllKeys('metadata', range, limit);
    const end = keys.findIndex((key) => !key.startsWith(prefix));
    return (end === -1 ? keys : keys.slice(0, end)).map((key) =>
      key.slice(metadataStorageKey('').length)
    );
  }

  async compareAndSetMetadata(
    key: string,
    expected: string | null,
    value: string | null
  ): Promise<boolean> {
    this.ensureInitialized();
    const storageKey = metadataStorageKey(key);
    const observed = await this.db!.get('metadata', storageKey);
    if ((await this.openMetadataValue(storageKey, observed)) !== expected) return false;
    const sealed = value === null ? null : await this.sealMetadataThroughStore(value, storageKey);
    const tx = this.db!.transaction('metadata', 'readwrite');
    try {
      if (!sameStoredMetadata(await tx.store.get(storageKey), observed)) {
        await tx.done;
        return false;
      }
      if (sealed === null) await tx.store.delete(storageKey);
      else await tx.store.put(sealed, storageKey);
      await tx.done;
      return true;
    } catch (error) {
      await tx.done.catch(() => undefined);
      throw error;
    }
  }

  async clearAllKeys(): Promise<void> {
    this.ensureInitialized();
    await this.db!.clear('metadata');
    await this.db!.clear('identity');
    await this.db!.clear('contacts');
    await this.db!.clear('prekeys');
    await this.db!.clear('sessions');
    await this.db!.clear('securityEvents');
    await this.db!.clear('sesameUsers');
    await this.db!.clear('senderKeyRecords');
    await this.db!.clear('skippedSenderKeys');
    await this.db!.clear('messageRecords');
    for (const name of SEND_LOG_STORE_NAMES) await this.db!.clear(name);
    await this.db!.clear('receiveWork');
    await this.db!.clear('senderKeyHandoff');

    clearRecordCipherForKey(this.databaseKey);
    this.databaseKey = await generateRandomBytes(32);
    await this.db!.put('metadata', this.databaseKey, 'databaseKey');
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
    const allPrekeys = await this.db!.getAllKeys('prekeys');
    let ecSignedPreKeys = 0;
    let ecOneTimePreKeys = 0;
    let kyberPreKeys = 0;
    let kemOneTimePreKeys = 0;

    for (const rawKey of allPrekeys) {
      if (typeof rawKey !== 'string') continue;
      if (rawKey.startsWith('signed:')) ecSignedPreKeys++;
      else if (rawKey.startsWith('one-time:')) ecOneTimePreKeys++;
      else if (rawKey.startsWith('kyber:')) kyberPreKeys++;
      else if (rawKey.startsWith('kem-one-time:')) kemOneTimePreKeys++;
    }

    return {
      sessions: await this.db!.count('sessions'),
      ecSignedPreKeys,
      ecOneTimePreKeys,
      kyberPreKeys,
      kemOneTimePreKeys,
      users: await this.db!.count('sesameUsers'),
    };
  }

  // ---- Internal Encryption & Helpers ----

  private serializeAddress(address: ProtocolAddress): string {
    return `${address.userId}.${address.deviceId}`;
  }

  private async decodeContactRecord(
    contactKey: string,
    data: IdbEncryptedRecord
  ): Promise<ContactIdentityRecord> {
    const record = JSON.parse(await this.decrypt(data, 'contacts', contactKey)) as ContactIdentityRecord;
    validateContactIdentityRecord(record);
    return record;
  }

  private serializeSession(record: SessionRecord): string {
    return this.useV2Format
      ? serializeSessionRecord(record, { binaryEncoding: 'uint8array_b64' })
      : serializeSessionRecord(record);
  }

  async encrypt(plaintext: string, storeName: string, key: string): Promise<IdbEncryptedRecord> {
    if (!this.databaseKey) throw new Error('Database key not available');
    if (this.useV2Format) {
      return encryptV2RecordBox(this.databaseKey, `idb:${storeName}`, key, plaintext);
    }
    return encryptV1RecordBytes(this.databaseKey, plaintext);
  }

  private async decrypt(
    encrypted: IdbEncryptedRecord,
    storeName: string,
    key: string
  ): Promise<string> {
    if (!this.databaseKey) throw new Error('Database key not available');
    try {
      return await decryptIdbRecord(this.databaseKey, `idb:${storeName}`, key, encrypted);
    } catch (error) {
      throw new Error(`Decryption failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  async sealMetadataValue(value: string, storageKey: string): Promise<IdbEncryptedRecord> {
    if (!this.databaseKey) throw new Error('Database key not available');
    if (this.useV2Format) {
      return encryptV2RecordBox(this.databaseKey, 'idb:metadata', storageKey, value);
    }
    const encrypted = await encryptV1RecordBytes(this.databaseKey, value);
    const sealed = new Uint8Array(1 + encrypted.length);
    sealed[0] = METADATA_CIPHER_VERSION;
    sealed.set(encrypted, 1);
    return sealed;
  }

  private sealMetadataThroughStore(value: string, storageKey: string): Promise<IdbEncryptedRecord> {
    const storeHook = this.store as unknown as {
      sealMetadataValue?: (v: string, k: string) => Promise<IdbEncryptedRecord>;
    } | null;
    return storeHook?.sealMetadataValue
      ? storeHook.sealMetadataValue(value, storageKey)
      : this.sealMetadataValue(value, storageKey);
  }

  private async openMetadataValue(storageKey: string, stored: unknown): Promise<string | null> {
    if (typeof stored === 'string') return stored;
    if (isRecordCipherV2Box(stored)) return await this.decrypt(stored, 'metadata', storageKey);
    if (!(stored instanceof Uint8Array)) return null;
    if (stored[0] !== METADATA_CIPHER_VERSION) {
      throw new Error(`Unsupported metadata cipher version ${stored[0]}`);
    }
    return await this.decrypt(stored.subarray(1), 'metadata', storageKey);
  }

  private legacyReceivedContentRows(): Parameters<typeof sweepLegacyReceivedContent>[1] {
    return {
      listKeys: async (prefix) =>
        (await this.db!.getAllKeys('metadata')).filter((key) => key.startsWith(prefix)),
      read: async (key) => {
        const value = await this.db!.get('metadata', key);
        if (value === undefined) return null;
        if (!(value instanceof Uint8Array) && !isRecordCipherV2Box(value)) {
          throw new Error('Invalid encrypted received content');
        }
        return await this.decrypt(value, 'metadata', key);
      },
      delete: async (key) => {
        await this.db!.delete('metadata', key);
      },
    };
  }
}
