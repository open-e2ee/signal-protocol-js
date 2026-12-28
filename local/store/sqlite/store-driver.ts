/**
 * SQLite `LocalStoreDriver` implementation.
 *
 * Backs `SqliteSignalProtocolStore` (and all SQLite platform subclasses:
 * Node, Expo, React Native, Web SQLite) over one `SqliteExecutor` and
 * `SqliteKeyStorage`, preserving the exact SQLite v8 relational schema,
 * prepared-statement hot path, and `local/store/sqlite/web/sqlite3mc/` engine.
 */

import { bytesToBase64 } from '../../../internal/crypto/utils';
import type { SenderKeyState } from '../../../internal/protocol/sender-keys/manager';
import type { DeviceRecord, UserRecord } from '../../../internal/sesame/types';
import type {
  ContactIdentityRecord,
  EcOneTimePreKey,
  EcSignedPreKey,
  IdentityKeyPair,
  IdentityType,
  KemOneTimePreKey,
  KyberPreKey,
} from '../../../keys';
import {
  evaluateContactIdentityCandidate,
  validateContactIdentityRecord,
} from '../../../keys/identity';
import type { Logger } from '../../../logger';
import type {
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
} from '../../../types';
import { ProtocolAddress } from '../../../types/address';
import { withSession } from '../device-record';
import type {
  AtomicCheck,
  AtomicOp,
  LocalStoreDriver,
  PreparedAtomicBatch,
  VersionedContactIdentity,
} from '../engine/driver';
import type { SqliteExecutor } from './driver';
import { SqliteKeyStorage } from './key-storage';
import { writeReceiveWork } from './key-storage/receive-work';
import * as handoffs from './key-storage/sender-key-handoff';
import {
  ReusedBaseKeyError,
  buildContactIdentityId,
  countSkippedSenderKeys,
  createSenderKey,
  deleteOldestSkippedSenderKeys,
  deleteSenderKey,
  deleteSenderKeysByGroup,
  deleteSesameDevice,
  deleteSkippedSenderKey,
  findGroupBySenderKeyId,
  getContactIdentity as modelGetContactIdentity,
  getEcOneTimePreKeyByKeyId,
  getKyberOneTimePreKeyByKeyId,
  getSenderKey,
  getSenderKeysByGroup,
  getSesameUserIds,
  getSesameUserRecord,
  getSessionRecordsByIds,
  getSkippedSenderKey,
  saveContactIdentity as modelSaveContactIdentity,
  saveSesameDevice,
  saveSesameUserRecord,
  serializeSessionRecord,
  storeSkippedSenderKey,
} from './models';
import { resolveSqliteSessionBinaryEncoding } from './schema-version';

interface PreparedSqliteState {
  readonly serializedSessions: Map<number, string>;
}

export class SqliteStoreDriver implements LocalStoreDriver {
  readonly protection: LocalStoreProtection;
  readonly deviceSessionUsesDirectSessionStore = true;
  readonly swallowSweepErrors = true;
  readonly storage: SqliteKeyStorage;
  private logger: Required<Logger>;

  constructor(
    db: SqliteExecutor,
    protection: LocalStoreProtection,
    logger: Required<Logger>
  ) {
    this.protection = protection;
    this.logger = logger;
    this.storage = new SqliteKeyStorage(db, { logger });
  }

  get db(): SqliteExecutor {
    return this.storage.db;
  }

  setLogger(logger: Required<Logger>): void {
    this.logger = logger;
    this.storage.setLogger(logger);
  }

  private inTransaction<T>(
    operation: (storage: SqliteKeyStorage, tx: SqliteExecutor) => Promise<T>
  ): Promise<T> {
    return this.db.transaction((tx) =>
      operation(new SqliteKeyStorage(tx, { logger: this.logger }), tx)
    );
  }

  async prepareAtomic(
    checks: readonly AtomicCheck[],
    ops: readonly AtomicOp[],
    operation?: string
  ): Promise<PreparedAtomicBatch> {
    const serializedSessions = new Map<number, string>();
    const needsEncoding = ops.some((op) => op.kind === 'put-session');
    if (needsEncoding) {
      const binaryEncoding = await resolveSqliteSessionBinaryEncoding(this.db);
      for (let i = 0; i < ops.length; i++) {
        const op = ops[i]!;
        if (op.kind === 'put-session') {
          serializedSessions.set(i, serializeSessionRecord(op.record, { binaryEncoding }));
        }
      }
    }
    const driverState: PreparedSqliteState = { serializedSessions };
    return { checks, ops, operation, driverState };
  }

  async atomicApply(batch: PreparedAtomicBatch): Promise<void> {
    const state = batch.driverState as PreparedSqliteState | undefined;
    const now = Date.now();

    await this.db.transaction(async (tx) => {
      const kyberParentIds = new Map<string, { rowId: number; baseKey: string }>();

      // Phase 2a: Re-verify every precondition inside the SQLite transaction.
      for (const check of batch.checks) {
        switch (check.kind) {
          case 'contact-identity-match': {
            const existing = await modelGetContactIdentity(tx, check.userId, check.identityType);
            const expectedRevision = (check.expectedToken as { revision: number } | null)?.revision;
            if (
              check.expectedToken !== undefined &&
              (existing?.revision ?? null) !== (expectedRevision ?? null)
            ) {
              throw new Error('Contact identity changed during atomic session/trust commit');
            }
            const status = evaluateContactIdentityCandidate(existing, check.expectedIdentity);
            if (status !== 'NEW' && status !== 'MATCH') {
              throw new Error(
                `Atomic session/trust commit rejected contact identity status ${status}`
              );
            }
            break;
          }
          case 'ec-one-time-prekey-exists': {
            if (!(await getEcOneTimePreKeyByKeyId(tx, check.keyId, check.identityType))) {
              throw new Error(
                'Atomic session/trust commit cannot consume a missing EC one-time prekey'
              );
            }
            break;
          }
          case 'kem-one-time-prekey-exists': {
            if (!(await getKyberOneTimePreKeyByKeyId(tx, check.keyId, check.identityType))) {
              throw new Error(
                'Atomic session/trust commit cannot consume a missing KEM one-time prekey'
              );
            }
            break;
          }
          case 'kyber-prekey-use-valid': {
            const parent = await tx.first<{ id: number }>(
              `SELECT id FROM kyber_prekeys
               WHERE identity_type = ? AND prekey_id = ? AND instance_id = ?`,
              [check.identityType, check.kyberPreKeyId, check.kyberPreKeyInstanceId]
            );
            if (!parent) {
              throw new Error(
                'Atomic session/trust commit rejected a Kyber prekey instance mismatch'
              );
            }
            const kyberBaseKey = bytesToBase64(check.baseKeyBytes);
            const reused = await tx.first<{ present: number }>(
              `SELECT 1 AS present FROM kyber_prekey_used
               WHERE kyber_prekey_row_id = ? AND signed_prekey_identity = ?
               AND signed_prekey_id = ? AND base_key = ?`,
              [parent.id, check.identityType, check.signedPreKeyId, kyberBaseKey]
            );
            if (reused) {
              throw new ReusedBaseKeyError(check.kyberPreKeyId, check.signedPreKeyId);
            }
            kyberParentIds.set(
              `${check.identityType}:${check.kyberPreKeyId}:${check.kyberPreKeyInstanceId}`,
              { rowId: parent.id, baseKey: kyberBaseKey }
            );
            break;
          }
        }
      }

      // Phase 2b: Apply every write inside the same SQLite transaction.
      for (let i = 0; i < batch.ops.length; i++) {
        const op = batch.ops[i]!;
        switch (op.kind) {
          case 'put-contact-identity':
            validateContactIdentityRecord(op.record);
            await modelSaveContactIdentity(tx, op.userId, op.record, op.identityType);
            break;
          case 'put-session': {
            const sessionId = ProtocolAddress.toString(op.address);
            const serialized =
              state?.serializedSessions.get(i) ?? serializeSessionRecord(op.record);
            await tx.run(
              `INSERT INTO sessions (session_id, identity_type, record, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(session_id) DO UPDATE SET
                 identity_type = excluded.identity_type,
                 record = excluded.record,
                 updated_at = excluded.updated_at`,
              [sessionId, op.contactIdentityType, serialized, now, now]
            );
            break;
          }
          case 'delete-sessions-for-user': {
            const sessions = await tx.all<{ sessionId: string }>(
              'SELECT session_id AS sessionId FROM sessions'
            );
            for (const session of sessions) {
              let parsed: ProtocolAddress;
              try {
                parsed = ProtocolAddress.parse(session.sessionId);
              } catch {
                continue;
              }
              if (parsed.userId === op.userId) {
                await tx.run('DELETE FROM sessions WHERE session_id = ?', [session.sessionId]);
              }
            }
            break;
          }
          case 'delete-ec-one-time-prekey':
            await tx.run(
              'DELETE FROM ec_one_time_prekeys WHERE identity_type = ? AND prekey_id = ?',
              [op.identityType, op.keyId]
            );
            break;
          case 'delete-kem-one-time-prekey':
            await tx.run(
              'DELETE FROM kyber_one_time_prekeys WHERE identity_type = ? AND prekey_id = ?',
              [op.identityType, op.keyId]
            );
            break;
          case 'record-kyber-prekey-use': {
            const key = `${op.identityType}:${op.kyberPreKeyId}:${op.kyberPreKeyInstanceId}`;
            const cached = kyberParentIds.get(key);
            if (!cached) {
              throw new Error(
                'Atomic session/trust commit rejected a Kyber prekey instance mismatch'
              );
            }
            await tx.run(
              `INSERT INTO kyber_prekey_used
               (kyber_prekey_row_id, signed_prekey_identity, signed_prekey_id, base_key)
               VALUES (?, ?, ?, ?)`,
              [cached.rowId, op.identityType, op.signedPreKeyId, cached.baseKey]
            );
            break;
          }
          case 'put-receive-work':
            await writeReceiveWork(tx, op.record);
            break;
          case 'delete-sender-key-handoffs-for-device':
            await handoffs.deleteDeviceSenderKeyHandoffs(tx, op.device);
            break;
          case 'delete-sender-key-handoffs-for-account':
            await handoffs.deleteAccountSenderKeyHandoffs(tx, op.userId);
            break;
          case 'delete-sender-key-handoffs-for-group':
            await handoffs.deleteGroupSenderKeyHandoffs(tx, op.groupId);
            break;
          case 'put-sender-key-record':
            await createSenderKey({
              groupId: op.groupId,
              senderId: op.userId,
              deviceId: op.deviceId,
              states: op.states,
            }).save(tx);
            break;
          case 'evict-and-put-skipped-sender-keys':
            for (const skipped of op.keys) {
              const count = await countSkippedSenderKeys(tx, op.groupId, op.userId, op.deviceId);
              const excess = count - Math.max(0, op.maxSkippedKeys - 1);
              if (excess > 0) {
                await deleteOldestSkippedSenderKeys(
                  tx,
                  op.groupId,
                  op.userId,
                  op.deviceId,
                  excess
                );
              }
              await storeSkippedSenderKey(
                tx,
                op.groupId,
                op.userId,
                op.deviceId,
                skipped.senderKeyId,
                skipped.chainIndex,
                skipped.messageKey
              );
            }
            break;
          case 'delete-skipped-sender-key':
            await deleteSkippedSenderKey(
              tx,
              op.groupId,
              op.userId,
              op.deviceId,
              op.senderKeyId,
              op.chainIndex
            );
            break;
        }
      }
    });
  }

  // ---- Own Identity & Registration ----
  storeIdentityKey(keyPair: IdentityKeyPair, identityType: IdentityType): Promise<void> {
    return this.storage.storeIdentityKey(keyPair, identityType);
  }
  getIdentityKey(identityType: IdentityType): Promise<IdentityKeyPair | null> {
    return this.storage.getIdentityKey(identityType);
  }
  hasIdentityKey(identityType: IdentityType): Promise<boolean> {
    return this.storage.hasIdentityKey(identityType);
  }
  getLocalRegistrationId(identityType: IdentityType): Promise<number> {
    return this.storage.getLocalRegistrationId(identityType);
  }
  setLocalRegistrationId(id: number, identityType: IdentityType): Promise<void> {
    return this.storage.setLocalRegistrationId(id, identityType);
  }

  // ---- Contact Identities ----
  async getVersionedContactIdentity(
    userId: string,
    identityType: IdentityType
  ): Promise<VersionedContactIdentity> {
    const record = await modelGetContactIdentity(this.db, userId, identityType);
    return {
      record,
      token: record ? { revision: record.revision } : null,
    };
  }

  async putContactIdentity(
    userId: string,
    identityType: IdentityType,
    record: ContactIdentityRecord
  ): Promise<void> {
    validateContactIdentityRecord(record);
    const recipientId = buildContactIdentityId(userId, identityType);
    await this.db.run(
      `INSERT OR REPLACE INTO recipient_identities
         (recipient_id, identity_type, record_json, updated_at) VALUES (?, ?, ?, ?)`,
      [recipientId, identityType, JSON.stringify(record), Date.now()]
    );
  }

  // ---- PreKeys ----
  storeEcSignedPreKey(signedPreKey: EcSignedPreKey, identityType: IdentityType): Promise<void> {
    return this.storage.storeEcSignedPreKey(signedPreKey, identityType);
  }
  getEcSignedPreKey(
    keyId: number | undefined,
    identityType: IdentityType
  ): Promise<EcSignedPreKey | null> {
    return this.storage.getEcSignedPreKey(keyId, identityType);
  }
  getAllEcSignedPreKeys(identityType: IdentityType): Promise<EcSignedPreKey[]> {
    return this.storage.getAllEcSignedPreKeys(identityType);
  }
  removeEcSignedPreKey(keyId: number, identityType: IdentityType): Promise<void> {
    return this.storage.removeEcSignedPreKey(keyId, identityType);
  }
  storeEcOneTimePreKeys(prekeys: EcOneTimePreKey[], identityType: IdentityType): Promise<void> {
    return this.storage.storeEcOneTimePreKeys(prekeys, identityType);
  }
  getEcOneTimePreKeys(identityType: IdentityType): Promise<EcOneTimePreKey[]> {
    return this.storage.getEcOneTimePreKeys(identityType);
  }
  removeEcOneTimePreKey(preKeyId: number, identityType: IdentityType): Promise<void> {
    return this.storage.removeEcOneTimePreKey(preKeyId, identityType);
  }
  storeKyberPreKey(kyberPreKey: KyberPreKey, identityType: IdentityType): Promise<void> {
    return this.storage.storeKyberPreKey(kyberPreKey, identityType);
  }
  getKyberPreKey(identityType: IdentityType): Promise<KyberPreKey | null> {
    return this.storage.getKyberPreKey(identityType);
  }
  getKyberPreKeyById(
    keyId: number,
    identityType: IdentityType
  ): Promise<RetainedKyberPreKey | null> {
    return this.storage.getKyberPreKeyById(keyId, identityType);
  }
  markKyberPreKeyUsed(
    kyberPreKeyId: number,
    signedPreKeyId: number,
    baseKeyBytes: Uint8Array,
    identityType: IdentityType
  ): Promise<void> {
    return this.storage.markKyberPreKeyUsed(
      kyberPreKeyId,
      signedPreKeyId,
      baseKeyBytes,
      identityType
    );
  }
  storeKemOneTimePreKeys(prekeys: KemOneTimePreKey[], identityType: IdentityType): Promise<void> {
    return this.storage.storeKemOneTimePreKeys(prekeys, identityType);
  }
  getKemOneTimePreKeys(identityType: IdentityType): Promise<KemOneTimePreKey[]> {
    return this.storage.getKemOneTimePreKeys(identityType);
  }
  getKemOneTimePreKey(
    keyId: number,
    identityType: IdentityType
  ): Promise<KemOneTimePreKey | null> {
    return this.storage.getKemOneTimePreKey(keyId, identityType);
  }
  removeKemOneTimePreKey(keyId: number, identityType: IdentityType): Promise<void> {
    return this.storage.removeKemOneTimePreKey(keyId, identityType);
  }
  getKemOneTimePreKeyCount(identityType: IdentityType): Promise<number> {
    return this.storage.getKemOneTimePreKeyCount(identityType);
  }
  getEcSignedPreKeyMaxId(identityType: IdentityType): Promise<number> {
    return this.storage.getEcSignedPreKeyMaxId(identityType);
  }
  getKyberPreKeyMaxId(identityType: IdentityType): Promise<number> {
    return this.storage.getKyberPreKeyMaxId(identityType);
  }
  deleteAllPreKeys(identityType: IdentityType): Promise<{
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
  }> {
    return this.storage.deleteAllPreKeys(identityType);
  }

  // ---- Sessions ----
  storeSessionRecord(address: ProtocolAddress, record: SessionRecord): Promise<void> {
    return this.storage.storeSessionRecord(address, record);
  }
  getSessionRecord(address: ProtocolAddress): Promise<SessionRecord | null> {
    return this.storage.getSessionRecord(address);
  }
  deleteSessionRecordAndHandoffs(address: ProtocolAddress): Promise<void> {
    return this.inTransaction(async (storage, tx) => {
      await storage.deleteSessionRecord(address);
      await handoffs.deleteDeviceSenderKeyHandoffs(tx, address);
    });
  }
  archiveCurrentSessionAndInvalidateHandoffs(
    address: ProtocolAddress,
    newSession?: SessionState | null
  ): Promise<void> {
    return this.inTransaction(async (storage, tx) => {
      await storage.archiveCurrentSession(address, newSession ?? undefined);
      await handoffs.deleteDeviceSenderKeyHandoffs(tx, address);
    });
  }
  getSessionsForUser(userId: string): Promise<SessionRecord[]> {
    return this.storage.getSessionsForUser(userId);
  }
  hasSession(address: ProtocolAddress): Promise<boolean> {
    return this.storage.hasSession(address);
  }
  getSessionCount(): Promise<number> {
    return this.storage.getSessionCount();
  }
  clearAllSessions(): Promise<void> {
    return this.storage.clearAllSessions();
  }

  // ---- SESAME User & Device Records ----
  async getUserRecord(userId: string): Promise<UserRecord | null> {
    const record = await getSesameUserRecord(this.db, userId);
    if (!record) return null;
    if (record.devices.size === 0) return record;
    const sessionIds = Array.from(record.devices.keys(), (deviceId) => `${userId}:${deviceId}`);
    const sessions = await getSessionRecordsByIds(this.db, sessionIds);
    for (const [deviceId, device] of record.devices) {
      const session = sessions.get(`${userId}:${deviceId}`) ?? null;
      record.devices.set(deviceId, withSession(userId, deviceId, device, session)!);
    }
    return record;
  }

  setUserRecord(userId: string, record: UserRecord): Promise<void> {
    return saveSesameUserRecord(this.db, userId, record);
  }

  async getStoredDeviceRecord(userId: string, deviceId: number): Promise<DeviceRecord | null> {
    return (await getSesameUserRecord(this.db, userId))?.devices.get(deviceId) ?? null;
  }

  async setDeviceRecord(
    userId: string,
    deviceId: number,
    record: DeviceRecord,
    options?: SetDeviceRecordOptions
  ): Promise<void> {
    const invalidation = options?.senderKeyHandoffInvalidation;
    if (!invalidation) {
      await saveSesameDevice(this.db, userId, deviceId, record);
      return;
    }
    await this.db.transaction(async (tx) => {
      await saveSesameDevice(tx, userId, deviceId, record);
      await handoffs.deleteDeviceSenderKeyHandoffs(tx, invalidation);
    });
  }

  async deleteDeviceRecord(userId: string, deviceId: number): Promise<void> {
    await this.db.transaction(async (tx) => {
      await deleteSesameDevice(tx, userId, deviceId);
      await handoffs.deleteDeviceSenderKeyHandoffs(tx, { userId, deviceId });
    });
  }

  getAllUserIds(): Promise<string[]> {
    return getSesameUserIds(this.db);
  }

  async getSesameDeviceIds(userId: string): Promise<number[]> {
    const record = await getSesameUserRecord(this.db, userId);
    return record ? Array.from(record.devices.keys()) : [];
  }

  // ---- Sender Keys & Skipped Sender Keys ----
  async storeSenderKey(
    groupId: string,
    userId: string,
    deviceId: number,
    state: SenderKeyState
  ): Promise<void> {
    await createSenderKey({ groupId, senderId: userId, deviceId, states: [state] }).save(this.db);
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
    const row = await getSenderKey(this.db, groupId, userId, deviceId);
    if (!row) return null;
    const states = row.states;
    if (states.length === 0) {
      this.logger.warn('Corrupted sender key record', { groupId, userId, deviceId });
      return null;
    }
    return states;
  }

  async deleteSenderKey(
    groupId: string,
    userId: string,
    deviceId: number,
    options?: SenderKeyRecordWriteOptions
  ): Promise<void> {
    if (!options?.deleteSenderKeyHandoffs) {
      await deleteSenderKey(this.db, groupId, userId, deviceId);
      return;
    }
    await this.db.transaction(async (tx) => {
      await deleteSenderKey(tx, groupId, userId, deviceId);
      await handoffs.deleteGroupSenderKeyHandoffs(tx, groupId);
    });
  }

  resolveGroupForSenderKeyId(
    senderKeyId: string,
    userId: string,
    deviceId: number
  ): Promise<string | null> {
    return findGroupBySenderKeyId(this.db, senderKeyId, userId, deviceId);
  }

  async getAllSenderKeysForGroup(groupId: string): Promise<SenderKeyState[]> {
    const rows = await getSenderKeysByGroup(this.db, groupId);
    const states: SenderKeyState[] = [];
    for (const row of rows) {
      const current = row.currentState;
      if (current) states.push(current);
    }
    return states;
  }

  deleteAllSenderKeysForGroup(groupId: string): Promise<number> {
    return this.db.transaction(async (tx) => {
      const deleted = await deleteSenderKeysByGroup(tx, groupId);
      await handoffs.deleteGroupSenderKeyHandoffs(tx, groupId);
      return deleted;
    });
  }

  storeSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number,
    messageKey: SkippedSenderMessageKey
  ): Promise<void> {
    return storeSkippedSenderKey(
      this.db,
      groupId,
      senderId,
      senderDeviceId,
      senderKeyId,
      chainIndex,
      messageKey
    );
  }

  getSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<SkippedSenderMessageKey | null> {
    return getSkippedSenderKey(
      this.db,
      groupId,
      senderId,
      senderDeviceId,
      senderKeyId,
      chainIndex
    );
  }

  deleteSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<void> {
    return deleteSkippedSenderKey(
      this.db,
      groupId,
      senderId,
      senderDeviceId,
      senderKeyId,
      chainIndex
    );
  }

  countSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number
  ): Promise<number> {
    return countSkippedSenderKeys(this.db, groupId, senderId, senderDeviceId);
  }

  deleteOldestSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    count: number
  ): Promise<number> {
    return deleteOldestSkippedSenderKeys(this.db, groupId, senderId, senderDeviceId, count);
  }

  // ---- Sender-Key Handoffs ----
  recordSenderKeyHandoff(record: SenderKeyHandoffRecord): Promise<void> {
    return handoffs.recordSenderKeyHandoff(this.db, record);
  }
  listSenderKeyHandoffs(groupId: string, generation: number): Promise<SenderKeyHandoffRecord[]> {
    return handoffs.listSenderKeyHandoffs(this.db, groupId, generation);
  }
  async invalidateSenderKeyHandoff(
    groupId: string,
    device: SenderKeyHandoffDevice
  ): Promise<boolean> {
    return (await handoffs.deleteDeviceSenderKeyHandoffsInGroup(this.db, groupId, device)) > 0;
  }
  async invalidateAccountSenderKeyHandoffs(userId: string): Promise<boolean> {
    return (await handoffs.deleteAccountSenderKeyHandoffs(this.db, userId)) > 0;
  }
  listSenderKeyHandoffGroupIds(): Promise<string[]> {
    return handoffs.listSenderKeyHandoffGroupIds(this.db);
  }
  retainSenderKeyHandoffs(groupId: string, senderKeyId: string | null): Promise<number> {
    return handoffs.retainSenderKeyHandoffs(this.db, groupId, senderKeyId);
  }

  // ---- Receive Work ----
  getReceiveWork(workId: string): Promise<ReceiveWorkRecord | null> {
    return this.storage.getReceiveWork(workId);
  }
  putReceiveWork(record: ReceiveWorkRecord, expectedRevision: number | null): Promise<boolean> {
    return this.storage.putReceiveWork(record, expectedRevision);
  }
  listReceiveWork(query?: ReceiveWorkQuery): Promise<ReceiveWorkRecord[]> {
    return this.storage.listReceiveWork(query);
  }
  receiveWorkUsage(query?: { groupId?: string }): Promise<ReceiveWorkUsage> {
    return this.storage.receiveWorkUsage(query);
  }
  completeReceiveWork(
    workId: string,
    expectedRevision: number,
    metadata?: readonly ReceiveWorkMetadataWrite[]
  ): Promise<boolean> {
    return this.storage.completeReceiveWork(workId, expectedRevision, metadata);
  }

  // ---- Message Records ----
  storeMessageRecord(record: MessageRecord): Promise<void> {
    return this.storage.storeMessageRecord(record);
  }
  getMessageRecord(sessionId: string, timestamp: number): Promise<MessageRecord | null> {
    return this.storage.getMessageRecord(sessionId, timestamp);
  }
  deleteMessageRecord(sessionId: string, timestamp: number): Promise<void> {
    return this.storage.deleteMessageRecord(sessionId, timestamp);
  }
  deleteExpiredMessageRecords(maxAgeMs: number): Promise<number> {
    return this.storage.deleteExpiredMessageRecords(maxAgeMs);
  }
  clearAllMessageRecords(): Promise<number> {
    return this.storage.clearAllMessageRecords();
  }
  deleteMessageRecordsForSession(sessionId: string): Promise<number> {
    return this.storage.deleteMessageRecordsForSession(sessionId);
  }
  rewriteMessageRecords(rewrite: (record: MessageRecord) => string | null): Promise<number> {
    return this.storage.rewriteMessageRecords(rewrite);
  }

  // ---- Send Log & Resend Jobs ----
  storeSendLogEntry(
    payload: NewSendLogPayload,
    recipients: readonly SendLogDevice[]
  ): Promise<void> {
    return this.storage.storeSendLogEntry(payload, recipients);
  }
  appendSendLogRecipients(
    clientMessageId: string,
    recipients: readonly SendLogDevice[]
  ): Promise<void> {
    return this.storage.appendSendLogRecipients(clientMessageId, recipients);
  }
  markSendLogComplete(clientMessageId: string): Promise<void> {
    return this.storage.markSendLogComplete(clientMessageId);
  }
  getSendLogEntry(clientMessageId: string, recipient: SendLogDevice): Promise<SendLogEntry | null> {
    return this.storage.getSendLogEntry(clientMessageId, recipient);
  }
  findSendLogEntries(recipient: SendLogDevice, clientTimestamp: number): Promise<SendLogEntry[]> {
    return this.storage.findSendLogEntries(recipient, clientTimestamp);
  }
  getSendLogRecipients(clientMessageId: string): Promise<SendLogRecipient[]> {
    return this.storage.getSendLogRecipients(clientMessageId);
  }
  deleteSendLogRecipient(clientMessageId: string, recipient: SendLogDevice): Promise<boolean> {
    return this.storage.deleteSendLogRecipient(clientMessageId, recipient);
  }
  deleteSendLogRecipientsByTimestamp(
    recipient: SendLogDevice,
    clientTimestamps: readonly number[]
  ): Promise<number> {
    return this.storage.deleteSendLogRecipientsByTimestamp(recipient, clientTimestamps);
  }
  incrementSendLogResendCount(
    clientMessageId: string,
    recipient: SendLogDevice
  ): Promise<number | null> {
    return this.storage.incrementSendLogResendCount(clientMessageId, recipient);
  }
  deleteSendLogEntry(clientMessageId: string): Promise<boolean> {
    return this.storage.deleteSendLogEntry(clientMessageId);
  }
  deleteExpiredSendLog(maxAgeMs: number): Promise<number> {
    return this.storage.deleteExpiredSendLog(maxAgeMs);
  }
  clearSendLog(): Promise<number> {
    return this.storage.clearSendLog();
  }
  storeResendJob(job: SendLogResendJob): Promise<void> {
    return this.storage.storeResendJob(job);
  }
  getResendJob(jobId: string): Promise<SendLogResendJob | null> {
    return this.storage.getResendJob(jobId);
  }
  getPendingResendJobs(): Promise<SendLogResendJob[]> {
    return this.storage.getPendingResendJobs();
  }
  completeResendJob(
    jobId: string,
    state: Exclude<SendLogResendJobState, 'pending'>
  ): Promise<void> {
    return this.storage.completeResendJob(jobId, state);
  }

  // ---- Metadata & Account Lifecycle ----
  getMetadata(key: string): Promise<string | null> {
    return this.storage.getMetadata(key);
  }
  setMetadata(key: string, value: string): Promise<void> {
    return this.storage.setMetadata(key, value);
  }
  deleteMetadata(key: string): Promise<void> {
    return this.storage.deleteMetadata(key);
  }
  listMetadataKeys(query: MetadataKeyQuery): Promise<string[]> {
    return this.storage.listMetadataKeys(query);
  }
  compareAndSetMetadata(
    key: string,
    expected: string | null,
    value: string | null
  ): Promise<boolean> {
    return this.storage.compareAndSetMetadata(key, expected, value);
  }
  clearAllKeys(): Promise<void> {
    return this.storage.clearAllKeys();
  }
  getDetailedStats(): Promise<{
    sessions: number;
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
    users: number;
  }> {
    return this.storage.getDetailedStats();
  }
}
