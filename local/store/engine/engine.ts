/**
 * Shared Local Store Engine (`LocalStoreEngine`)
 *
 * Implements the full `SignalProtocolLocalStore` contract once over any
 * `LocalStoreDriver`, sharing contact identity trust, 2-phase atomic
 * `commitSessionTrust` & `storeSenderKeyRecord`, SESAME device-record locking
 * and expiry sweeps, and input validation across Memory, SQLite, IndexedDB,
 * and KeyValue stores.
 */

import type {
  CompositeIdentityV1,
  ContactIdentityRecord,
  EcOneTimePreKey,
  EcSignedPreKey,
  IdentityKeyPair,
  IdentityType,
  KemOneTimePreKey,
  KyberPreKey,
} from '../../../keys';
import type { SenderKeyState } from '../../../internal/protocol/sender-keys/manager';
import {
  isExpiredRemovedDevice,
  type DeviceRecord,
  type UserRecord,
} from '../../../internal/sesame/types';
import { withDeviceRecordLocks } from '../../../internal/session/record-locks';
import { writeAfterWipes } from '../../../internal/session/wipe-epoch';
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
  SenderKeyReceiveCommit,
  SenderKeyRecordWriteOptions,
  SessionRecord,
  SessionState,
  SessionTrustCommit,
  SetDeviceRecordOptions,
  SignalProtocolLocalStore,
  SkippedSenderMessageKey,
} from '../../../types';
import type { ProtocolAddress } from '../../../types/address';
import { assertCurrentSessionRecord } from '../../../types/session';
import type { IdentityKeyChange, TrustDirection } from '../../../types/trust';
import type { Base64 } from '../../../types/utils';
import { assertReceiveWork } from '../receive-work';
import { withSession } from '../device-record';
import {
  acceptContactIdentityRotationWithDriver,
  commitSessionTrustWithDriver,
  getContactIdentityWithDriver,
  isTrustedIdentityWithDriver,
  saveContactIdentityWithDriver,
  storeSenderKeyRecordWithDriver,
  unverifyContactIdentityWithDriver,
  verifyContactIdentityWithDriver,
} from './atomic-ops';
import type { LocalStoreDriver } from './driver';

function isStaleDeviceRecord(
  record: DeviceRecord,
  now: number,
  maxLatency: number,
  useUpdatedAt: boolean
): boolean {
  const hasNoSessions =
    !record.session?.currentSession &&
    Object.keys(record.session?.archivedSessions ?? {}).length === 0;
  const anchor = useUpdatedAt ? record.updatedAt : record.createdAt;
  return (
    (hasNoSessions && now - anchor > maxLatency) ||
    isExpiredRemovedDevice(record, now, maxLatency)
  );
}

/**
 * Deletes sessions inside `record` older than `maxRecv` and returns the number
 * removed. Shared by IndexedDB and KeyValue drivers.
 */
export function expireDeviceSessionsInRecord(
  record: DeviceRecord,
  now: number,
  maxRecv: number
): number {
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

function isExpiredSession(record: SessionRecord, now: number, maxRecv: number): boolean {
  const createdAt = record.metadata?.createdAt ?? now;
  return now - createdAt > maxRecv;
}

function invokePromise<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return fn();
  } catch (error) {
    return Promise.reject(error);
  }
}

const STORE_DRIVER = Symbol('localStoreDriver');

function driverOf(store: LocalStoreEngine): LocalStoreDriver {
  return (store as unknown as Record<typeof STORE_DRIVER, LocalStoreDriver>)[STORE_DRIVER];
}

export class LocalStoreEngine implements SignalProtocolLocalStore {
  readonly protection: LocalStoreProtection;

  constructor(driver: LocalStoreDriver) {
    Object.defineProperty(this, STORE_DRIVER, { value: driver });
    this.protection = driver.protection;
  }

  protected get driver(): LocalStoreDriver {
    return driverOf(this);
  }

  // ============================================================================
  // Receive Work
  // ============================================================================

  getReceiveWork(workId: string): Promise<ReceiveWorkRecord | null> {
    return driverOf(this).getReceiveWork(workId);
  }

  putReceiveWork(
    record: ReceiveWorkRecord,
    expectedRevision: number | null
  ): Promise<boolean> {
    return invokePromise(() => {
      assertReceiveWork(record);
      driverOf(this).beforeWrite?.('putReceiveWork');
      return driverOf(this).putReceiveWork(record, expectedRevision);
    });
  }

  listReceiveWork(query?: ReceiveWorkQuery): Promise<ReceiveWorkRecord[]> {
    return driverOf(this).listReceiveWork(query);
  }

  receiveWorkUsage(query?: { groupId?: string }): Promise<ReceiveWorkUsage> {
    return driverOf(this).receiveWorkUsage(query);
  }

  completeReceiveWork(
    workId: string,
    expectedRevision: number,
    metadata?: readonly ReceiveWorkMetadataWrite[]
  ): Promise<boolean> {
    return invokePromise(() => {
      driverOf(this).beforeWrite?.('completeReceiveWork');
      return driverOf(this).completeReceiveWork(workId, expectedRevision, metadata);
    });
  }

  // ============================================================================
  // Identity Key Management (Own Keys)
  // ============================================================================

  storeIdentityKey(keyPair: IdentityKeyPair, identityType?: IdentityType): Promise<void> {
    return invokePromise(() => {
      driverOf(this).beforeWrite?.('storeIdentityKey');
      return driverOf(this).storeIdentityKey(keyPair, identityType ?? 'aci');
    });
  }

  getIdentityKey(identityType?: IdentityType): Promise<IdentityKeyPair | null> {
    return driverOf(this).getIdentityKey(identityType ?? 'aci');
  }

  hasIdentityKey(identityType?: IdentityType): Promise<boolean> {
    return driverOf(this).hasIdentityKey(identityType ?? 'aci');
  }

  getLocalRegistrationId(identityType?: IdentityType): Promise<number> {
    return driverOf(this).getLocalRegistrationId(identityType ?? 'aci');
  }

  setLocalRegistrationId(id: number, identityType?: IdentityType): Promise<void> {
    return invokePromise(() => {
      driverOf(this).beforeWrite?.('setLocalRegistrationId');
      return driverOf(this).setLocalRegistrationId(id, identityType ?? 'aci');
    });
  }

  // ============================================================================
  // Identity Verification (Contact Identity Keys)
  // ============================================================================

  async saveContactIdentity(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType,
    suppliedCommitment?: Uint8Array
  ): Promise<IdentityKeyChange> {
    return saveContactIdentityWithDriver(
      this.driver,
      address,
      identity,
      identityType ?? 'aci',
      suppliedCommitment
    );
  }

  async getContactIdentity(
    address: ProtocolAddress,
    identityType?: IdentityType
  ): Promise<ContactIdentityRecord | null> {
    return getContactIdentityWithDriver(this.driver, address, identityType ?? 'aci');
  }

  async acceptContactIdentityRotation(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType,
    suppliedCommitment?: Uint8Array
  ): Promise<ContactIdentityRecord> {
    return this.acceptContactIdentityRotationAndDeleteSessions(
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
    return acceptContactIdentityRotationWithDriver(
      this.driver,
      address,
      identity,
      identityType ?? 'aci',
      suppliedCommitment
    );
  }

  async verifyContactIdentity(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType,
    suppliedCommitment?: Uint8Array
  ): Promise<ContactIdentityRecord> {
    return verifyContactIdentityWithDriver(
      this.driver,
      address,
      identity,
      identityType ?? 'aci',
      suppliedCommitment
    );
  }

  async unverifyContactIdentity(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType
  ): Promise<ContactIdentityRecord> {
    return unverifyContactIdentityWithDriver(this.driver, address, identity, identityType ?? 'aci');
  }

  async isTrustedIdentity(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    _direction: TrustDirection,
    identityType?: IdentityType
  ): Promise<boolean> {
    return isTrustedIdentityWithDriver(this.driver, address, identity, identityType ?? 'aci');
  }

  // ============================================================================
  // PreKey Management
  // ============================================================================

  async storeEcSignedPreKey(
    signedPreKey: EcSignedPreKey,
    identityType?: IdentityType
  ): Promise<void> {
    this.driver.beforeWrite?.('storeEcSignedPreKey');
    await this.driver.storeEcSignedPreKey(signedPreKey, identityType ?? 'aci');
  }

  async getEcSignedPreKey(
    keyId?: number,
    identityType?: IdentityType
  ): Promise<EcSignedPreKey | null> {
    return this.driver.getEcSignedPreKey(keyId, identityType ?? 'aci');
  }

  async getAllEcSignedPreKeys(identityType?: IdentityType): Promise<EcSignedPreKey[]> {
    return this.driver.getAllEcSignedPreKeys(identityType ?? 'aci');
  }

  async removeEcSignedPreKey(keyId: number, identityType?: IdentityType): Promise<void> {
    this.driver.beforeWrite?.('removeEcSignedPreKey');
    await this.driver.removeEcSignedPreKey(keyId, identityType ?? 'aci');
  }

  async storeEcOneTimePreKeys(
    prekeys: EcOneTimePreKey[],
    identityType?: IdentityType
  ): Promise<void> {
    this.driver.beforeWrite?.('storeEcOneTimePreKeys');
    await this.driver.storeEcOneTimePreKeys(prekeys, identityType ?? 'aci');
  }

  async getEcOneTimePreKeys(identityType?: IdentityType): Promise<EcOneTimePreKey[]> {
    return this.driver.getEcOneTimePreKeys(identityType ?? 'aci');
  }

  async removeEcOneTimePreKey(preKeyId: number, identityType?: IdentityType): Promise<void> {
    this.driver.beforeWrite?.('removeEcOneTimePreKey');
    await this.driver.removeEcOneTimePreKey(preKeyId, identityType ?? 'aci');
  }

  async storeKyberPreKey(kyberPreKey: KyberPreKey, identityType?: IdentityType): Promise<void> {
    this.driver.beforeWrite?.('storeKyberPreKey');
    await this.driver.storeKyberPreKey(kyberPreKey, identityType ?? 'aci');
  }

  async getKyberPreKey(identityType?: IdentityType): Promise<KyberPreKey | null> {
    return this.driver.getKyberPreKey(identityType ?? 'aci');
  }

  async getKyberPreKeyById(
    keyId: number,
    identityType?: IdentityType
  ): Promise<RetainedKyberPreKey | null> {
    return this.driver.getKyberPreKeyById(keyId, identityType ?? 'aci');
  }

  async markKyberPreKeyUsed(
    kyberPreKeyId: number,
    signedPreKeyId: number,
    baseKeyBytes: Uint8Array,
    identityType?: IdentityType
  ): Promise<void> {
    this.driver.beforeWrite?.('markKyberPreKeyUsed');
    await this.driver.markKyberPreKeyUsed(
      kyberPreKeyId,
      signedPreKeyId,
      baseKeyBytes,
      identityType ?? 'aci'
    );
  }

  async storeKemOneTimePreKeys(
    prekeys: KemOneTimePreKey[],
    identityType?: IdentityType
  ): Promise<void> {
    this.driver.beforeWrite?.('storeKemOneTimePreKeys');
    await this.driver.storeKemOneTimePreKeys(prekeys, identityType ?? 'aci');
  }

  async getKemOneTimePreKeys(identityType?: IdentityType): Promise<KemOneTimePreKey[]> {
    return this.driver.getKemOneTimePreKeys(identityType ?? 'aci');
  }

  async getKemOneTimePreKey(
    keyId: number,
    identityType?: IdentityType
  ): Promise<KemOneTimePreKey | null> {
    return this.driver.getKemOneTimePreKey(keyId, identityType ?? 'aci');
  }

  async removeKemOneTimePreKey(keyId: number, identityType?: IdentityType): Promise<void> {
    this.driver.beforeWrite?.('removeKemOneTimePreKey');
    await this.driver.removeKemOneTimePreKey(keyId, identityType ?? 'aci');
  }

  async getKemOneTimePreKeyCount(identityType?: IdentityType): Promise<number> {
    return this.driver.getKemOneTimePreKeyCount(identityType ?? 'aci');
  }

  // ============================================================================
  // Session Management
  // ============================================================================

  storeSessionRecord(address: ProtocolAddress, record: SessionRecord): Promise<void> {
    return invokePromise(() => {
      driverOf(this).beforeWrite?.('storeSessionRecord');
      assertCurrentSessionRecord(record);
      return driverOf(this).storeSessionRecord(address, record);
    });
  }

  commitSessionTrust(commit: SessionTrustCommit): Promise<void> {
    return commitSessionTrustWithDriver(driverOf(this), commit);
  }

  getSessionRecord(address: ProtocolAddress): Promise<SessionRecord | null> {
    return driverOf(this).getSessionRecord(address);
  }

  deleteSessionRecord(address: ProtocolAddress): Promise<void> {
    return invokePromise(() => {
      driverOf(this).beforeWrite?.('deleteSessionRecord');
      return driverOf(this).deleteSessionRecordAndHandoffs(address);
    });
  }

  archiveCurrentSession(
    address: ProtocolAddress,
    newSession?: SessionState | null
  ): Promise<void> {
    return invokePromise(() => {
      driverOf(this).beforeWrite?.('archiveCurrentSession');
      return driverOf(this).archiveCurrentSessionAndInvalidateHandoffs(address, newSession);
    });
  }

  getSessionsForUser(userId: string): Promise<SessionRecord[]> {
    return driverOf(this).getSessionsForUser(userId);
  }

  hasSession(address: ProtocolAddress): Promise<boolean> {
    return driverOf(this).hasSession(address);
  }

  getSessionCount(): Promise<number> {
    return driverOf(this).getSessionCount();
  }

  // ============================================================================
  // SESAME Multi-Device Session Management
  // ============================================================================

  async getUserRecord(userId: string): Promise<UserRecord | null> {
    const driver = driverOf(this);
    if (!driver.getStoredUserRecord) {
      return driver.getUserRecord(userId);
    }
    const record = await driver.getStoredUserRecord(userId);
    if (!record) return null;
    for (const deviceId of record.devices.keys()) {
      record.devices.set(deviceId, (await this.getDeviceRecord(userId, deviceId))!);
    }
    return record;
  }

  setUserRecord(userId: string, record: UserRecord): Promise<void> {
    return invokePromise(() => {
      driverOf(this).beforeWrite?.('setUserRecord');
      return driverOf(this).setUserRecord(userId, record);
    });
  }

  async getDeviceRecord(userId: string, deviceId: number): Promise<DeviceRecord | null> {
    const stored = await driverOf(this).getStoredDeviceRecord(userId, deviceId);
    const session = await this.getSessionRecord({ userId, deviceId });
    return withSession(userId, deviceId, stored, session);
  }

  setDeviceRecord(
    userId: string,
    deviceId: number,
    record: DeviceRecord,
    options?: SetDeviceRecordOptions
  ): Promise<void> {
    return invokePromise(() => {
      driverOf(this).beforeWrite?.('setDeviceRecord');
      if (record.session) assertCurrentSessionRecord(record.session);
      return driverOf(this).setDeviceRecord(userId, deviceId, record, options);
    });
  }

  deleteDeviceRecord(userId: string, deviceId: number): Promise<void> {
    return invokePromise(() => {
      driverOf(this).beforeWrite?.('deleteDeviceRecord');
      return driverOf(this).deleteDeviceRecord(userId, deviceId);
    });
  }

  async getDeviceSession(userId: string, deviceId: number): Promise<SessionRecord | null> {
    if (this.driver.deviceSessionUsesDirectSessionStore) {
      return this.getSessionRecord({ userId, deviceId });
    }
    const deviceRecord = await this.getDeviceRecord(userId, deviceId);
    return deviceRecord?.session ?? null;
  }

  async setDeviceSession(userId: string, deviceId: number, session: SessionRecord): Promise<void> {
    if (this.driver.deviceSessionUsesDirectSessionStore) {
      await this.storeSessionRecord({ userId, deviceId }, session);
      return;
    }
    const deviceRecord = await this.getDeviceRecord(userId, deviceId);
    if (!deviceRecord) {
      if (this.driver.setDeviceSessionIgnoresMissing) return;
      throw new Error(`Device record not found: ${userId}:${deviceId}`);
    }
    deviceRecord.session = session;
    deviceRecord.updatedAt = Date.now();
    await this.setDeviceRecord(userId, deviceId, deviceRecord);
  }

  async deleteStaleRecords(maxLatency: number): Promise<number> {
    this.driver.ensureInitialized?.();
    this.driver.beforeWrite?.('deleteStaleRecords');
    const now = Date.now();
    const useUpdatedAt = Boolean(this.driver.staleDeviceRecordUsesUpdatedAt);
    let deletedCount = 0;

    const userIds = await this.getAllUserIds();
    for (const userId of userIds) {
      const deviceIds = await this.getSesameDeviceIds(userId);
      for (const deviceId of deviceIds) {
        try {
          const deviceRecord = await this.getDeviceRecord(userId, deviceId);
          if (!deviceRecord || !isStaleDeviceRecord(deviceRecord, now, maxLatency, useUpdatedAt)) {
            continue;
          }

          const deleted = await withDeviceRecordLocks(this, userId, deviceId, () =>
            writeAfterWipes(this, async () => {
              const current = await this.getDeviceRecord(userId, deviceId);
              if (!current || !isStaleDeviceRecord(current, now, maxLatency, useUpdatedAt)) {
                return false;
              }
              await this.deleteDeviceRecord(userId, deviceId);
              return true;
            })
          );
          if (deleted) deletedCount++;
        } catch (error) {
          if (!this.driver.swallowSweepErrors) throw error;
        }
      }
    }

    return deletedCount;
  }

  async cleanupExpiredSessions(maxRecv: number): Promise<number> {
    this.driver.ensureInitialized?.();
    this.driver.beforeWrite?.('cleanupExpiredSessions');
    const now = Date.now();
    let deletedCount = 0;

    const userIds = await this.getAllUserIds();
    for (const userId of userIds) {
      const deviceIds = await this.getSesameDeviceIds(userId);
      for (const deviceId of deviceIds) {
        try {
          const address = { userId, deviceId };
          const sessionRecord = await this.getSessionRecord(address);
          if (!sessionRecord) continue;

          if (this.driver.expireDeviceSessions) {
            deletedCount += await withDeviceRecordLocks(this, userId, deviceId, () =>
              writeAfterWipes(this, () =>
                this.driver.expireDeviceSessions!(userId, deviceId, now, maxRecv)
              )
            );
            continue;
          }

          if (!isExpiredSession(sessionRecord, now, maxRecv)) continue;
          const deleted = await withDeviceRecordLocks(this, userId, deviceId, () =>
            writeAfterWipes(this, async () => {
              const current = await this.getSessionRecord(address);
              if (!current || !isExpiredSession(current, now, maxRecv)) return false;
              await this.deleteSessionRecord(address);
              return true;
            })
          );
          if (deleted) deletedCount++;
        } catch (error) {
          if (!this.driver.swallowSweepErrors) throw error;
        }
      }
    }

    return deletedCount;
  }

  async getAllUserIds(): Promise<string[]> {
    return this.driver.getAllUserIds();
  }

  async getSesameDeviceIds(userId: string): Promise<number[]> {
    return this.driver.getSesameDeviceIds(userId);
  }

  // ============================================================================
  // Sender Keys & Skipped Sender Keys
  // ============================================================================

  async storeSenderKey(
    groupId: string,
    userId: string,
    deviceId: number,
    state: SenderKeyState
  ): Promise<void> {
    this.driver.beforeWrite?.('storeSenderKey');
    await this.driver.storeSenderKey(groupId, userId, deviceId, state);
  }

  async getSenderKey(
    groupId: string,
    userId: string,
    deviceId: number
  ): Promise<SenderKeyState | null> {
    return this.driver.getSenderKey(groupId, userId, deviceId);
  }

  async storeSenderKeyRecord(
    groupId: string,
    userId: string,
    deviceId: number,
    states: SenderKeyState[],
    receive?: SenderKeyReceiveCommit,
    options?: SenderKeyRecordWriteOptions
  ): Promise<void> {
    await storeSenderKeyRecordWithDriver(
      this.driver,
      groupId,
      userId,
      deviceId,
      states,
      receive,
      options
    );
  }

  async getSenderKeyRecord(
    groupId: string,
    userId: string,
    deviceId: number
  ): Promise<SenderKeyState[] | null> {
    return this.driver.getSenderKeyRecord(groupId, userId, deviceId);
  }

  async deleteSenderKey(
    groupId: string,
    userId: string,
    deviceId: number,
    options?: SenderKeyRecordWriteOptions
  ): Promise<void> {
    this.driver.beforeWrite?.('deleteSenderKey');
    await this.driver.deleteSenderKey(groupId, userId, deviceId, options);
  }

  async resolveGroupForSenderKeyId(
    senderKeyId: string,
    userId: string,
    deviceId: number
  ): Promise<string | null> {
    return this.driver.resolveGroupForSenderKeyId(senderKeyId, userId, deviceId);
  }

  async getAllSenderKeysForGroup(groupId: string): Promise<SenderKeyState[]> {
    return this.driver.getAllSenderKeysForGroup(groupId);
  }

  async deleteAllSenderKeysForGroup(groupId: string): Promise<number> {
    this.driver.beforeWrite?.('deleteAllSenderKeysForGroup');
    return this.driver.deleteAllSenderKeysForGroup(groupId);
  }

  async storeSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number,
    messageKey: SkippedSenderMessageKey
  ): Promise<void> {
    this.driver.beforeWrite?.('storeSkippedSenderKey');
    await this.driver.storeSkippedSenderKey(
      groupId,
      senderId,
      senderDeviceId,
      senderKeyId,
      chainIndex,
      messageKey
    );
  }

  async getSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<SkippedSenderMessageKey | null> {
    return this.driver.getSkippedSenderKey(
      groupId,
      senderId,
      senderDeviceId,
      senderKeyId,
      chainIndex
    );
  }

  async deleteSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<void> {
    this.driver.beforeWrite?.('deleteSkippedSenderKey');
    await this.driver.deleteSkippedSenderKey(
      groupId,
      senderId,
      senderDeviceId,
      senderKeyId,
      chainIndex
    );
  }

  async countSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number
  ): Promise<number> {
    return this.driver.countSkippedSenderKeys(groupId, senderId, senderDeviceId);
  }

  async deleteOldestSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    count: number
  ): Promise<number> {
    this.driver.beforeWrite?.('deleteOldestSkippedSenderKeys');
    return this.driver.deleteOldestSkippedSenderKeys(groupId, senderId, senderDeviceId, count);
  }

  // ============================================================================
  // Sender-Key Handoff Ledger
  // ============================================================================

  async recordSenderKeyHandoff(record: SenderKeyHandoffRecord): Promise<void> {
    this.driver.beforeWrite?.('recordSenderKeyHandoff');
    await this.driver.recordSenderKeyHandoff(record);
  }

  async listSenderKeyHandoffs(
    groupId: string,
    generation: number
  ): Promise<SenderKeyHandoffRecord[]> {
    return this.driver.listSenderKeyHandoffs(groupId, generation);
  }

  async invalidateSenderKeyHandoff(
    groupId: string,
    device: SenderKeyHandoffDevice
  ): Promise<boolean> {
    this.driver.beforeWrite?.('invalidateSenderKeyHandoff');
    return this.driver.invalidateSenderKeyHandoff(groupId, device);
  }

  async invalidateAccountSenderKeyHandoffs(userId: string): Promise<boolean> {
    this.driver.beforeWrite?.('invalidateAccountSenderKeyHandoffs');
    return this.driver.invalidateAccountSenderKeyHandoffs(userId);
  }

  async listSenderKeyHandoffGroupIds(): Promise<string[]> {
    return this.driver.listSenderKeyHandoffGroupIds();
  }

  async retainSenderKeyHandoffs(groupId: string, senderKeyId: string | null): Promise<number> {
    this.driver.beforeWrite?.('retainSenderKeyHandoffs');
    return this.driver.retainSenderKeyHandoffs(groupId, senderKeyId);
  }

  // ============================================================================
  // Message Records
  // ============================================================================

  async storeMessageRecord(record: MessageRecord): Promise<void> {
    this.driver.beforeWrite?.('storeMessageRecord');
    await this.driver.storeMessageRecord(record);
  }

  async getMessageRecord(sessionId: string, timestamp: number): Promise<MessageRecord | null> {
    return this.driver.getMessageRecord(sessionId, timestamp);
  }

  async deleteMessageRecord(sessionId: string, timestamp: number): Promise<void> {
    this.driver.beforeWrite?.('deleteMessageRecord');
    await this.driver.deleteMessageRecord(sessionId, timestamp);
  }

  async deleteExpiredMessageRecords(maxAgeMs: number): Promise<number> {
    this.driver.beforeWrite?.('deleteExpiredMessageRecords');
    return this.driver.deleteExpiredMessageRecords(maxAgeMs);
  }

  async clearAllMessageRecords(): Promise<number> {
    this.driver.beforeWrite?.('clearAllMessageRecords');
    return this.driver.clearAllMessageRecords();
  }

  async deleteMessageRecordsForSession(sessionId: string): Promise<number> {
    this.driver.beforeWrite?.('deleteMessageRecordsForSession');
    return this.driver.deleteMessageRecordsForSession(sessionId);
  }

  async rewriteMessageRecords(
    rewrite: (record: MessageRecord) => string | null
  ): Promise<number> {
    this.driver.beforeWrite?.('rewriteMessageRecords');
    return this.driver.rewriteMessageRecords(rewrite);
  }

  // ============================================================================
  // Send Log & Resend Jobs
  // ============================================================================

  storeSendLogEntry(
    payload: NewSendLogPayload,
    recipients: readonly SendLogDevice[]
  ): Promise<void> {
    return this.driver.storeSendLogEntry(payload, recipients);
  }

  appendSendLogRecipients(
    clientMessageId: string,
    recipients: readonly SendLogDevice[]
  ): Promise<void> {
    return this.driver.appendSendLogRecipients(clientMessageId, recipients);
  }

  markSendLogComplete(clientMessageId: string): Promise<void> {
    return this.driver.markSendLogComplete(clientMessageId);
  }

  getSendLogEntry(clientMessageId: string, recipient: SendLogDevice): Promise<SendLogEntry | null> {
    return this.driver.getSendLogEntry(clientMessageId, recipient);
  }

  findSendLogEntries(recipient: SendLogDevice, clientTimestamp: number): Promise<SendLogEntry[]> {
    return this.driver.findSendLogEntries(recipient, clientTimestamp);
  }

  getSendLogRecipients(clientMessageId: string): Promise<SendLogRecipient[]> {
    return this.driver.getSendLogRecipients(clientMessageId);
  }

  deleteSendLogRecipient(clientMessageId: string, recipient: SendLogDevice): Promise<boolean> {
    return this.driver.deleteSendLogRecipient(clientMessageId, recipient);
  }

  deleteSendLogRecipientsByTimestamp(
    recipient: SendLogDevice,
    clientTimestamps: readonly number[]
  ): Promise<number> {
    return this.driver.deleteSendLogRecipientsByTimestamp(recipient, clientTimestamps);
  }

  incrementSendLogResendCount(
    clientMessageId: string,
    recipient: SendLogDevice
  ): Promise<number | null> {
    return this.driver.incrementSendLogResendCount(clientMessageId, recipient);
  }

  deleteSendLogEntry(clientMessageId: string): Promise<boolean> {
    return this.driver.deleteSendLogEntry(clientMessageId);
  }

  deleteExpiredSendLog(maxAgeMs: number): Promise<number> {
    return this.driver.deleteExpiredSendLog(maxAgeMs);
  }

  clearSendLog(): Promise<number> {
    return this.driver.clearSendLog();
  }

  storeResendJob(job: SendLogResendJob): Promise<void> {
    return this.driver.storeResendJob(job);
  }

  getResendJob(jobId: string): Promise<SendLogResendJob | null> {
    return this.driver.getResendJob(jobId);
  }

  getPendingResendJobs(): Promise<SendLogResendJob[]> {
    return this.driver.getPendingResendJobs();
  }

  completeResendJob(
    jobId: string,
    state: Exclude<SendLogResendJobState, 'pending'>
  ): Promise<void> {
    return this.driver.completeResendJob(jobId, state);
  }

  // ============================================================================
  // Metadata & Key Recovery
  // ============================================================================

  clearAllKeys(): Promise<void> {
    return invokePromise(() => {
      driverOf(this).beforeWrite?.('clearAllKeys');
      return driverOf(this).clearAllKeys();
    });
  }

  getMetadata(key: string): Promise<string | null> {
    return driverOf(this).getMetadata(key);
  }

  setMetadata(key: string, value: string): Promise<void> {
    return invokePromise(() => {
      driverOf(this).beforeWrite?.('setMetadata');
      return driverOf(this).setMetadata(key, value);
    });
  }

  deleteMetadata(key: string): Promise<void> {
    return invokePromise(() => {
      driverOf(this).beforeWrite?.('deleteMetadata');
      return driverOf(this).deleteMetadata(key);
    });
  }

  listMetadataKeys(query: MetadataKeyQuery): Promise<string[]> {
    return driverOf(this).listMetadataKeys(query);
  }

  compareAndSetMetadata(
    key: string,
    expected: string | null,
    value: string | null
  ): Promise<boolean> {
    return driverOf(this).compareAndSetMetadata(key, expected, value);
  }

  async getEcSignedPreKeyMaxId(identityType?: IdentityType): Promise<number> {
    return this.driver.getEcSignedPreKeyMaxId(identityType ?? 'aci');
  }

  async getKyberPreKeyMaxId(identityType?: IdentityType): Promise<number> {
    return this.driver.getKyberPreKeyMaxId(identityType ?? 'aci');
  }

  async deleteAllPreKeys(identityType?: IdentityType): Promise<{
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
  }> {
    this.driver.beforeWrite?.('deleteAllPreKeys');
    return this.driver.deleteAllPreKeys(identityType ?? 'aci');
  }

  async clearAllSessions(): Promise<void> {
    this.driver.beforeWrite?.('clearAllSessions');
    await this.driver.clearAllSessions();
  }

  async getDetailedStats(): Promise<{
    sessions: number;
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
    users: number;
  }> {
    return this.driver.getDetailedStats();
  }
}
