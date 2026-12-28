/**
 * In-Memory `LocalStoreDriver` implementation.
 *
 * Backs `InMemorySignalProtocolStore` (composed with `LocalStoreEngine`) using
 * process-local Maps/Sets, crossing the same clone ownership boundary as
 * durable adapters and supporting `StoreFailureController` fault injection.
 */

import { generateRandomBytes } from '../../../internal/crypto/random';
import { cloneProtocolState } from '../../../internal/crypto/utils';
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
import { evaluateContactIdentityCandidate } from '../../../keys/identity';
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
import type { ProtocolAddress } from '../../../types/address';
import {
  assertCurrentSessionRecord,
  CURRENT_SESSION_RECORD_VERSION,
  SessionRecord as SessionRecordUtils,
} from '../../../types/session';
import { withSession } from '../device-record';
import type {
  AtomicCheck,
  AtomicOp,
  LocalStoreDriver,
  PreparedAtomicBatch,
  VersionedContactIdentity,
} from '../engine/driver';
import {
  assertKyberPreKeyUse,
  assertUnambiguousKyberPreKeyStore,
  createKyberPreKeyInstanceId,
  recordKyberPreKeyUse,
  recordKyberPreKeyUseById,
  type StoredKyberPreKeyInstance,
} from '../kyber-prekey-lifecycle';
import { selectMetadataKeys } from '../metadata-keys';
import { isBlockedInGroup, selectReceiveWork } from '../receive-work';
import { SenderKeyHandoffTable } from '../sender-key-handoff-table';
import { StoreFailureController, type StoreFailureOptions } from './failures';
import { MemorySendLog } from './send-log';

function cloneStored<T>(value: T): T {
  return cloneProtocolState(value);
}

export class MemoryStoreDriver implements LocalStoreDriver {
  readonly protection: LocalStoreProtection = Object.freeze({
    atRest: 'none',
    keyCustody: 'none',
  });
  readonly failures: StoreFailureController;

  readonly identityKeys = new Map<IdentityType, IdentityKeyPair>();
  private readonly registrationIds = new Map<IdentityType, number>();
  private readonly contactIdentities = new Map<string, ContactIdentityRecord>();
  private readonly ecSignedPreKeys = new Map<string, EcSignedPreKey>();
  private readonly ecOneTimePreKeys = new Map<string, EcOneTimePreKey>();
  private readonly kyberPreKeys = new Map<string, StoredKyberPreKeyInstance>();
  private readonly currentKyberPreKeyIds = new Map<IdentityType, number>();
  private readonly kemOneTimePreKeys = new Map<string, KemOneTimePreKey>();
  readonly sessionRecords = new Map<string, SessionRecord>();
  private databaseKey: Uint8Array | null = null;
  readonly sesameUserRecords = new Map<string, UserRecord>();
  readonly senderKeys = new Map<string, Map<string, Map<number, SenderKeyState>>>();
  readonly senderKeyRecords = new Map<string, SenderKeyState[]>();
  skippedSenderKeys = new Map<string, SkippedSenderMessageKey>();
  readonly messageRecords = new Map<string, MessageRecord>();
  readonly sendLog: MemorySendLog;
  readonly senderKeyHandoffs = new SenderKeyHandoffTable();
  readonly metadata = new Map<string, string>();
  readonly receiveWork = new Map<string, ReceiveWorkRecord>();

  constructor(options?: StoreFailureOptions) {
    this.failures = new StoreFailureController(options);
    this.sendLog = new MemorySendLog(this.failures);
  }

  beforeWrite(operation: string): void {
    this.failures.beforeWrite(operation);
  }

  async prepareAtomic(
    checks: readonly AtomicCheck[],
    ops: readonly AtomicOp[],
    operation?: string
  ): Promise<PreparedAtomicBatch> {
    return { checks, ops, operation };
  }

  async atomicApply(batch: PreparedAtomicBatch): Promise<void> {
    // Phase 2a: Validate EVERY precondition & stage fault-injectable steps before mutating any map.
    const kyberStates = new Map<
      string,
      { currentKeyId: number; instances: Record<string, StoredKyberPreKeyInstance> }
    >();

    for (const check of batch.checks) {
      switch (check.kind) {
        case 'contact-identity-match': {
          const contactKey = `${check.userId}:${check.identityType}`;
          const existing = this.contactIdentities.get(contactKey) ?? null;
          if (check.expectedToken !== undefined && existing !== check.expectedToken) {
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
          if (!this.ecOneTimePreKeys.has(`${check.identityType}:${check.keyId}`)) {
            throw new Error(
              'Atomic session/trust commit cannot consume a missing EC one-time prekey'
            );
          }
          break;
        }
        case 'kem-one-time-prekey-exists': {
          if (!this.kemOneTimePreKeys.has(`${check.identityType}:${check.keyId}`)) {
            throw new Error(
              'Atomic session/trust commit cannot consume a missing KEM one-time prekey'
            );
          }
          break;
        }
        case 'kyber-prekey-use-valid': {
          const key = `${check.identityType}:${check.kyberPreKeyId}`;
          const instance = this.kyberPreKeys.get(key);
          const kyberState = instance
            ? {
                currentKeyId: check.kyberPreKeyId,
                instances: { [String(check.kyberPreKeyId)]: instance },
              }
            : null;
          assertKyberPreKeyUse(kyberState, check.identityType, check);
          if (kyberState) kyberStates.set(key, kyberState);
          break;
        }
      }
    }

    // Stage skipped sender keys & fire exact legacy failure hooks before mutating live maps.
    let stagedSkipped: Map<string, SkippedSenderMessageKey> | null = null;
    for (const op of batch.ops) {
      if (op.kind === 'evict-and-put-skipped-sender-keys') {
        stagedSkipped ??= new Map(this.skippedSenderKeys);
        const prefix = this.getSkippedKeyPrefix(op.groupId, op.userId, op.deviceId);
        for (const skipped of op.keys) {
          const existing = [...stagedSkipped.keys()]
            .filter((k) => k.startsWith(prefix))
            .sort((a, b) => JSON.parse(a)[4] - JSON.parse(b)[4]);
          const count = existing.length - Math.max(0, op.maxSkippedKeys - 1);
          if (count > 0) {
            this.failures.beforeWrite('deleteOldestSkippedSenderKeys');
            for (const k of existing.slice(0, count)) stagedSkipped.delete(k);
          }
          this.failures.beforeWrite('storeSkippedSenderKey');
          stagedSkipped.set(
            this.getSkippedKeyId(
              op.groupId,
              op.userId,
              op.deviceId,
              skipped.senderKeyId,
              skipped.chainIndex
            ),
            cloneStored(skipped.messageKey)
          );
        }
      } else if (op.kind === 'delete-skipped-sender-key') {
        stagedSkipped ??= new Map(this.skippedSenderKeys);
        this.failures.beforeWrite('deleteSkippedSenderKey');
        stagedSkipped.delete(
          this.getSkippedKeyId(
            op.groupId,
            op.userId,
            op.deviceId,
            op.senderKeyId,
            op.chainIndex
          )
        );
      } else if (op.kind === 'put-receive-work') {
        this.failures.beforeWrite('putReceiveWork');
      }
    }

    // Phase 2b: Synchronous commit point — map mutations cannot fail after validation.
    for (const op of batch.ops) {
      switch (op.kind) {
        case 'put-contact-identity':
          this.contactIdentities.set(
            `${op.userId}:${op.identityType}`,
            cloneStored(op.record)
          );
          break;
        case 'put-session':
          this.sessionRecords.set(this.getAddressKey(op.address), cloneStored(op.record));
          break;
        case 'delete-sessions-for-user': {
          const sessionKeys = [...this.sessionRecords.entries()]
            .filter(([, record]) => {
              const states = [record.currentSession, ...Object.values(record.archivedSessions)];
              return states.some((state) => state?.remoteAddress?.userId === op.userId);
            })
            .map(([sessionKey]) => sessionKey);
          for (const sessionKey of sessionKeys) this.sessionRecords.delete(sessionKey);
          break;
        }
        case 'delete-ec-one-time-prekey':
          this.ecOneTimePreKeys.delete(`${op.identityType}:${op.keyId}`);
          break;
        case 'delete-kem-one-time-prekey':
          this.kemOneTimePreKeys.delete(`${op.identityType}:${op.keyId}`);
          break;
        case 'record-kyber-prekey-use': {
          const key = `${op.identityType}:${op.kyberPreKeyId}`;
          const kyberState = kyberStates.get(key) ?? null;
          recordKyberPreKeyUse(kyberState, op.identityType, op);
          break;
        }
        case 'put-receive-work':
          this.receiveWork.set(op.record.workId, cloneStored(op.record));
          break;
        case 'delete-sender-key-handoffs-for-device':
          this.senderKeyHandoffs.deleteDevice(op.device);
          break;
        case 'delete-sender-key-handoffs-for-account':
          this.senderKeyHandoffs.deleteAccount(op.userId);
          break;
        case 'delete-sender-key-handoffs-for-group':
          this.senderKeyHandoffs.deleteGroup(op.groupId);
          break;
        case 'put-sender-key-record': {
          const record = cloneStored(op.states);
          const current = cloneStored(op.states[0]!);
          if (!this.senderKeys.has(op.groupId)) this.senderKeys.set(op.groupId, new Map());
          const groupMap = this.senderKeys.get(op.groupId)!;
          if (!groupMap.has(op.userId)) groupMap.set(op.userId, new Map());
          groupMap.get(op.userId)!.set(op.deviceId, current);
          this.senderKeyRecords.set(
            this.getSenderKeyRecordKey(op.groupId, op.userId, op.deviceId),
            record
          );
          break;
        }
        case 'evict-and-put-skipped-sender-keys':
        case 'delete-skipped-sender-key':
          break;
      }
    }

    if (stagedSkipped !== null) {
      this.skippedSenderKeys = stagedSkipped;
    }
  }

  // ---- Own Identity & Registration ----
  async storeIdentityKey(keyPair: IdentityKeyPair, identityType: IdentityType): Promise<void> {
    this.identityKeys.set(identityType, cloneStored(keyPair));
  }

  async getIdentityKey(identityType: IdentityType): Promise<IdentityKeyPair | null> {
    const keyPair = this.identityKeys.get(identityType);
    return keyPair ? cloneStored(keyPair) : null;
  }

  async hasIdentityKey(identityType: IdentityType): Promise<boolean> {
    return this.identityKeys.has(identityType);
  }

  async getLocalRegistrationId(identityType: IdentityType): Promise<number> {
    return this.registrationIds.get(identityType) ?? 0;
  }

  async setLocalRegistrationId(id: number, identityType: IdentityType): Promise<void> {
    this.registrationIds.set(identityType, id);
  }

  // ---- Contact Identities ----
  async getVersionedContactIdentity(
    userId: string,
    identityType: IdentityType
  ): Promise<VersionedContactIdentity> {
    const raw = this.contactIdentities.get(`${userId}:${identityType}`) ?? null;
    return {
      record: raw ? cloneProtocolState(raw) : null,
      token: raw,
    };
  }

  async putContactIdentity(
    userId: string,
    identityType: IdentityType,
    record: ContactIdentityRecord
  ): Promise<void> {
    this.contactIdentities.set(`${userId}:${identityType}`, cloneStored(record));
  }

  // ---- PreKeys ----
  async storeEcSignedPreKey(
    signedPreKey: EcSignedPreKey,
    identityType: IdentityType
  ): Promise<void> {
    this.ecSignedPreKeys.set(`${identityType}:${signedPreKey.keyId}`, cloneStored(signedPreKey));
  }

  async getEcSignedPreKey(
    keyId: number | undefined,
    identityType: IdentityType
  ): Promise<EcSignedPreKey | null> {
    const prefix = `${identityType}:`;
    if (keyId !== undefined) {
      const preKey = this.ecSignedPreKeys.get(`${prefix}${keyId}`);
      return preKey ? cloneStored(preKey) : null;
    }
    let maxKeyId = -1;
    let result: EcSignedPreKey | null = null;
    for (const [key, value] of this.ecSignedPreKeys.entries()) {
      if (key.startsWith(prefix)) {
        const id = parseInt(key.slice(prefix.length), 10);
        if (id > maxKeyId) {
          maxKeyId = id;
          result = value;
        }
      }
    }
    return result ? cloneStored(result) : null;
  }

  async getAllEcSignedPreKeys(identityType: IdentityType): Promise<EcSignedPreKey[]> {
    const prefix = `${identityType}:`;
    const result: EcSignedPreKey[] = [];
    for (const [key, value] of this.ecSignedPreKeys.entries()) {
      if (key.startsWith(prefix)) result.push(cloneStored(value));
    }
    return result;
  }

  async removeEcSignedPreKey(keyId: number, identityType: IdentityType): Promise<void> {
    this.ecSignedPreKeys.delete(`${identityType}:${keyId}`);
  }

  async storeEcOneTimePreKeys(
    prekeys: EcOneTimePreKey[],
    identityType: IdentityType
  ): Promise<void> {
    for (const pk of prekeys) {
      this.ecOneTimePreKeys.set(`${identityType}:${pk.keyId}`, cloneStored(pk));
    }
  }

  async getEcOneTimePreKeys(identityType: IdentityType): Promise<EcOneTimePreKey[]> {
    const prefix = `${identityType}:`;
    const result: EcOneTimePreKey[] = [];
    for (const [key, value] of this.ecOneTimePreKeys.entries()) {
      if (key.startsWith(prefix)) result.push(cloneStored(value));
    }
    return result;
  }

  async removeEcOneTimePreKey(preKeyId: number, identityType: IdentityType): Promise<void> {
    this.ecOneTimePreKeys.delete(`${identityType}:${preKeyId}`);
  }

  async storeKyberPreKey(kyberPreKey: KyberPreKey, identityType: IdentityType): Promise<void> {
    const storageKey = `${identityType}:${kyberPreKey.keyId}`;
    const instanceId = await createKyberPreKeyInstanceId();
    const existing = this.kyberPreKeys.get(storageKey);
    assertUnambiguousKyberPreKeyStore(existing?.key, kyberPreKey, identityType);
    if (existing) return;
    const now = Date.now();
    const currentId = this.currentKyberPreKeyIds.get(identityType);
    if (currentId !== undefined) {
      const current = this.kyberPreKeys.get(`${identityType}:${currentId}`);
      if (current && current.replacedAt === null) current.replacedAt = now;
    }
    this.kyberPreKeys.set(storageKey, {
      instanceId,
      key: cloneStored(kyberPreKey),
      replacedAt: null,
      uses: Object.create(null),
    });
    this.currentKyberPreKeyIds.set(identityType, kyberPreKey.keyId);
  }

  async getKyberPreKey(identityType: IdentityType): Promise<KyberPreKey | null> {
    const currentId = this.currentKyberPreKeyIds.get(identityType);
    if (currentId === undefined) return null;
    const preKey = this.kyberPreKeys.get(`${identityType}:${currentId}`)?.key;
    return preKey ? cloneStored(preKey) : null;
  }

  async getKyberPreKeyById(
    keyId: number,
    identityType: IdentityType
  ): Promise<RetainedKyberPreKey | null> {
    const instance = this.kyberPreKeys.get(`${identityType}:${keyId}`);
    return instance ? { preKey: cloneStored(instance.key), instanceId: instance.instanceId } : null;
  }

  async markKyberPreKeyUsed(
    kyberPreKeyId: number,
    signedPreKeyId: number,
    baseKeyBytes: Uint8Array,
    identityType: IdentityType
  ): Promise<void> {
    const instance = this.kyberPreKeys.get(`${identityType}:${kyberPreKeyId}`);
    recordKyberPreKeyUseById(
      instance
        ? { currentKeyId: kyberPreKeyId, instances: { [String(kyberPreKeyId)]: instance } }
        : null,
      identityType,
      { kyberPreKeyId, signedPreKeyId, baseKeyBytes }
    );
  }

  async storeKemOneTimePreKeys(
    prekeys: KemOneTimePreKey[],
    identityType: IdentityType
  ): Promise<void> {
    for (const pk of prekeys) {
      this.kemOneTimePreKeys.set(`${identityType}:${pk.keyId}`, cloneStored(pk));
    }
  }

  async getKemOneTimePreKeys(identityType: IdentityType): Promise<KemOneTimePreKey[]> {
    const prefix = `${identityType}:`;
    const result: KemOneTimePreKey[] = [];
    for (const [key, value] of this.kemOneTimePreKeys.entries()) {
      if (key.startsWith(prefix)) result.push(cloneStored(value));
    }
    return result;
  }

  async getKemOneTimePreKey(
    keyId: number,
    identityType: IdentityType
  ): Promise<KemOneTimePreKey | null> {
    const preKey = this.kemOneTimePreKeys.get(`${identityType}:${keyId}`);
    return preKey ? cloneStored(preKey) : null;
  }

  async removeKemOneTimePreKey(keyId: number, identityType: IdentityType): Promise<void> {
    this.kemOneTimePreKeys.delete(`${identityType}:${keyId}`);
  }

  async getKemOneTimePreKeyCount(identityType: IdentityType): Promise<number> {
    const prefix = `${identityType}:`;
    let count = 0;
    for (const key of this.kemOneTimePreKeys.keys()) {
      if (key.startsWith(prefix)) count++;
    }
    return count;
  }

  async getEcSignedPreKeyMaxId(identityType: IdentityType): Promise<number> {
    const prefix = `${identityType}:`;
    let maxId = 0;
    for (const key of this.ecSignedPreKeys.keys()) {
      if (key.startsWith(prefix)) {
        const id = parseInt(key.slice(prefix.length), 10);
        if (id > maxId) maxId = id;
      }
    }
    return maxId;
  }

  async getKyberPreKeyMaxId(identityType: IdentityType): Promise<number> {
    const prefix = `${identityType}:`;
    let maxId = 0;
    for (const key of this.kyberPreKeys.keys()) {
      if (key.startsWith(prefix)) {
        const id = Number(key.slice(prefix.length));
        if (id > maxId) maxId = id;
      }
    }
    return maxId;
  }

  async deleteAllPreKeys(identityType: IdentityType): Promise<{
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
  }> {
    const prefix = `${identityType}:`;
    let ecSignedPreKeys = 0;
    for (const key of this.ecSignedPreKeys.keys()) {
      if (key.startsWith(prefix)) {
        this.ecSignedPreKeys.delete(key);
        ecSignedPreKeys++;
      }
    }
    let ecOneTimePreKeys = 0;
    for (const key of this.ecOneTimePreKeys.keys()) {
      if (key.startsWith(prefix)) {
        this.ecOneTimePreKeys.delete(key);
        ecOneTimePreKeys++;
      }
    }
    let kyberPreKeys = 0;
    for (const key of this.kyberPreKeys.keys()) {
      if (key.startsWith(prefix)) {
        this.kyberPreKeys.delete(key);
        kyberPreKeys++;
      }
    }
    this.currentKyberPreKeyIds.delete(identityType);
    let kemOneTimePreKeys = 0;
    for (const key of this.kemOneTimePreKeys.keys()) {
      if (key.startsWith(prefix)) {
        this.kemOneTimePreKeys.delete(key);
        kemOneTimePreKeys++;
      }
    }
    return { ecSignedPreKeys, ecOneTimePreKeys, kyberPreKeys, kemOneTimePreKeys };
  }

  // ---- Sessions ----
  private readSession(address: ProtocolAddress): SessionRecord | null {
    const key = this.getAddressKey(address);
    const record = this.sessionRecords.get(key);
    if (!record) return null;
    try {
      assertCurrentSessionRecord(record);
      return record;
    } catch {
      this.sessionRecords.delete(key);
      return null;
    }
  }

  async storeSessionRecord(address: ProtocolAddress, record: SessionRecord): Promise<void> {
    this.sessionRecords.set(this.getAddressKey(address), cloneStored(record));
  }

  async getSessionRecord(address: ProtocolAddress): Promise<SessionRecord | null> {
    const record = this.readSession(address);
    return record ? cloneStored(record) : null;
  }

  async deleteSessionRecordAndHandoffs(address: ProtocolAddress): Promise<void> {
    this.sessionRecords.delete(this.getAddressKey(address));
    this.senderKeyHandoffs.deleteDevice(address);
  }

  async archiveCurrentSessionAndInvalidateHandoffs(
    address: ProtocolAddress,
    newSession?: SessionState | null
  ): Promise<void> {
    const key = this.getAddressKey(address);
    const record = this.sessionRecords.get(key);
    this.senderKeyHandoffs.deleteDevice(address);

    if (record) {
      if (!record.archivedSessions) record.archivedSessions = {};
      SessionRecordUtils.archiveCurrent(record, newSession ? cloneStored(newSession) : null);
      if (record.metadata) record.metadata.lastSentAt = Date.now();
      this.sessionRecords.set(key, record);
    } else if (newSession) {
      this.sessionRecords.set(key, {
        currentSession: cloneStored(newSession),
        archivedSessions: {},
        version: CURRENT_SESSION_RECORD_VERSION,
      });
    }
  }

  async getSessionsForUser(userId: string): Promise<SessionRecord[]> {
    const sessions: SessionRecord[] = [];
    for (const [key, record] of this.sessionRecords.entries()) {
      if (key.startsWith(`${userId}.`) || key === userId) {
        try {
          assertCurrentSessionRecord(record);
          sessions.push(cloneStored(record));
        } catch {
          this.sessionRecords.delete(key);
        }
      }
    }
    return sessions;
  }

  async hasSession(address: ProtocolAddress): Promise<boolean> {
    return this.sessionRecords.has(this.getAddressKey(address));
  }

  async getSessionCount(): Promise<number> {
    return this.sessionRecords.size;
  }

  async clearAllSessions(): Promise<void> {
    this.sessionRecords.clear();
    this.sesameUserRecords.clear();
  }

  async getDatabaseKey(): Promise<Uint8Array> {
    if (!this.databaseKey) {
      this.failures.beforeWrite('getDatabaseKey');
      this.databaseKey = await generateRandomBytes(32);
    }
    return cloneStored(this.databaseKey);
  }

  // ---- SESAME User & Device Records ----
  async getStoredUserRecord(userId: string): Promise<UserRecord | null> {
    const stored = this.sesameUserRecords.get(userId);
    return stored ? cloneStored(stored) : null;
  }

  async getUserRecord(userId: string): Promise<UserRecord | null> {
    const stored = this.sesameUserRecords.get(userId);
    if (!stored) return null;
    const record = cloneStored(stored);
    for (const deviceId of record.devices.keys()) {
      const dev = stored.devices.get(deviceId) ?? null;
      const session = await this.getSessionRecord({ userId, deviceId });
      record.devices.set(deviceId, withSession(userId, deviceId, dev ? cloneStored(dev) : null, session)!);
    }
    return record;
  }

  async setUserRecord(userId: string, record: UserRecord): Promise<void> {
    const devices = new Map(
      Array.from(record.devices, ([deviceId, device]) => [deviceId, { ...device, session: null }])
    );
    this.sesameUserRecords.set(userId, cloneStored({ ...record, devices }));
  }

  async getStoredDeviceRecord(userId: string, deviceId: number): Promise<DeviceRecord | null> {
    const stored = this.sesameUserRecords.get(userId)?.devices.get(deviceId);
    return stored ? cloneStored(stored) : null;
  }

  async setDeviceRecord(
    userId: string,
    deviceId: number,
    record: DeviceRecord,
    options?: SetDeviceRecordOptions
  ): Promise<void> {
    if (options?.senderKeyHandoffInvalidation) {
      this.senderKeyHandoffs.deleteDevice(options.senderKeyHandoffInvalidation);
    }
    if (record.session) {
      this.sessionRecords.set(
        this.getAddressKey({ userId, deviceId }),
        cloneStored(record.session)
      );
    }
    let userRecord = this.sesameUserRecords.get(userId);
    if (!userRecord) {
      userRecord = { userId, devices: new Map(), createdAt: Date.now(), updatedAt: Date.now() };
      this.sesameUserRecords.set(userId, userRecord);
    }
    userRecord.devices.set(deviceId, cloneStored({ ...record, session: null }));
    userRecord.updatedAt = Date.now();
  }

  async deleteDeviceRecord(userId: string, deviceId: number): Promise<void> {
    this.sessionRecords.delete(this.getAddressKey({ userId, deviceId }));
    this.senderKeyHandoffs.deleteDevice({ userId, deviceId });
    const userRecord = this.sesameUserRecords.get(userId);
    if (!userRecord) return;
    userRecord.devices.delete(deviceId);
    userRecord.updatedAt = Date.now();
    if (userRecord.devices.size === 0) this.sesameUserRecords.delete(userId);
  }

  async getAllUserIds(): Promise<string[]> {
    return Array.from(this.sesameUserRecords.keys());
  }

  async getSesameDeviceIds(userId: string): Promise<number[]> {
    const userRecord = this.sesameUserRecords.get(userId);
    return userRecord ? Array.from(userRecord.devices.keys()) : [];
  }

  async expireDeviceSessions(
    userId: string,
    deviceId: number,
    now: number,
    maxRecv: number
  ): Promise<number> {
    const userRecord = this.sesameUserRecords.get(userId);
    const deviceRecord = userRecord?.devices.get(deviceId);
    const sessionRecord = this.readSession({ userId, deviceId });
    if (!userRecord || !deviceRecord || !sessionRecord) return 0;
    let deleted = 0;

    const createdAt = sessionRecord.metadata?.createdAt ?? 0;
    if (now - createdAt > maxRecv) {
      if (sessionRecord.currentSession) deleted++;
      deleted += Object.keys(sessionRecord.archivedSessions).length;
      this.sessionRecords.delete(this.getAddressKey({ userId, deviceId }));
    } else {
      const expiredKeys: string[] = [];
      for (const [baseKey, sessionState] of Object.entries(sessionRecord.archivedSessions)) {
        const sessionLastUsed = sessionState?.lastUsedAt ?? createdAt;
        if (now - sessionLastUsed > maxRecv) {
          expiredKeys.push(baseKey);
          deleted++;
        }
      }
      for (const key of expiredKeys) {
        delete sessionRecord.archivedSessions[key as keyof typeof sessionRecord.archivedSessions];
      }
    }

    deviceRecord.updatedAt = Date.now();
    userRecord.updatedAt = Date.now();
    return deleted;
  }

  // ---- Sender Keys & Skipped Sender Keys ----
  async storeSenderKey(
    groupId: string,
    userId: string,
    deviceId: number,
    state: SenderKeyState
  ): Promise<void> {
    if (!this.senderKeys.has(groupId)) this.senderKeys.set(groupId, new Map());
    const groupMap = this.senderKeys.get(groupId)!;
    if (!groupMap.has(userId)) groupMap.set(userId, new Map());
    groupMap.get(userId)!.set(deviceId, cloneStored(state));
  }

  async getSenderKey(
    groupId: string,
    userId: string,
    deviceId: number
  ): Promise<SenderKeyState | null> {
    const state = this.senderKeys.get(groupId)?.get(userId)?.get(deviceId);
    return state ? cloneStored(state) : null;
  }

  async getSenderKeyRecord(
    groupId: string,
    userId: string,
    deviceId: number
  ): Promise<SenderKeyState[] | null> {
    const record = this.senderKeyRecords.get(
      this.getSenderKeyRecordKey(groupId, userId, deviceId)
    );
    if (record) return cloneStored(record);
    const current = await this.getSenderKey(groupId, userId, deviceId);
    return current ? [current] : null;
  }

  async deleteSenderKey(
    groupId: string,
    userId: string,
    deviceId: number,
    options?: SenderKeyRecordWriteOptions
  ): Promise<void> {
    if (options?.deleteSenderKeyHandoffs) this.senderKeyHandoffs.deleteGroup(groupId);
    const groupMap = this.senderKeys.get(groupId);
    if (!groupMap) return;
    const userMap = groupMap.get(userId);
    if (!userMap) return;
    userMap.delete(deviceId);
    this.senderKeyRecords.delete(this.getSenderKeyRecordKey(groupId, userId, deviceId));
    if (userMap.size === 0) groupMap.delete(userId);
    if (groupMap.size === 0) this.senderKeys.delete(groupId);
  }

  async resolveGroupForSenderKeyId(
    senderKeyId: string,
    userId: string,
    deviceId: number
  ): Promise<string | null> {
    if (!senderKeyId) return null;
    for (const [groupId, groupMap] of this.senderKeys.entries()) {
      const state = groupMap.get(userId)?.get(deviceId);
      if (!state) continue;
      if (state.senderKeyId === senderKeyId) return groupId;
      const record = this.senderKeyRecords.get(
        this.getSenderKeyRecordKey(groupId, userId, deviceId)
      );
      if (record?.some((previous) => previous.senderKeyId === senderKeyId)) return groupId;
    }
    return null;
  }

  async getAllSenderKeysForGroup(groupId: string): Promise<SenderKeyState[]> {
    const groupMap = this.senderKeys.get(groupId);
    if (!groupMap) return [];
    const allKeys: SenderKeyState[] = [];
    for (const userMap of groupMap.values()) {
      for (const state of userMap.values()) allKeys.push(cloneStored(state));
    }
    return allKeys;
  }

  async deleteAllSenderKeysForGroup(groupId: string): Promise<number> {
    this.senderKeyHandoffs.deleteGroup(groupId);
    const skippedPrefix = this.getSkippedKeyPrefix(groupId);
    for (const key of this.skippedSenderKeys.keys()) {
      if (key.startsWith(skippedPrefix)) this.skippedSenderKeys.delete(key);
    }
    const groupMap = this.senderKeys.get(groupId);
    if (!groupMap) return 0;
    let count = 0;
    for (const [userId, userMap] of groupMap.entries()) {
      for (const deviceId of userMap.keys()) {
        this.senderKeyRecords.delete(this.getSenderKeyRecordKey(groupId, userId, deviceId));
      }
      count += userMap.size;
    }
    this.senderKeys.delete(groupId);
    return count;
  }

  async storeSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number,
    messageKey: SkippedSenderMessageKey
  ): Promise<void> {
    const key = this.getSkippedKeyId(groupId, senderId, senderDeviceId, senderKeyId, chainIndex);
    this.skippedSenderKeys.set(key, cloneStored(messageKey));
  }

  async getSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<SkippedSenderMessageKey | null> {
    const key = this.getSkippedKeyId(groupId, senderId, senderDeviceId, senderKeyId, chainIndex);
    const messageKey = this.skippedSenderKeys.get(key);
    return messageKey ? cloneStored(messageKey) : null;
  }

  async deleteSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<void> {
    const key = this.getSkippedKeyId(groupId, senderId, senderDeviceId, senderKeyId, chainIndex);
    this.skippedSenderKeys.delete(key);
  }

  async countSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number
  ): Promise<number> {
    const prefix = this.getSkippedKeyPrefix(groupId, senderId, senderDeviceId);
    let count = 0;
    for (const key of this.skippedSenderKeys.keys()) {
      if (key.startsWith(prefix)) count++;
    }
    return count;
  }

  async deleteOldestSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    count: number
  ): Promise<number> {
    const prefix = this.getSkippedKeyPrefix(groupId, senderId, senderDeviceId);
    const keysWithIndices: { key: string; chainIndex: number }[] = [];
    for (const key of this.skippedSenderKeys.keys()) {
      if (key.startsWith(prefix)) {
        const chainIndex = (JSON.parse(key) as [string, string, number, string, number])[4];
        keysWithIndices.push({ key, chainIndex });
      }
    }
    keysWithIndices.sort((a, b) => a.chainIndex - b.chainIndex);
    const toDelete = keysWithIndices.slice(0, count);
    for (const { key } of toDelete) this.skippedSenderKeys.delete(key);
    return toDelete.length;
  }

  // ---- Sender-Key Handoffs ----
  async recordSenderKeyHandoff(record: SenderKeyHandoffRecord): Promise<void> {
    this.senderKeyHandoffs.record(record);
  }

  async listSenderKeyHandoffs(
    groupId: string,
    generation: number
  ): Promise<SenderKeyHandoffRecord[]> {
    return this.senderKeyHandoffs.list(groupId, generation);
  }

  async invalidateSenderKeyHandoff(
    groupId: string,
    device: SenderKeyHandoffDevice
  ): Promise<boolean> {
    return this.senderKeyHandoffs.deleteDeviceInGroup(groupId, device);
  }

  async invalidateAccountSenderKeyHandoffs(userId: string): Promise<boolean> {
    return this.senderKeyHandoffs.deleteAccount(userId);
  }

  async listSenderKeyHandoffGroupIds(): Promise<string[]> {
    return this.senderKeyHandoffs.groupIds();
  }

  async retainSenderKeyHandoffs(groupId: string, senderKeyId: string | null): Promise<number> {
    return this.senderKeyHandoffs.retain(groupId, senderKeyId);
  }

  // ---- Receive Work ----
  async getReceiveWork(workId: string): Promise<ReceiveWorkRecord | null> {
    const value = this.receiveWork.get(workId);
    return value ? cloneStored(value) : null;
  }

  async putReceiveWork(
    record: ReceiveWorkRecord,
    expectedRevision: number | null
  ): Promise<boolean> {
    const current = this.receiveWork.get(record.workId);
    if ((current?.revision ?? null) !== expectedRevision) return false;
    this.receiveWork.set(record.workId, cloneStored(record));
    return true;
  }

  async listReceiveWork(query?: ReceiveWorkQuery): Promise<ReceiveWorkRecord[]> {
    return selectReceiveWork(this.receiveWork.values(), query).map((r) => cloneStored(r));
  }

  async receiveWorkUsage(query: { groupId?: string } = {}): Promise<ReceiveWorkUsage> {
    let items = 0;
    let bytes = 0;
    for (const record of this.receiveWork.values()) {
      if (query.groupId !== undefined && !isBlockedInGroup(record, query.groupId)) continue;
      items += 1;
      bytes += record.sizeBytes;
    }
    return { items, bytes };
  }

  async completeReceiveWork(
    workId: string,
    expectedRevision: number,
    metadata: readonly ReceiveWorkMetadataWrite[] = []
  ): Promise<boolean> {
    if (this.receiveWork.get(workId)?.revision !== expectedRevision) return false;
    this.receiveWork.delete(workId);
    for (const { key, value } of metadata) {
      if (value === null) this.metadata.delete(key);
      else this.metadata.set(key, value);
    }
    return true;
  }

  // ---- Message Records ----
  async storeMessageRecord(record: MessageRecord): Promise<void> {
    const key = `${record.sessionId}:${record.timestamp}`;
    const createdAt = this.messageRecords.get(key)?.createdAt ?? Date.now();
    this.messageRecords.set(key, cloneStored({ ...record, createdAt }));
  }

  async getMessageRecord(sessionId: string, timestamp: number): Promise<MessageRecord | null> {
    const record = this.messageRecords.get(`${sessionId}:${timestamp}`);
    return record ? cloneStored(record) : null;
  }

  async deleteMessageRecord(sessionId: string, timestamp: number): Promise<void> {
    this.messageRecords.delete(`${sessionId}:${timestamp}`);
  }

  async deleteExpiredMessageRecords(maxAgeMs: number): Promise<number> {
    const cutoff = Date.now() - maxAgeMs;
    let deleted = 0;
    for (const [key, record] of this.messageRecords.entries()) {
      if (record.createdAt < cutoff) {
        this.messageRecords.delete(key);
        deleted++;
      }
    }
    return deleted;
  }

  async clearAllMessageRecords(): Promise<number> {
    const count = this.messageRecords.size;
    this.messageRecords.clear();
    return count;
  }

  async deleteMessageRecordsForSession(sessionId: string): Promise<number> {
    let deleted = 0;
    for (const [key, record] of this.messageRecords.entries()) {
      if (record.sessionId === sessionId) {
        this.messageRecords.delete(key);
        deleted++;
      }
    }
    return deleted;
  }

  async rewriteMessageRecords(
    rewrite: (record: MessageRecord) => string | null
  ): Promise<number> {
    let changed = 0;
    for (const [key, record] of [...this.messageRecords.entries()]) {
      const plaintext = rewrite(cloneStored(record));
      if (plaintext === record.plaintext) continue;
      if (plaintext === null) this.messageRecords.delete(key);
      else this.messageRecords.set(key, { ...record, plaintext });
      changed++;
    }
    return changed;
  }

  // ---- Send Log & Resend Jobs ----
  storeSendLogEntry(
    payload: NewSendLogPayload,
    recipients: readonly SendLogDevice[]
  ): Promise<void> {
    return this.sendLog.storeSendLogEntry(payload, recipients);
  }
  appendSendLogRecipients(
    clientMessageId: string,
    recipients: readonly SendLogDevice[]
  ): Promise<void> {
    return this.sendLog.appendSendLogRecipients(clientMessageId, recipients);
  }
  markSendLogComplete(clientMessageId: string): Promise<void> {
    return this.sendLog.markSendLogComplete(clientMessageId);
  }
  getSendLogEntry(clientMessageId: string, recipient: SendLogDevice): Promise<SendLogEntry | null> {
    return this.sendLog.getSendLogEntry(clientMessageId, recipient);
  }
  findSendLogEntries(recipient: SendLogDevice, clientTimestamp: number): Promise<SendLogEntry[]> {
    return this.sendLog.findSendLogEntries(recipient, clientTimestamp);
  }
  getSendLogRecipients(clientMessageId: string): Promise<SendLogRecipient[]> {
    return this.sendLog.getSendLogRecipients(clientMessageId);
  }
  deleteSendLogRecipient(clientMessageId: string, recipient: SendLogDevice): Promise<boolean> {
    return this.sendLog.deleteSendLogRecipient(clientMessageId, recipient);
  }
  deleteSendLogRecipientsByTimestamp(
    recipient: SendLogDevice,
    clientTimestamps: readonly number[]
  ): Promise<number> {
    return this.sendLog.deleteSendLogRecipientsByTimestamp(recipient, clientTimestamps);
  }
  incrementSendLogResendCount(
    clientMessageId: string,
    recipient: SendLogDevice
  ): Promise<number | null> {
    return this.sendLog.incrementSendLogResendCount(clientMessageId, recipient);
  }
  deleteSendLogEntry(clientMessageId: string): Promise<boolean> {
    return this.sendLog.deleteSendLogEntry(clientMessageId);
  }
  deleteExpiredSendLog(maxAgeMs: number): Promise<number> {
    return this.sendLog.deleteExpiredSendLog(maxAgeMs);
  }
  clearSendLog(): Promise<number> {
    return this.sendLog.clearSendLog();
  }
  storeResendJob(job: SendLogResendJob): Promise<void> {
    return this.sendLog.storeResendJob(job);
  }
  getResendJob(jobId: string): Promise<SendLogResendJob | null> {
    return this.sendLog.getResendJob(jobId);
  }
  getPendingResendJobs(): Promise<SendLogResendJob[]> {
    return this.sendLog.getPendingResendJobs();
  }
  completeResendJob(
    jobId: string,
    state: Exclude<SendLogResendJobState, 'pending'>
  ): Promise<void> {
    return this.sendLog.completeResendJob(jobId, state);
  }

  // ---- Metadata & Account Lifecycle ----
  async getMetadata(key: string): Promise<string | null> {
    return this.metadata.get(key) ?? null;
  }

  async setMetadata(key: string, value: string): Promise<void> {
    this.metadata.set(key, value);
  }

  async deleteMetadata(key: string): Promise<void> {
    this.metadata.delete(key);
  }

  async listMetadataKeys(query: MetadataKeyQuery): Promise<string[]> {
    return selectMetadataKeys(this.metadata.keys(), query);
  }

  async compareAndSetMetadata(
    key: string,
    expected: string | null,
    value: string | null
  ): Promise<boolean> {
    if ((this.metadata.get(key) ?? null) !== expected) return false;
    this.failures.beforeWrite('compareAndSetMetadata');
    if (value === null) this.metadata.delete(key);
    else this.metadata.set(key, value);
    return true;
  }

  async clearAllKeys(): Promise<void> {
    this.identityKeys.clear();
    this.registrationIds.clear();
    this.contactIdentities.clear();
    this.ecSignedPreKeys.clear();
    this.ecOneTimePreKeys.clear();
    this.kyberPreKeys.clear();
    this.currentKyberPreKeyIds.clear();
    this.kemOneTimePreKeys.clear();
    this.sessionRecords.clear();
    this.databaseKey = null;
    this.sesameUserRecords.clear();
    this.senderKeys.clear();
    this.senderKeyRecords.clear();
    this.skippedSenderKeys.clear();
    this.messageRecords.clear();
    this.sendLog.clear();
    this.senderKeyHandoffs.clear();
    this.metadata.clear();
    this.receiveWork.clear();
  }

  async getDetailedStats(): Promise<{
    sessions: number;
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
    users: number;
  }> {
    return {
      sessions: this.sessionRecords.size,
      ecSignedPreKeys: this.ecSignedPreKeys.size,
      ecOneTimePreKeys: this.ecOneTimePreKeys.size,
      kyberPreKeys: this.kyberPreKeys.size,
      kemOneTimePreKeys: this.kemOneTimePreKeys.size,
      users: this.sesameUserRecords.size,
    };
  }

  // ---- Internal Keys ----
  private getAddressKey(address: ProtocolAddress): string {
    return `${address.userId}.${address.deviceId}`;
  }

  private getSenderKeyRecordKey(groupId: string, userId: string, deviceId: number): string {
    return JSON.stringify([groupId, userId, deviceId]);
  }

  private getSkippedKeyId(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): string {
    return JSON.stringify([groupId, senderId, senderDeviceId, senderKeyId, chainIndex]);
  }

  private getSkippedKeyPrefix(...parts: [string, ...(string | number)[]]): string {
    return `${JSON.stringify(parts).slice(0, -1)},`;
  }
}
