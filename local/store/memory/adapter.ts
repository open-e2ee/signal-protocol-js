/**
 * In-Memory Storage Adapter
 *
 * Storage adapter for local development.
 * Uses Map/Set for fast storage without any external dependencies.
 *
 * WARNING: All data is lost when the adapter is destroyed.
 * DO NOT use in production.
 */

import type {
  MetadataKeyQuery,
  ReceiveWorkMetadataWrite,
  ReceiveWorkQuery,
  ReceiveWorkRecord,
  ReceiveWorkUsage,
  SenderKeyReceiveCommit,
} from '../../../types';
import type {
  LocalStoreProtection,
  SignalProtocolLocalStore,
  MessageRecord,
  NewSendLogPayload,
  SendLogDevice,
  SendLogEntry,
  SendLogRecipient,
  SendLogResendJob,
  SendLogResendJobState,
  SkippedSenderMessageKey,
  SessionTrustCommit,
  SenderKeyHandoffDevice,
  SenderKeyHandoffRecord,
  SenderKeyRecordWriteOptions,
  SetDeviceRecordOptions,
} from '../../../types';
import {
  assertCurrentSessionRecord,
  CURRENT_SESSION_RECORD_VERSION,
  SessionRecord,
} from '../../../types/session';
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
  verifyContactIdentityRecord,
  validateContactIdentityRecord,
} from '../../../keys/identity';
import type { SessionState } from '../../../types';
import type { ProtocolAddress } from '../../../types/address';
import { IdentityKeyChange, TrustDirection } from '../../../types/trust';
import type { UserRecord, DeviceRecord } from '../../../types';
import { isExpiredRemovedDevice } from '../../../internal/sesame/types';
import type { SenderKeyState } from '../../../internal/protocol/sender-keys/manager';
import { generateRandomBytes } from '../../../internal/crypto/random';
import { cloneProtocolState } from '../../../internal/crypto/utils';
import { withDeviceRecordLocks } from '../../../internal/session/record-locks';
import { writeAfterWipes } from '../../../internal/session/wipe-epoch';
import { withSession } from '../device-record';
import { StoreFailureController, type StoreFailureOptions } from './failures';
import { MemorySendLog } from './send-log';
import { SenderKeyHandoffTable } from '../sender-key-handoff-table';
import { assertReceiveWork, isBlockedInGroup, selectReceiveWork } from '../receive-work';
import { selectMetadataKeys } from '../metadata-keys';
import {
  assertUnambiguousKyberPreKeyStore,
  assertKyberPreKeyUse,
  createKyberPreKeyInstanceId,
  recordKyberPreKeyUse,
  recordKyberPreKeyUseById,
  type RetainedKyberPreKey,
  type StoredKyberPreKeyInstance,
} from '../kyber-prekey-lifecycle';

export interface InMemorySignalProtocolStoreOptions {
  failures?: StoreFailureOptions;
}

/**
 * Cross the same ownership boundary as a durable adapter.
 *
 * Real stores serialize values before persistence and deserialize fresh values
 * on read. Keeping that behavior here prevents tests and examples from
 * accidentally mutating persisted protocol state through an object reference.
 */
function cloneStored<T>(value: T): T {
  return cloneProtocolState(value);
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
export {};
export class InMemorySignalProtocolStore implements SignalProtocolLocalStore {
  /** The data lives only in process memory, without encryption or a key. */
  readonly protection: LocalStoreProtection = Object.freeze({ atRest: 'none', keyCustody: 'none' });
  readonly failures: StoreFailureController;

  // Identity keys and registration IDs keyed by identityType
  private identityKeys = new Map<IdentityType, IdentityKeyPair>();
  private registrationIds = new Map<IdentityType, number>();
  private contactIdentities = new Map<string, ContactIdentityRecord>();
  /** Map of "identityType:keyId" -> EcSignedPreKey (supports looking up old prekeys) */
  private ecSignedPreKeys = new Map<string, EcSignedPreKey>();
  /** Map of "identityType:keyId" -> EcOneTimePreKey */
  private ecOneTimePreKeys = new Map<string, EcOneTimePreKey>();
  /** Retained reusable Kyber key instances, keyed by identity type and logical ID. */
  private kyberPreKeys = new Map<string, StoredKyberPreKeyInstance>();
  private currentKyberPreKeyIds = new Map<IdentityType, number>();
  /** Map of "identityType:keyId" -> KemOneTimePreKey */
  private kemOneTimePreKeys = new Map<string, KemOneTimePreKey>();
  private sessionRecords = new Map<string, SessionRecord>();
  private databaseKey: Uint8Array | null = null;

  // SESAME multi-device session management
  private sesameUserRecords = new Map<string, UserRecord>();

  // Sender Keys for group messaging (groupId -> userId -> deviceId -> SenderKeyState)
  private senderKeys = new Map<string, Map<string, Map<number, SenderKeyState>>>();

  // Sender Key Records: full state arrays (current + previous) keyed by "groupId:userId:deviceId"
  private senderKeyRecords = new Map<string, SenderKeyState[]>();

  // Skipped sender keys for out-of-order messages (composite key -> messageKey)
  // The reference implementation uses capacity-only limits (no time-based expiration)
  private skippedSenderKeys = new Map<string, SkippedSenderMessageKey>();

  // Message records for SESAME retry request support
  // Key format: "sessionId:timestamp" for primary lookup
  // Also indexed by timestamp for delivery receipt processing
  private messageRecords = new Map<string, MessageRecord>();

  // Send log: resendable group content and the persisted resend jobs
  private readonly sendLog: MemorySendLog;

  // Sender-key handoff ledger of the own sender keys
  private readonly senderKeyHandoffs = new SenderKeyHandoffTable();

  // Metadata storage
  private readonly _metadata = new Map<string, string>();
  // Receive records. A restart of the process loses them, as it loses the sessions.
  private readonly receiveWork = new Map<string, ReceiveWorkRecord>();

  async getReceiveWork(workId: string): Promise<ReceiveWorkRecord | null> {
    const value = this.receiveWork.get(workId);
    return value ? cloneStored(value) : null;
  }

  async putReceiveWork(
    record: ReceiveWorkRecord,
    expectedRevision: number | null
  ): Promise<boolean> {
    assertReceiveWork(record);
    this.failures.beforeWrite('putReceiveWork');
    const current = this.receiveWork.get(record.workId);
    if ((current?.revision ?? null) !== expectedRevision) return false;
    this.receiveWork.set(record.workId, cloneStored(record));
    return true;
  }

  async listReceiveWork(query?: ReceiveWorkQuery): Promise<ReceiveWorkRecord[]> {
    return selectReceiveWork(this.receiveWork.values(), query).map((record) =>
      cloneStored(record)
    );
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
    this.failures.beforeWrite('completeReceiveWork');
    if (this.receiveWork.get(workId)?.revision !== expectedRevision) return false;
    // One synchronous commit point: the delete and the metadata writes.
    this.receiveWork.delete(workId);
    for (const { key, value } of metadata) {
      if (value === null) this._metadata.delete(key);
      else this._metadata.set(key, value);
    }
    return true;
  }

  constructor(options: InMemorySignalProtocolStoreOptions = {}) {
    this.failures = new StoreFailureController(options.failures);
    this.sendLog = new MemorySendLog(this.failures);
  }

  // ============================================================================
  // Identity Key Management (Own Keys)
  // ============================================================================

  async storeIdentityKey(keyPair: IdentityKeyPair, identityType?: IdentityType): Promise<void> {
    this.failures.beforeWrite('storeIdentityKey');
    const it = identityType ?? 'aci';
    this.identityKeys.set(it, cloneStored(keyPair));
  }

  async getIdentityKey(identityType?: IdentityType): Promise<IdentityKeyPair | null> {
    const it = identityType ?? 'aci';
    const keyPair = this.identityKeys.get(it);
    return keyPair ? cloneStored(keyPair) : null;
  }

  async hasIdentityKey(identityType?: IdentityType): Promise<boolean> {
    const it = identityType ?? 'aci';
    return this.identityKeys.has(it);
  }

  async getLocalRegistrationId(identityType?: IdentityType): Promise<number> {
    const it = identityType ?? 'aci';
    return this.registrationIds.get(it) ?? 0;
  }

  async setLocalRegistrationId(id: number, identityType?: IdentityType): Promise<void> {
    this.failures.beforeWrite('setLocalRegistrationId');
    const it = identityType ?? 'aci';
    this.registrationIds.set(it, id);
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
    this.failures.beforeWrite('saveContactIdentity');
    const key = this.getContactIdentityKey(address, identityType);
    const existing = this.contactIdentities.get(key) ?? null;
    const status = evaluateContactIdentityCandidate(existing, identity, suppliedCommitment);
    if (status === 'NEW') {
      this.contactIdentities.set(
        key,
        cloneStored(createUnverifiedContactIdentityRecord(identity, Date.now()))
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
    const record = this.contactIdentities.get(this.getContactIdentityKey(address, identityType));
    if (!record) return null;
    validateContactIdentityRecord(record);
    return cloneProtocolState(record);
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
    this.failures.beforeWrite('acceptContactIdentityRotationAndDeleteSessions');
    const key = this.getContactIdentityKey(address, identityType);
    const existing = this.contactIdentities.get(key);
    if (!existing) throw new Error('Cannot rotate an unseen identity');
    const replacement = acceptRotation(existing, identity, Date.now(), suppliedCommitment);

    // Validate and stage every effect before mutating any live map.
    const sessionKeys = [...this.sessionRecords.entries()]
      .filter(([, record]) => {
        const states = [record.currentSession, ...Object.values(record.archivedSessions)];
        return states.some((state) => state?.remoteAddress?.userId === address.userId);
      })
      .map(([sessionKey]) => sessionKey);

    this.contactIdentities.set(key, cloneStored(replacement));
    for (const sessionKey of sessionKeys) this.sessionRecords.delete(sessionKey);
    this.senderKeyHandoffs.deleteAccount(address.userId);
    return cloneProtocolState(replacement);
  }

  async verifyContactIdentity(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType,
    suppliedCommitment?: Uint8Array
  ): Promise<ContactIdentityRecord> {
    this.failures.beforeWrite('verifyContactIdentity');
    const key = this.getContactIdentityKey(address, identityType);
    const existing = this.contactIdentities.get(key);
    if (!existing) throw new Error('Cannot verify an unseen identity');
    const verified = verifyContactIdentityRecord(
      existing,
      identity,
      Date.now(),
      suppliedCommitment
    );
    this.contactIdentities.set(key, cloneStored(verified));
    return cloneProtocolState(verified);
  }

  async unverifyContactIdentity(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType
  ): Promise<ContactIdentityRecord> {
    this.failures.beforeWrite('unverifyContactIdentity');
    const key = this.getContactIdentityKey(address, identityType);
    const existing = this.contactIdentities.get(key);
    if (!existing) throw new Error('Cannot clear the verification of an unseen identity');
    const unverified = unverifyContactIdentityRecord(existing, identity, Date.now());
    this.contactIdentities.set(key, cloneStored(unverified));
    return cloneProtocolState(unverified);
  }

  async isTrustedIdentity(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    _direction: TrustDirection,
    identityType?: IdentityType
  ): Promise<boolean> {
    const saved = this.contactIdentities.get(this.getContactIdentityKey(address, identityType));
    return (
      evaluateContactIdentityCandidate(saved ?? null, identity) !== 'CHANGED' &&
      evaluateContactIdentityCandidate(saved ?? null, identity) !== 'ROLLBACK'
    );
  }

  // ============================================================================
  // PreKey Management
  // ============================================================================

  async storeEcSignedPreKey(
    signedPreKey: EcSignedPreKey,
    identityType?: IdentityType
  ): Promise<void> {
    this.failures.beforeWrite('storeEcSignedPreKey');
    const it = identityType ?? 'aci';
    // Store by identityType:keyId (supports multiple prekeys for grace period handling)
    this.ecSignedPreKeys.set(`${it}:${signedPreKey.keyId}`, cloneStored(signedPreKey));
  }

  async getEcSignedPreKey(
    keyId?: number,
    identityType?: IdentityType
  ): Promise<EcSignedPreKey | null> {
    const it = identityType ?? 'aci';
    const prefix = `${it}:`;

    if (keyId !== undefined) {
      // Look up by specific keyId
      const preKey = this.ecSignedPreKeys.get(`${prefix}${keyId}`);
      return preKey ? cloneStored(preKey) : null;
    }
    // Return the most recent EC signed prekey (highest keyId) for this identityType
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

  async getAllEcSignedPreKeys(identityType?: IdentityType): Promise<EcSignedPreKey[]> {
    const it = identityType ?? 'aci';
    const prefix = `${it}:`;
    const result: EcSignedPreKey[] = [];
    for (const [key, value] of this.ecSignedPreKeys.entries()) {
      if (key.startsWith(prefix)) {
        result.push(cloneStored(value));
      }
    }
    return result;
  }

  async removeEcSignedPreKey(keyId: number, identityType?: IdentityType): Promise<void> {
    this.failures.beforeWrite('removeEcSignedPreKey');
    const it = identityType ?? 'aci';
    this.ecSignedPreKeys.delete(`${it}:${keyId}`);
  }

  async storeEcOneTimePreKeys(
    prekeys: EcOneTimePreKey[],
    identityType?: IdentityType
  ): Promise<void> {
    this.failures.beforeWrite('storeEcOneTimePreKeys');
    const it = identityType ?? 'aci';
    for (const pk of prekeys) {
      this.ecOneTimePreKeys.set(`${it}:${pk.keyId}`, cloneStored(pk));
    }
  }

  async getEcOneTimePreKeys(identityType?: IdentityType): Promise<EcOneTimePreKey[]> {
    const it = identityType ?? 'aci';
    const prefix = `${it}:`;
    const result: EcOneTimePreKey[] = [];
    for (const [key, value] of this.ecOneTimePreKeys.entries()) {
      if (key.startsWith(prefix)) {
        result.push(cloneStored(value));
      }
    }
    return result;
  }

  async removeEcOneTimePreKey(preKeyId: number, identityType?: IdentityType): Promise<void> {
    this.failures.beforeWrite('removeEcOneTimePreKey');
    const it = identityType ?? 'aci';
    this.ecOneTimePreKeys.delete(`${it}:${preKeyId}`);
  }

  async storeKyberPreKey(kyberPreKey: KyberPreKey, identityType?: IdentityType): Promise<void> {
    this.failures.beforeWrite('storeKyberPreKey');
    const it = identityType ?? 'aci';
    const storageKey = `${it}:${kyberPreKey.keyId}`;
    const instanceId = await createKyberPreKeyInstanceId();
    const existing = this.kyberPreKeys.get(storageKey);
    assertUnambiguousKyberPreKeyStore(existing?.key, kyberPreKey, it);
    if (existing) return;
    const now = Date.now();
    const currentId = this.currentKyberPreKeyIds.get(it);
    if (currentId !== undefined) {
      const current = this.kyberPreKeys.get(`${it}:${currentId}`);
      if (current && current.replacedAt === null) current.replacedAt = now;
    }
    this.kyberPreKeys.set(storageKey, {
      instanceId,
      key: cloneStored(kyberPreKey),
      replacedAt: null,
      uses: Object.create(null),
    });
    this.currentKyberPreKeyIds.set(it, kyberPreKey.keyId);
  }

  async getKyberPreKey(identityType?: IdentityType): Promise<KyberPreKey | null> {
    const it = identityType ?? 'aci';
    const currentId = this.currentKyberPreKeyIds.get(it);
    if (currentId === undefined) return null;
    const preKey = this.kyberPreKeys.get(`${it}:${currentId}`)?.key;
    return preKey ? cloneStored(preKey) : null;
  }

  async getKyberPreKeyById(
    keyId: number,
    identityType?: IdentityType
  ): Promise<RetainedKyberPreKey | null> {
    const it = identityType ?? 'aci';
    const instance = this.kyberPreKeys.get(`${it}:${keyId}`);
    return instance ? { preKey: cloneStored(instance.key), instanceId: instance.instanceId } : null;
  }

  async markKyberPreKeyUsed(
    kyberPreKeyId: number,
    signedPreKeyId: number,
    baseKeyBytes: Uint8Array,
    identityType?: IdentityType
  ): Promise<void> {
    this.failures.beforeWrite('markKyberPreKeyUsed');
    const it = identityType ?? 'aci';
    const instance = this.kyberPreKeys.get(`${it}:${kyberPreKeyId}`);
    recordKyberPreKeyUseById(
      instance
        ? { currentKeyId: kyberPreKeyId, instances: { [String(kyberPreKeyId)]: instance } }
        : null,
      it,
      { kyberPreKeyId, signedPreKeyId, baseKeyBytes }
    );
  }

  // ============================================================================
  // KEM One-Time PreKey Management (Per-Session Post-Quantum Forward Secrecy)
  // ============================================================================

  async storeKemOneTimePreKeys(
    prekeys: KemOneTimePreKey[],
    identityType?: IdentityType
  ): Promise<void> {
    this.failures.beforeWrite('storeKemOneTimePreKeys');
    const it = identityType ?? 'aci';
    for (const pk of prekeys) {
      this.kemOneTimePreKeys.set(`${it}:${pk.keyId}`, cloneStored(pk));
    }
  }

  async getKemOneTimePreKeys(identityType?: IdentityType): Promise<KemOneTimePreKey[]> {
    const it = identityType ?? 'aci';
    const prefix = `${it}:`;
    const result: KemOneTimePreKey[] = [];
    for (const [key, value] of this.kemOneTimePreKeys.entries()) {
      if (key.startsWith(prefix)) {
        result.push(cloneStored(value));
      }
    }
    return result;
  }

  async getKemOneTimePreKey(
    keyId: number,
    identityType?: IdentityType
  ): Promise<KemOneTimePreKey | null> {
    const it = identityType ?? 'aci';
    const preKey = this.kemOneTimePreKeys.get(`${it}:${keyId}`);
    return preKey ? cloneStored(preKey) : null;
  }

  async removeKemOneTimePreKey(keyId: number, identityType?: IdentityType): Promise<void> {
    this.failures.beforeWrite('removeKemOneTimePreKey');
    const it = identityType ?? 'aci';
    this.kemOneTimePreKeys.delete(`${it}:${keyId}`);
  }

  async getKemOneTimePreKeyCount(identityType?: IdentityType): Promise<number> {
    const it = identityType ?? 'aci';
    const prefix = `${it}:`;
    let count = 0;
    for (const key of this.kemOneTimePreKeys.keys()) {
      if (key.startsWith(prefix)) {
        count++;
      }
    }
    return count;
  }

  // ============================================================================
  // Session Management
  // ============================================================================

  /**
   * Store session record
   */
  async storeSessionRecord(address: ProtocolAddress, record: SessionRecord): Promise<void> {
    this.failures.beforeWrite('storeSessionRecord');
    assertCurrentSessionRecord(record);
    const key = this.getAddressKey(address);
    this.sessionRecords.set(key, cloneStored(record));
  }

  async commitSessionTrust(commit: SessionTrustCommit): Promise<void> {
    this.failures.beforeWrite('commitSessionTrust');
    assertCurrentSessionRecord(commit.record);
    const sessionKey = this.getAddressKey(commit.address);
    const contactKey = this.getContactIdentityKey(commit.address, commit.contactIdentityType);
    const existingContact = this.contactIdentities.get(contactKey) ?? null;
    const contactStatus = evaluateContactIdentityCandidate(existingContact, commit.contactIdentity);
    if (contactStatus !== 'NEW' && contactStatus !== 'MATCH') {
      throw new Error(
        `Atomic session/trust commit rejected contact identity status ${contactStatus}`
      );
    }
    const newContact =
      contactStatus === 'NEW'
        ? createUnverifiedContactIdentityRecord(commit.contactIdentity, Date.now())
        : null;
    const ecKey =
      commit.oneTimePreKeyId === undefined
        ? undefined
        : `${commit.localIdentityType}:${commit.oneTimePreKeyId}`;
    const kemKey =
      commit.kemOneTimePreKeyId === undefined
        ? undefined
        : `${commit.localIdentityType}:${commit.kemOneTimePreKeyId}`;
    if (ecKey && !this.ecOneTimePreKeys.has(ecKey)) {
      throw new Error('Atomic session/trust commit cannot consume a missing EC one-time prekey');
    }
    if (kemKey && !this.kemOneTimePreKeys.has(kemKey)) {
      throw new Error('Atomic session/trust commit cannot consume a missing KEM one-time prekey');
    }
    const kyberInstance = commit.kyberPreKeyUse
      ? this.kyberPreKeys.get(`${commit.localIdentityType}:${commit.kyberPreKeyUse.kyberPreKeyId}`)
      : undefined;
    const kyberState = kyberInstance
      ? {
          currentKeyId: commit.kyberPreKeyUse!.kyberPreKeyId,
          instances: { [String(commit.kyberPreKeyUse!.kyberPreKeyId)]: kyberInstance },
        }
      : null;
    if (commit.kyberPreKeyUse) {
      assertKyberPreKeyUse(kyberState, commit.localIdentityType, commit.kyberPreKeyUse);
    }
    if (commit.receiveWork) {
      assertReceiveWork(commit.receiveWork);
      this.failures.beforeWrite('putReceiveWork');
    }

    // Map mutations cannot fail after validation. This is one synchronous commit point.
    if (newContact) this.contactIdentities.set(contactKey, cloneStored(newContact));
    this.sessionRecords.set(sessionKey, cloneStored(commit.record));
    if (ecKey) this.ecOneTimePreKeys.delete(ecKey);
    if (kemKey) this.kemOneTimePreKeys.delete(kemKey);
    if (commit.kyberPreKeyUse) {
      recordKyberPreKeyUse(kyberState, commit.localIdentityType, commit.kyberPreKeyUse);
    }
    if (commit.receiveWork) {
      this.receiveWork.set(commit.receiveWork.workId, cloneStored(commit.receiveWork));
    }
    if (commit.senderKeyHandoffInvalidation) {
      this.senderKeyHandoffs.deleteDevice(commit.senderKeyHandoffInvalidation);
    }
  }

  /**
   * Get session record
   * Returns SessionRecord format for SignalProtocolLocalStore interface compatibility
   */
  async getSessionRecord(address: ProtocolAddress): Promise<SessionRecord | null> {
    const record = this.readSession(address);
    return record ? cloneStored(record) : null;
  }

  /** The stored session under an address. A session that is not current is deleted. */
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

  async deleteSessionRecord(address: ProtocolAddress): Promise<void> {
    this.failures.beforeWrite('deleteSessionRecord');
    const key = this.getAddressKey(address);
    this.sessionRecords.delete(key);
    this.senderKeyHandoffs.deleteDevice(address);
  }

  async archiveCurrentSession(
    address: ProtocolAddress,
    newSession?: SessionState | null
  ): Promise<void> {
    this.failures.beforeWrite('archiveCurrentSession');
    // Per SESAME §3.2: "previously active session is moved to the head of the inactive sessions list"
    // This preserves the old session for potential delayed message decryption
    const key = this.getAddressKey(address);
    const record = this.sessionRecords.get(key);
    this.senderKeyHandoffs.deleteDevice(address);

    if (record) {
      if (!record.archivedSessions) {
        record.archivedSessions = {};
      }
      // The record rule archives the current session, which clears its
      // pending prekey state and keeps the archive bound. The new current
      // session may be null to clear it.
      SessionRecord.archiveCurrent(record, newSession ? cloneStored(newSession) : null);
      if (record.metadata) record.metadata.lastSentAt = Date.now();
      this.sessionRecords.set(key, record);
    } else if (newSession) {
      // Create new record with just the new session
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
      // Check if key starts with userId (format: "userId.deviceId")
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
    const key = this.getAddressKey(address);
    return this.sessionRecords.has(key);
  }

  async getSessionCount(): Promise<number> {
    return this.sessionRecords.size;
  }

  // ============================================================================
  // Database Encryption
  // ============================================================================

  async getDatabaseKey(): Promise<Uint8Array> {
    if (!this.databaseKey) {
      this.failures.beforeWrite('getDatabaseKey');
      this.databaseKey = await generateRandomBytes(32);
    }
    return cloneStored(this.databaseKey);
  }

  // ============================================================================
  // SESAME Multi-Device Session Management
  // ============================================================================

  // A device's session lives only in `sessionRecords`, under its address. The
  // user record keeps each device without it, and a read joins the two, so a
  // write of a user record that was read earlier never replaces a newer session.
  async getUserRecord(userId: string): Promise<UserRecord | null> {
    const stored = this.sesameUserRecords.get(userId);
    if (!stored) return null;
    const record = cloneStored(stored);
    for (const deviceId of record.devices.keys()) {
      record.devices.set(deviceId, (await this.getDeviceRecord(userId, deviceId))!);
    }
    return record;
  }

  async setUserRecord(userId: string, record: UserRecord): Promise<void> {
    this.failures.beforeWrite('setUserRecord');
    const devices = new Map(
      Array.from(record.devices, ([deviceId, device]) => [deviceId, { ...device, session: null }])
    );
    this.sesameUserRecords.set(userId, cloneStored({ ...record, devices }));
  }

  async getDeviceRecord(userId: string, deviceId: number): Promise<DeviceRecord | null> {
    const stored = this.sesameUserRecords.get(userId)?.devices.get(deviceId);
    const session = await this.getSessionRecord({ userId, deviceId });
    return withSession(userId, deviceId, stored ? cloneStored(stored) : null, session);
  }

  async setDeviceRecord(
    userId: string,
    deviceId: number,
    record: DeviceRecord,
    options?: SetDeviceRecordOptions
  ): Promise<void> {
    this.failures.beforeWrite('setDeviceRecord');
    if (record.session) assertCurrentSessionRecord(record.session);
    if (options?.senderKeyHandoffInvalidation) {
      this.senderKeyHandoffs.deleteDevice(options.senderKeyHandoffInvalidation);
    }
    if (record.session) {
      this.sessionRecords.set(this.getAddressKey({ userId, deviceId }), cloneStored(record.session));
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
    this.failures.beforeWrite('deleteDeviceRecord');
    this.sessionRecords.delete(this.getAddressKey({ userId, deviceId }));
    this.senderKeyHandoffs.deleteDevice({ userId, deviceId });

    const userRecord = this.sesameUserRecords.get(userId);
    if (!userRecord) return;

    userRecord.devices.delete(deviceId);
    userRecord.updatedAt = Date.now();

    if (userRecord.devices.size === 0) {
      this.sesameUserRecords.delete(userId);
    }
  }

  // New session methods (use DeviceRecord.session directly)
  async getDeviceSession(userId: string, deviceId: number): Promise<SessionRecord | null> {
    const deviceRecord = await this.getDeviceRecord(userId, deviceId);
    return deviceRecord?.session ?? null;
  }

  async setDeviceSession(userId: string, deviceId: number, session: SessionRecord): Promise<void> {
    const deviceRecord = await this.getDeviceRecord(userId, deviceId);
    if (!deviceRecord) {
      throw new Error(`Device record not found: ${userId}:${deviceId}`);
    }

    deviceRecord.session = session;
    deviceRecord.updatedAt = Date.now();

    await this.setDeviceRecord(userId, deviceId, deviceRecord);
  }

  async deleteStaleRecords(maxLatency: number): Promise<number> {
    this.failures.beforeWrite('deleteStaleRecords');
    let deleted = 0;
    const now = Date.now();

    // The scan takes no lock. Each device is decided again under the locks of
    // its records, so a write that lands after the scan is kept.
    for (const { userId, deviceId } of this.sweepDevices()) {
      if (!this.isStaleDevice(userId, deviceId, now, maxLatency)) continue;
      const removed = await withDeviceRecordLocks(this, userId, deviceId, async () => {
        if (!this.isStaleDevice(userId, deviceId, now, maxLatency)) return false;
        // A removed record keeps its archived sessions, so the delete also
        // takes the session and the handoff rows of the device.
        await this.deleteDeviceRecord(userId, deviceId);
        return true;
      });
      if (removed) deleted++;
    }

    return deleted;
  }

  /**
   * A record is stale if:
   * 1. It has no session (or session has no currentSession and no archived),
   *    and it is older than maxLatency, or
   * 2. Its removal is older than maxLatency
   */
  private isStaleDevice(userId: string, deviceId: number, now: number, maxLatency: number): boolean {
    const deviceRecord = this.sesameUserRecords.get(userId)?.devices.get(deviceId);
    if (!deviceRecord) return false;
    const session = this.readSession({ userId, deviceId });
    const hasNoSessions =
      !session || (!session.currentSession && Object.keys(session.archivedSessions).length === 0);
    return (
      (hasNoSessions && now - deviceRecord.createdAt > maxLatency) ||
      isExpiredRemovedDevice(deviceRecord, now, maxLatency)
    );
  }

  async cleanupExpiredSessions(maxRecv: number): Promise<number> {
    this.failures.beforeWrite('cleanupExpiredSessions');
    let deleted = 0;
    const now = Date.now();

    // The scan takes no lock. Each session is decided again under the locks
    // of its device, so a session that is written after the scan is kept.
    // The read through the write runs after each wipe in progress, so it
    // writes back nothing that a wipe deleted.
    for (const { userId, deviceId } of this.sweepDevices()) {
      if (!this.readSession({ userId, deviceId })) continue;
      deleted += await withDeviceRecordLocks(this, userId, deviceId, () =>
        writeAfterWipes(this, async () => this.expireSessions(userId, deviceId, now, maxRecv))
      );
    }

    return deleted;
  }

  /** Delete the expired sessions of one device and return how many it deleted. */
  private expireSessions(userId: string, deviceId: number, now: number, maxRecv: number): number {
    const userRecord = this.sesameUserRecords.get(userId);
    const deviceRecord = userRecord?.devices.get(deviceId);
    const sessionRecord = this.readSession({ userId, deviceId });
    if (!userRecord || !deviceRecord || !sessionRecord) return 0;
    let deleted = 0;

    const createdAt = sessionRecord.metadata?.createdAt ?? 0;
    const age = now - createdAt;

    // Check if session is expired
    if (age > maxRecv) {
      // Count all sessions being deleted: 1 for current + all archived
      if (sessionRecord.currentSession) {
        deleted++;
      }
      deleted += Object.keys(sessionRecord.archivedSessions).length;

      this.sessionRecords.delete(this.getAddressKey({ userId, deviceId }));
    } else {
      // Check archived sessions for expiration individually
      const expiredKeys: string[] = [];
      for (const [baseKey, sessionState] of Object.entries(sessionRecord.archivedSessions)) {
        // Check if this individual session is expired based on its lastUsedAt
        const sessionLastUsed = sessionState?.lastUsedAt ?? createdAt;
        const sessionAge = now - sessionLastUsed;
        if (sessionAge > maxRecv) {
          expiredKeys.push(baseKey);
          deleted++;
        }
      }

      // Remove expired archived sessions
      for (const key of expiredKeys) {
        delete sessionRecord.archivedSessions[key as keyof typeof sessionRecord.archivedSessions];
      }
    }

    deviceRecord.updatedAt = Date.now();
    userRecord.updatedAt = Date.now();
    return deleted;
  }

  /** Every device that a SESAME user record names, at the time of the call. */
  private sweepDevices(): { userId: string; deviceId: number }[] {
    return Array.from(this.sesameUserRecords.entries()).flatMap(([userId, userRecord]) =>
      Array.from(userRecord.devices.keys(), (deviceId) => ({ userId, deviceId }))
    );
  }

  async getAllUserIds(): Promise<string[]> {
    return Array.from(this.sesameUserRecords.keys());
  }

  async getSesameDeviceIds(userId: string): Promise<number[]> {
    const userRecord = this.sesameUserRecords.get(userId);
    if (!userRecord) return [];

    return Array.from(userRecord.devices.keys());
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
    this.failures.beforeWrite('storeSenderKey');
    if (!this.senderKeys.has(groupId)) {
      this.senderKeys.set(groupId, new Map());
    }
    const groupMap = this.senderKeys.get(groupId)!;

    if (!groupMap.has(userId)) {
      groupMap.set(userId, new Map());
    }
    const userMap = groupMap.get(userId)!;

    userMap.set(deviceId, cloneStored(state));
  }

  async getSenderKey(
    groupId: string,
    userId: string,
    deviceId: number
  ): Promise<SenderKeyState | null> {
    const groupMap = this.senderKeys.get(groupId);
    if (!groupMap) return null;

    const userMap = groupMap.get(userId);
    if (!userMap) return null;

    const state = userMap.get(deviceId);
    return state ? cloneStored(state) : null;
  }

  async deleteSenderKey(
    groupId: string,
    userId: string,
    deviceId: number,
    options?: SenderKeyRecordWriteOptions
  ): Promise<void> {
    this.failures.beforeWrite('deleteSenderKey');
    if (options?.deleteSenderKeyHandoffs) this.senderKeyHandoffs.deleteGroup(groupId);
    const groupMap = this.senderKeys.get(groupId);
    if (!groupMap) return;

    const userMap = groupMap.get(userId);
    if (!userMap) return;

    userMap.delete(deviceId);

    // Clean up corresponding sender key record
    this.senderKeyRecords.delete(this.getSenderKeyRecordKey(groupId, userId, deviceId));

    // Clean up empty maps
    if (userMap.size === 0) {
      groupMap.delete(userId);
    }
    if (groupMap.size === 0) {
      this.senderKeys.delete(groupId);
    }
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

      // A message encrypted just before a rotation still names the superseded
      // key, so the record's previous states have to be searched too.
      const record = this.senderKeyRecords.get(
        this.getSenderKeyRecordKey(groupId, userId, deviceId)
      );
      if (record?.some((previous) => previous.senderKeyId === senderKeyId)) {
        return groupId;
      }
    }

    return null;
  }

  async getAllSenderKeysForGroup(groupId: string): Promise<SenderKeyState[]> {
    const groupMap = this.senderKeys.get(groupId);
    if (!groupMap) return [];

    const allKeys: SenderKeyState[] = [];
    for (const userMap of groupMap.values()) {
      for (const state of userMap.values()) {
        allKeys.push(cloneStored(state));
      }
    }

    return allKeys;
  }

  async deleteAllSenderKeysForGroup(groupId: string): Promise<number> {
    this.failures.beforeWrite('deleteAllSenderKeysForGroup');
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

  // ============================================================================
  // Sender Key Records (Current + Previous States)
  // ============================================================================

  /** JSON quotes each name, so a group or user name that contains `:` cannot collide. */
  private getSenderKeyRecordKey(groupId: string, userId: string, deviceId: number): string {
    return JSON.stringify([groupId, userId, deviceId]);
  }

  async storeSenderKeyRecord(
    groupId: string,
    userId: string,
    deviceId: number,
    states: SenderKeyState[],
    receive?: SenderKeyReceiveCommit,
    options?: SenderKeyRecordWriteOptions
  ): Promise<void> {
    this.failures.beforeWrite('storeSenderKeyRecord');
    if (states.length === 0) return;

    const record = cloneStored(states);
    const current = cloneStored(states[0]);
    const work = receive?.work ? cloneStored(receive.work) : undefined;
    if (work) assertReceiveWork(work);
    const changesSkippedKeys =
      (receive?.skippedKeys?.keys.length ?? 0) > 0 || receive?.consumedSkippedKey;
    const skippedKeys = changesSkippedKeys
      ? new Map(this.skippedSenderKeys)
      : this.skippedSenderKeys;
    const prefix = this.getSkippedKeyPrefix(groupId, userId, deviceId);
    for (const skipped of receive?.skippedKeys?.keys ?? []) {
      const existing = [...skippedKeys.keys()]
        .filter((key) => key.startsWith(prefix))
        .sort((a, b) => JSON.parse(a)[4] - JSON.parse(b)[4]);
      const count = existing.length - Math.max(0, receive!.skippedKeys!.maxSkippedKeys - 1);
      if (count > 0) {
        this.failures.beforeWrite('deleteOldestSkippedSenderKeys');
        for (const key of existing.slice(0, count)) skippedKeys.delete(key);
      }
      this.failures.beforeWrite('storeSkippedSenderKey');
      skippedKeys.set(
        this.getSkippedKeyId(
          groupId,
          userId,
          deviceId,
          skipped.senderKeyId,
          skipped.chainIndex
        ),
        cloneStored(skipped.messageKey)
      );
    }
    if (receive?.consumedSkippedKey) {
      this.failures.beforeWrite('deleteSkippedSenderKey');
      skippedKeys.delete(
        this.getSkippedKeyId(
          groupId,
          userId,
          deviceId,
          receive.consumedSkippedKey.senderKeyId,
          receive.consumedSkippedKey.chainIndex
        )
      );
    }
    if (work) this.failures.beforeWrite('putReceiveWork');

    // Publish only after every staged operation succeeds. There is no await in this commit.
    // Store current state without a second injected write boundary.
    if (!this.senderKeys.has(groupId)) {
      this.senderKeys.set(groupId, new Map());
    }
    const groupMap = this.senderKeys.get(groupId)!;
    if (!groupMap.has(userId)) {
      groupMap.set(userId, new Map());
    }
    groupMap.get(userId)!.set(deviceId, current);

    // Store the full record
    const key = this.getSenderKeyRecordKey(groupId, userId, deviceId);
    this.senderKeyRecords.set(key, record);
    this.skippedSenderKeys = skippedKeys;
    if (work) this.receiveWork.set(work.workId, work);
    if (options?.deleteSenderKeyHandoffs) this.senderKeyHandoffs.deleteGroup(groupId);
  }

  async getSenderKeyRecord(
    groupId: string,
    userId: string,
    deviceId: number
  ): Promise<SenderKeyState[] | null> {
    const key = this.getSenderKeyRecordKey(groupId, userId, deviceId);
    const record = this.senderKeyRecords.get(key);
    if (record) return cloneStored(record);

    // Fall back to current state only
    const currentState = await this.getSenderKey(groupId, userId, deviceId);
    if (!currentState) return null;
    return [currentState];
  }

  // ============================================================================
  // Sender-Key Handoff Ledger
  // ============================================================================

  async recordSenderKeyHandoff(record: SenderKeyHandoffRecord): Promise<void> {
    this.failures.beforeWrite('recordSenderKeyHandoff');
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
    this.failures.beforeWrite('invalidateSenderKeyHandoff');
    return this.senderKeyHandoffs.deleteDeviceInGroup(groupId, device);
  }

  async invalidateAccountSenderKeyHandoffs(userId: string): Promise<boolean> {
    this.failures.beforeWrite('invalidateAccountSenderKeyHandoffs');
    return this.senderKeyHandoffs.deleteAccount(userId);
  }

  async listSenderKeyHandoffGroupIds(): Promise<string[]> {
    return this.senderKeyHandoffs.groupIds();
  }

  async retainSenderKeyHandoffs(groupId: string, senderKeyId: string | null): Promise<number> {
    this.failures.beforeWrite('retainSenderKeyHandoffs');
    return this.senderKeyHandoffs.retain(groupId, senderKeyId);
  }

  // ============================================================================
  // Skipped Sender Keys (Out-of-Order Message Support - Spec Section 4.1)
  // ============================================================================

  private getSkippedKeyId(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): string {
    return JSON.stringify([groupId, senderId, senderDeviceId, senderKeyId, chainIndex]);
  }

  /**
   * The prefix that every skipped key ID under these leading parts starts with. JSON quotes each
   * name, so a group or sender name that shares a prefix with another name cannot match it.
   */
  private getSkippedKeyPrefix(...parts: [string, ...(string | number)[]]): string {
    return `${JSON.stringify(parts).slice(0, -1)},`;
  }

  async storeSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number,
    messageKey: SkippedSenderMessageKey
  ): Promise<void> {
    this.failures.beforeWrite('storeSkippedSenderKey');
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
    this.failures.beforeWrite('deleteSkippedSenderKey');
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
      if (key.startsWith(prefix)) {
        count++;
      }
    }

    return count;
  }

  async deleteOldestSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    count: number
  ): Promise<number> {
    this.failures.beforeWrite('deleteOldestSkippedSenderKeys');
    const prefix = this.getSkippedKeyPrefix(groupId, senderId, senderDeviceId);

    // Collect all keys for this sender with their chain indices
    const keysWithIndices: { key: string; chainIndex: number }[] = [];

    for (const key of this.skippedSenderKeys.keys()) {
      if (key.startsWith(prefix)) {
        // Extract chain index from key (the last element of the JSON array)
        const chainIndex = (JSON.parse(key) as [string, string, number, string, number])[4];
        keysWithIndices.push({ key, chainIndex });
      }
    }

    // Sort by chain index (ascending = oldest first)
    keysWithIndices.sort((a, b) => a.chainIndex - b.chainIndex);

    // Delete the oldest ones
    const toDelete = keysWithIndices.slice(0, count);
    for (const { key } of toDelete) {
      this.skippedSenderKeys.delete(key);
    }

    return toDelete.length;
  }

  // ============================================================================
  // Message Record Storage (SESAME Retry Request Support)
  // Retry records are indexed by the client timestamp assigned before encryption.
  // ============================================================================

  private getMessageRecordKey(sessionId: string, timestamp: number): string {
    return `${sessionId}:${timestamp}`;
  }

  async storeMessageRecord(record: MessageRecord): Promise<void> {
    this.failures.beforeWrite('storeMessageRecord');
    const key = this.getMessageRecordKey(record.sessionId, record.timestamp);
    const createdAt = this.messageRecords.get(key)?.createdAt ?? Date.now();
    this.messageRecords.set(key, cloneStored({ ...record, createdAt }));
  }

  /**
   * Get a message record by session and timestamp (PRIMARY method).
   * Per Signal Protocol, messages are identified by client timestamp.
   */
  async getMessageRecord(sessionId: string, timestamp: number): Promise<MessageRecord | null> {
    const key = this.getMessageRecordKey(sessionId, timestamp);
    const record = this.messageRecords.get(key);
    return record ? cloneStored(record) : null;
  }

  /**
   * Delete a message record by session and timestamp (PRIMARY method).
   */
  async deleteMessageRecord(sessionId: string, timestamp: number): Promise<void> {
    this.failures.beforeWrite('deleteMessageRecord');
    const key = this.getMessageRecordKey(sessionId, timestamp);
    this.messageRecords.delete(key);
  }

  async deleteExpiredMessageRecords(maxAgeMs: number): Promise<number> {
    this.failures.beforeWrite('deleteExpiredMessageRecords');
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
    this.failures.beforeWrite('clearAllMessageRecords');
    const count = this.messageRecords.size;
    this.messageRecords.clear();
    return count;
  }

  async deleteMessageRecordsForSession(sessionId: string): Promise<number> {
    this.failures.beforeWrite('deleteMessageRecordsForSession');
    let deleted = 0;

    for (const [key, record] of this.messageRecords.entries()) {
      if (record.sessionId === sessionId) {
        this.messageRecords.delete(key);
        deleted++;
      }
    }

    return deleted;
  }

  async rewriteMessageRecords(rewrite: (record: MessageRecord) => string | null): Promise<number> {
    this.failures.beforeWrite('rewriteMessageRecords');
    let changed = 0;

    for (const [key, record] of [...this.messageRecords.entries()]) {
      const plaintext = rewrite(cloneStored(record));
      if (plaintext === record.plaintext) continue;
      if (plaintext === null) {
        this.messageRecords.delete(key);
      } else {
        this.messageRecords.set(key, { ...record, plaintext });
      }
      changed++;
    }

    return changed;
  }

  // ============================================================================
  // Send Log (resendable group content)
  // The send log concept lives in ./send-log.ts. This store implements the
  // whole local store interface, so it keeps these delegates.
  // ============================================================================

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

  // ============================================================================
  // Utility
  // ============================================================================

  async clearAllKeys(): Promise<void> {
    this.failures.beforeWrite('clearAllKeys');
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
    this._metadata.clear();
    this.receiveWork.clear();
  }

  // ============================================================================
  // Metadata storage
  // ============================================================================

  async getMetadata(key: string): Promise<string | null> {
    return this._metadata.get(key) ?? null;
  }

  async setMetadata(key: string, value: string): Promise<void> {
    this.failures.beforeWrite('setMetadata');
    this._metadata.set(key, value);
  }

  async deleteMetadata(key: string): Promise<void> {
    this.failures.beforeWrite('deleteMetadata');
    this._metadata.delete(key);
  }

  async listMetadataKeys(query: MetadataKeyQuery): Promise<string[]> {
    return selectMetadataKeys(this._metadata.keys(), query);
  }

  async compareAndSetMetadata(
    key: string,
    expected: string | null,
    value: string | null
  ): Promise<boolean> {
    if ((this._metadata.get(key) ?? null) !== expected) return false;
    this.failures.beforeWrite('compareAndSetMetadata');
    if (value === null) this._metadata.delete(key);
    else this._metadata.set(key, value);
    return true;
  }

  // ============================================================================
  // Key Recovery Methods (Bug #7 - Identifier Collision Recovery)
  // ============================================================================

  /**
   * Get the maximum EC signed prekey ID in storage.
   * Used to generate new keyIds that will not collide with existing ones.
   *
   * @returns The highest EC signed prekey ID, or 0 if none exist
   */
  async getEcSignedPreKeyMaxId(identityType?: IdentityType): Promise<number> {
    const it = identityType ?? 'aci';
    const prefix = `${it}:`;
    let maxId = 0;
    for (const key of this.ecSignedPreKeys.keys()) {
      if (key.startsWith(prefix)) {
        const id = parseInt(key.slice(prefix.length), 10);
        if (id > maxId) maxId = id;
      }
    }
    return maxId;
  }

  /**
   * Get the maximum Kyber prekey ID in storage.
   * Used to generate new keyIds that will not collide with existing ones.
   *
   * @returns The highest Kyber prekey ID, or 0 if none exist
   */
  async getKyberPreKeyMaxId(identityType?: IdentityType): Promise<number> {
    const it = identityType ?? 'aci';
    const prefix = `${it}:`;
    let maxId = 0;
    for (const key of this.kyberPreKeys.keys()) {
      if (key.startsWith(prefix)) {
        const id = Number(key.slice(prefix.length));
        if (id > maxId) maxId = id;
      }
    }
    return maxId;
  }

  /**
   * Delete all prekeys from storage (preserves identity keys and sessions).
   * Used for recovery from identifier collision per PQXDH §4.13.
   *
   * @returns Counts of deleted prekeys by type
   */
  async deleteAllPreKeys(
    identityType?: IdentityType
  ): Promise<{
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
  }> {
    this.failures.beforeWrite('deleteAllPreKeys');
    const it = identityType ?? 'aci';
    const prefix = `${it}:`;

    let ecSignedPreKeysCount = 0;
    for (const key of this.ecSignedPreKeys.keys()) {
      if (key.startsWith(prefix)) {
        this.ecSignedPreKeys.delete(key);
        ecSignedPreKeysCount++;
      }
    }

    let ecOneTimePreKeysCount = 0;
    for (const key of this.ecOneTimePreKeys.keys()) {
      if (key.startsWith(prefix)) {
        this.ecOneTimePreKeys.delete(key);
        ecOneTimePreKeysCount++;
      }
    }

    let kyberPreKeysCount = 0;
    for (const key of this.kyberPreKeys.keys()) {
      if (key.startsWith(prefix)) {
        this.kyberPreKeys.delete(key);
        kyberPreKeysCount++;
      }
    }
    this.currentKyberPreKeyIds.delete(it);

    let kemOneTimePreKeysCount = 0;
    for (const key of this.kemOneTimePreKeys.keys()) {
      if (key.startsWith(prefix)) {
        this.kemOneTimePreKeys.delete(key);
        kemOneTimePreKeysCount++;
      }
    }

    return {
      ecSignedPreKeys: ecSignedPreKeysCount,
      ecOneTimePreKeys: ecOneTimePreKeysCount,
      kyberPreKeys: kyberPreKeysCount,
      kemOneTimePreKeys: kemOneTimePreKeysCount,
    };
  }

  /**
   * Clear all sessions from storage.
   * Used during force key reset.
   */
  async clearAllSessions(): Promise<void> {
    this.failures.beforeWrite('clearAllSessions');
    this.sessionRecords.clear();
    this.sesameUserRecords.clear();
  }

  /**
   * Get detailed statistics about stored data.
   */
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

  // ============================================================================
  // Helper Methods
  // ============================================================================

  private getAddressKey(address: ProtocolAddress): string {
    return `${address.userId}.${address.deviceId}`;
  }

  private getContactIdentityKey(address: ProtocolAddress, identityType?: IdentityType): string {
    return `${address.userId}:${identityType ?? 'aci'}`;
  }
}
