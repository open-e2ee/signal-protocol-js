/**
 * Shared Local Store Driver Contract (`LocalStoreDriver`)
 *
 * Separates backend storage mechanics (in-memory maps, SQLite tables,
 * IndexedDB object stores, encrypted KeyValue backends) from Signal Protocol
 * domain invariants owned by `LocalStoreEngine`.
 *
 * Multi-record atomic writes (`commitSessionTrust`, `storeSenderKeyRecord`,
 * `acceptContactIdentityRotationAndDeleteSessions`) use a 2-phase
 * `prepare -> atomicApply(checks, ops)` contract so async backends such as
 * IndexedDB can complete Web Crypto encryption BEFORE opening a readwrite
 * transaction, while SQLite/Memory/KV execute checks + ops inside their
 * respective single atomic boundary.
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
import type { DeviceRecord, UserRecord } from '../../../internal/sesame/types';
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
  SetDeviceRecordOptions,
  SkippedSenderMessageKey,
} from '../../../types';
import type { ProtocolAddress } from '../../../types/address';

/**
 * Contact identity read coupled with an opaque backend concurrency token
 * (e.g., raw stored string in KV, revision number in IDB, or identity record).
 * Drivers pass this token through `AtomicCheck` to detect concurrent contact
 * mutations between Phase 1 (`prepare`) and Phase 2 (`atomicApply`).
 */
export interface VersionedContactIdentity {
  readonly record: ContactIdentityRecord | null;
  readonly token: unknown;
}

export type AtomicCheck =
  | {
      readonly kind: 'contact-identity-match';
      readonly userId: string;
      readonly identityType: IdentityType;
      readonly expectedIdentity: CompositeIdentityV1;
      readonly expectedToken: unknown;
    }
  | {
      readonly kind: 'ec-one-time-prekey-exists';
      readonly identityType: IdentityType;
      readonly keyId: number;
    }
  | {
      readonly kind: 'kem-one-time-prekey-exists';
      readonly identityType: IdentityType;
      readonly keyId: number;
    }
  | {
      readonly kind: 'kyber-prekey-use-valid';
      readonly identityType: IdentityType;
      readonly kyberPreKeyId: number;
      readonly kyberPreKeyInstanceId: string;
      readonly signedPreKeyId: number;
      readonly baseKeyBytes: Uint8Array;
    };

export type AtomicOp =
  | {
      readonly kind: 'put-contact-identity';
      readonly userId: string;
      readonly identityType: IdentityType;
      readonly record: ContactIdentityRecord;
    }
  | {
      readonly kind: 'put-session';
      readonly address: ProtocolAddress;
      readonly contactIdentityType: IdentityType;
      readonly record: SessionRecord;
    }
  | {
      readonly kind: 'delete-sessions-for-user';
      readonly userId: string;
    }
  | {
      readonly kind: 'delete-ec-one-time-prekey';
      readonly identityType: IdentityType;
      readonly keyId: number;
    }
  | {
      readonly kind: 'delete-kem-one-time-prekey';
      readonly identityType: IdentityType;
      readonly keyId: number;
    }
  | {
      readonly kind: 'record-kyber-prekey-use';
      readonly identityType: IdentityType;
      readonly kyberPreKeyId: number;
      readonly kyberPreKeyInstanceId: string;
      readonly signedPreKeyId: number;
      readonly baseKeyBytes: Uint8Array;
    }
  | {
      readonly kind: 'put-receive-work';
      readonly record: ReceiveWorkRecord;
    }
  | {
      readonly kind: 'delete-sender-key-handoffs-for-device';
      readonly device: SenderKeyHandoffDevice;
    }
  | {
      readonly kind: 'delete-sender-key-handoffs-for-account';
      readonly userId: string;
    }
  | {
      readonly kind: 'delete-sender-key-handoffs-for-group';
      readonly groupId: string;
    }
  | {
      readonly kind: 'put-sender-key-record';
      readonly groupId: string;
      readonly userId: string;
      readonly deviceId: number;
      readonly states: SenderKeyState[];
    }
  | {
      readonly kind: 'evict-and-put-skipped-sender-keys';
      readonly groupId: string;
      readonly userId: string;
      readonly deviceId: number;
      readonly maxSkippedKeys: number;
      readonly keys: ReadonlyArray<{
        readonly senderKeyId: string;
        readonly chainIndex: number;
        readonly messageKey: SkippedSenderMessageKey;
      }>;
    }
  | {
      readonly kind: 'delete-skipped-sender-key';
      readonly groupId: string;
      readonly userId: string;
      readonly deviceId: number;
      readonly senderKeyId: string;
      readonly chainIndex: number;
    };

/**
 * Opaque prepared batch returned by Phase 1 (`prepareAtomic`) and consumed by
 * Phase 2 (`atomicApply`). Backends that need async pre-computation (e.g.
 * AES-GCM encryption in IndexedDB/KeyValue or SQLite binaryEncoding lookup)
 * attach that state here before entering the atomic commit point.
 */
export interface PreparedAtomicBatch {
  readonly checks: readonly AtomicCheck[];
  readonly ops: readonly AtomicOp[];
  readonly operation?: string;
  readonly driverState?: unknown;
}

export interface LocalStoreDriver {
  readonly protection: LocalStoreProtection;

  /**
   * Optional hook fired before a logical write operation (used by
   * `InMemorySignalProtocolStore`'s `StoreFailureController`).
   */
  beforeWrite?(operation: string): void;

  /**
   * Optional initialization guard invoked before domain operations that may
   * short-circuit before hitting a driver I/O method (IndexedDB, KeyValue).
   */
  ensureInitialized?(): void;

  /**
   * Phase 1 of the 2-phase atomic commit contract. Runs outside any IDB
   * transaction so async serialization/encryption completes safely first.
   */
  prepareAtomic(
    checks: readonly AtomicCheck[],
    ops: readonly AtomicOp[],
    operation?: string
  ): Promise<PreparedAtomicBatch>;

  /**
   * Phase 2 of the 2-phase atomic commit contract. Verifies every check and
   * applies every op atomically, or applies none on any check/write failure.
   */
  atomicApply(batch: PreparedAtomicBatch): Promise<void>;

  // ---- Own Identity & Registration ----
  storeIdentityKey(keyPair: IdentityKeyPair, identityType: IdentityType): Promise<void>;
  getIdentityKey(identityType: IdentityType): Promise<IdentityKeyPair | null>;
  hasIdentityKey(identityType: IdentityType): Promise<boolean>;
  getLocalRegistrationId(identityType: IdentityType): Promise<number>;
  setLocalRegistrationId(id: number, identityType: IdentityType): Promise<void>;

  // ---- Contact Identities ----
  getVersionedContactIdentity(
    userId: string,
    identityType: IdentityType
  ): Promise<VersionedContactIdentity>;
  putContactIdentity(
    userId: string,
    identityType: IdentityType,
    record: ContactIdentityRecord,
    expectedToken?: unknown,
    purpose?: 'create' | 'verify' | 'unverify'
  ): Promise<boolean | void>;

  // ---- PreKeys ----
  storeEcSignedPreKey(signedPreKey: EcSignedPreKey, identityType: IdentityType): Promise<void>;
  getEcSignedPreKey(keyId: number | undefined, identityType: IdentityType): Promise<EcSignedPreKey | null>;
  getAllEcSignedPreKeys(identityType: IdentityType): Promise<EcSignedPreKey[]>;
  removeEcSignedPreKey(keyId: number, identityType: IdentityType): Promise<void>;
  storeEcOneTimePreKeys(prekeys: EcOneTimePreKey[], identityType: IdentityType): Promise<void>;
  getEcOneTimePreKeys(identityType: IdentityType): Promise<EcOneTimePreKey[]>;
  removeEcOneTimePreKey(preKeyId: number, identityType: IdentityType): Promise<void>;
  storeKyberPreKey(kyberPreKey: KyberPreKey, identityType: IdentityType): Promise<void>;
  getKyberPreKey(identityType: IdentityType): Promise<KyberPreKey | null>;
  getKyberPreKeyById(keyId: number, identityType: IdentityType): Promise<RetainedKyberPreKey | null>;
  markKyberPreKeyUsed(
    kyberPreKeyId: number,
    signedPreKeyId: number,
    baseKeyBytes: Uint8Array,
    identityType: IdentityType
  ): Promise<void>;
  storeKemOneTimePreKeys(prekeys: KemOneTimePreKey[], identityType: IdentityType): Promise<void>;
  getKemOneTimePreKeys(identityType: IdentityType): Promise<KemOneTimePreKey[]>;
  getKemOneTimePreKey(keyId: number, identityType: IdentityType): Promise<KemOneTimePreKey | null>;
  removeKemOneTimePreKey(keyId: number, identityType: IdentityType): Promise<void>;
  getKemOneTimePreKeyCount(identityType: IdentityType): Promise<number>;
  getEcSignedPreKeyMaxId(identityType: IdentityType): Promise<number>;
  getKyberPreKeyMaxId(identityType: IdentityType): Promise<number>;
  deleteAllPreKeys(identityType: IdentityType): Promise<{
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
  }>;

  // ---- Sessions ----
  storeSessionRecord(address: ProtocolAddress, record: SessionRecord): Promise<void>;
  getSessionRecord(address: ProtocolAddress): Promise<SessionRecord | null>;
  deleteSessionRecordAndHandoffs(address: ProtocolAddress): Promise<void>;
  archiveCurrentSessionAndInvalidateHandoffs(
    address: ProtocolAddress,
    newSession?: SessionRecord['currentSession']
  ): Promise<void>;
  getSessionsForUser(userId: string): Promise<SessionRecord[]>;
  hasSession(address: ProtocolAddress): Promise<boolean>;
  getSessionCount(): Promise<number>;
  clearAllSessions(): Promise<void>;

  // ---- SESAME User & Device Records ----
  getUserRecord(userId: string): Promise<UserRecord | null>;
  setUserRecord(userId: string, record: UserRecord): Promise<void>;
  /**
   * Raw SESAME device metadata without joining the session table.
   * `LocalStoreEngine.getDeviceRecord` joins it with `this.getSessionRecord(...)`
   * so spies/wrappers on `store.getSessionRecord` are always observed.
   */
  getStoredDeviceRecord(userId: string, deviceId: number): Promise<DeviceRecord | null>;
  /**
   * Optional raw user record lookup when `LocalStoreEngine.getUserRecord`
   * should join sessions via `this.getDeviceRecord(...)` (Memory).
   * Backends that batch-join sessions in SQL (`SqliteStoreDriver`) omit this
   * and implement `getUserRecord` directly.
   */
  getStoredUserRecord?(userId: string): Promise<UserRecord | null>;
  setDeviceRecord(
    userId: string,
    deviceId: number,
    record: DeviceRecord,
    options?: SetDeviceRecordOptions
  ): Promise<void>;
  deleteDeviceRecord(userId: string, deviceId: number): Promise<void>;
  getAllUserIds(): Promise<string[]>;
  getSesameDeviceIds(userId: string): Promise<number[]>;
  /**
   * Optional override for `cleanupExpiredSessions` when a backend sweeps
   * individual archived sessions in-place (Memory) vs full-record expiry.
   */
  expireDeviceSessions?(
    userId: string,
    deviceId: number,
    now: number,
    maxRecv: number
  ): Promise<number>;
  /**
   * Optional override for `getDeviceSession`/`setDeviceSession` when a backend
   * reads/writes sessions directly by address (SQLite) vs via device record (Memory).
   */
  readonly deviceSessionUsesDirectSessionStore?: boolean;
  /**
   * Whether `cleanupExpiredSessions` ignores per-device errors during sweep
   * (SQLite) vs propagating them.
   */
  readonly swallowSweepErrors?: boolean;
  /**
   * Whether `setDeviceSession` is a no-op when the device record does not exist
   * (IndexedDB, KeyValue) vs throwing (Memory).
   */
  readonly setDeviceSessionIgnoresMissing?: boolean;
  /**
   * Whether `deleteStaleRecords` measures staleness from `device.updatedAt`
   * (IndexedDB, KeyValue) vs `device.createdAt` (Memory, SQLite).
   */
  readonly staleDeviceRecordUsesUpdatedAt?: boolean;

  // ---- Sender Keys & Skipped Sender Keys ----
  storeSenderKey(groupId: string, userId: string, deviceId: number, state: SenderKeyState): Promise<void>;
  getSenderKey(groupId: string, userId: string, deviceId: number): Promise<SenderKeyState | null>;
  getSenderKeyRecord(groupId: string, userId: string, deviceId: number): Promise<SenderKeyState[] | null>;
  deleteSenderKey(
    groupId: string,
    userId: string,
    deviceId: number,
    options?: SenderKeyRecordWriteOptions
  ): Promise<void>;
  resolveGroupForSenderKeyId(senderKeyId: string, userId: string, deviceId: number): Promise<string | null>;
  getAllSenderKeysForGroup(groupId: string): Promise<SenderKeyState[]>;
  deleteAllSenderKeysForGroup(groupId: string): Promise<number>;
  storeSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number,
    messageKey: SkippedSenderMessageKey
  ): Promise<void>;
  getSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<SkippedSenderMessageKey | null>;
  deleteSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<void>;
  countSkippedSenderKeys(groupId: string, senderId: string, senderDeviceId: number): Promise<number>;
  deleteOldestSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    count: number
  ): Promise<number>;

  // ---- Sender-Key Handoffs ----
  recordSenderKeyHandoff(record: SenderKeyHandoffRecord): Promise<void>;
  listSenderKeyHandoffs(groupId: string, generation: number): Promise<SenderKeyHandoffRecord[]>;
  invalidateSenderKeyHandoff(groupId: string, device: SenderKeyHandoffDevice): Promise<boolean>;
  invalidateAccountSenderKeyHandoffs(userId: string): Promise<boolean>;
  listSenderKeyHandoffGroupIds(): Promise<string[]>;
  retainSenderKeyHandoffs(groupId: string, senderKeyId: string | null): Promise<number>;

  // ---- Receive Work ----
  getReceiveWork(workId: string): Promise<ReceiveWorkRecord | null>;
  putReceiveWork(record: ReceiveWorkRecord, expectedRevision: number | null): Promise<boolean>;
  listReceiveWork(query?: ReceiveWorkQuery): Promise<ReceiveWorkRecord[]>;
  receiveWorkUsage(query?: { groupId?: string }): Promise<ReceiveWorkUsage>;
  completeReceiveWork(
    workId: string,
    expectedRevision: number,
    metadata?: readonly ReceiveWorkMetadataWrite[]
  ): Promise<boolean>;

  // ---- Message Records ----
  storeMessageRecord(record: MessageRecord): Promise<void>;
  getMessageRecord(sessionId: string, timestamp: number): Promise<MessageRecord | null>;
  deleteMessageRecord(sessionId: string, timestamp: number): Promise<void>;
  deleteExpiredMessageRecords(maxAgeMs: number): Promise<number>;
  clearAllMessageRecords(): Promise<number>;
  deleteMessageRecordsForSession(sessionId: string): Promise<number>;
  rewriteMessageRecords(rewrite: (record: MessageRecord) => string | null): Promise<number>;

  // ---- Send Log & Resend Jobs ----
  storeSendLogEntry(payload: NewSendLogPayload, recipients: readonly SendLogDevice[]): Promise<void>;
  appendSendLogRecipients(clientMessageId: string, recipients: readonly SendLogDevice[]): Promise<void>;
  markSendLogComplete(clientMessageId: string): Promise<void>;
  getSendLogEntry(clientMessageId: string, recipient: SendLogDevice): Promise<SendLogEntry | null>;
  findSendLogEntries(recipient: SendLogDevice, clientTimestamp: number): Promise<SendLogEntry[]>;
  getSendLogRecipients(clientMessageId: string): Promise<SendLogRecipient[]>;
  deleteSendLogRecipient(clientMessageId: string, recipient: SendLogDevice): Promise<boolean>;
  deleteSendLogRecipientsByTimestamp(
    recipient: SendLogDevice,
    clientTimestamps: readonly number[]
  ): Promise<number>;
  incrementSendLogResendCount(
    clientMessageId: string,
    recipient: SendLogDevice
  ): Promise<number | null>;
  deleteSendLogEntry(clientMessageId: string): Promise<boolean>;
  deleteExpiredSendLog(maxAgeMs: number): Promise<number>;
  clearSendLog(): Promise<number>;
  storeResendJob(job: SendLogResendJob): Promise<void>;
  getResendJob(jobId: string): Promise<SendLogResendJob | null>;
  getPendingResendJobs(): Promise<SendLogResendJob[]>;
  completeResendJob(
    jobId: string,
    state: Exclude<SendLogResendJobState, 'pending'>
  ): Promise<void>;

  // ---- Metadata & Account Lifecycle ----
  getMetadata(key: string): Promise<string | null>;
  setMetadata(key: string, value: string): Promise<void>;
  deleteMetadata(key: string): Promise<void>;
  listMetadataKeys(query: MetadataKeyQuery): Promise<string[]>;
  compareAndSetMetadata(
    key: string,
    expected: string | null,
    value: string | null
  ): Promise<boolean>;
  clearAllKeys(): Promise<void>;
  getDetailedStats(): Promise<{
    sessions: number;
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
    users: number;
  }>;
}
