/**
 * Focused protocol persistence store contracts (identity, prekeys, sessions, SESAME, sender keys).
 */

import type { IdentityKeyPair, EcSignedPreKey, EcOneTimePreKey, KyberPreKey, KemOneTimePreKey, IdentityType, CompositeIdentityV1, ContactIdentityRecord } from '../keys';

import type { SessionState, SessionRecord } from './session';
import type { ProtocolAddress } from './address';
import type { TrustDirection, IdentityKeyChange } from './trust';
import type { UserRecord, DeviceRecord } from '../internal/sesame/types';
import type { SenderKeyState } from '../internal/protocol/sender-keys/manager';
import type { ReceiveWorkRecord } from './receive-work';

/**
 * All durable trust/session effects of establishing or advancing a session.
 * The same transaction consumes optional one-time-prekey identifiers
 * for responder-side PreKey decrypts. The local identity namespace remains
 * explicit even when the transaction consumes no prekey, so every commit
 * is fully scoped.
 */
export interface SessionTrustCommit {
  address: ProtocolAddress;
  record: SessionRecord;
  /** Sender tuple to pin or match in the same durable commit. */
  contactIdentity: CompositeIdentityV1;
  contactIdentityType: IdentityType;
  /** Local identity namespace. It also scopes any consumed recipient prekeys. */
  localIdentityType: IdentityType;
  oneTimePreKeyId?: number;
  kemOneTimePreKeyId?: number;
  /** Reusable Kyber-prekey replay evidence committed with the accepted session. */
  kyberPreKeyUse?: {
    kyberPreKeyId: number;
    kyberPreKeyInstanceId: string;
    signedPreKeyId: number;
    baseKeyBytes: Uint8Array;
  };
  /**
   * The receive record of the decrypted message. The store writes it in the
   * same transaction as the session state, so the ratchet step and the
   * record roll back together.
   */
  receiveWork?: ReceiveWorkRecord;
  /**
   * The device whose sender-key handoffs this commit invalidates. The store
   * deletes the rows of that device in every group in the same transaction.
   * The session layer sets it for an inbound PreKey session and for an
   * outbound bundle session that archives a current session.
   */
  senderKeyHandoffInvalidation?: SenderKeyHandoffDevice;
}

export interface RetainedKyberPreKey {
  preKey: KyberPreKey;
  instanceId: string;
}

/** Effects committed atomically with the sender-key record after successful decryption. */
export interface SenderKeyReceiveCommit {
  /** The receive record of the decrypted message. */
  work?: ReceiveWorkRecord;
  consumedSkippedKey?: { senderKeyId: string; chainIndex: number };
  /**
   * Add keys in order. Before each addition, evict the lowest chain indexes for
   * this group/member/device until fewer than maxSkippedKeys remain. Eviction,
   * additions, consumption, content, and the record must all roll back on failure.
   */
  skippedKeys?: {
    maxSkippedKeys: number;
    keys: Array<{
      senderKeyId: string;
      chainIndex: number;
      messageKey: SkippedSenderMessageKey;
    }>;
  };
}

// ============================================================================
// FOCUSED STORE INTERFACES
// ============================================================================
//
// Breaking SignalProtocolLocalStore into focused interfaces provides:
//
// 1. Interface Segregation: Implementations only need to implement what they use
// 2. Verifiable seams: substitute individual stores without implementing everything
// 3. Clearer responsibility boundaries
// 4. Independently replaceable persistence responsibilities
//
// ============================================================================

/**
 * Identity store with an SDK-oriented API and SDK composite-identity values.
 *
 * Manages local identity keys and contact identity verification. TOFU detects
 * changes after the store pins a tuple. It does not authenticate first contact.
 *
 */
export interface IdentityKeyStore {
  /**
   * Store our identity key pair and its registration ID for one identity type.
   *
   * A call for a type that already has a key pair overwrites the key pair and
   * the registration ID of that type. The other identity type stays
   * unchanged. A managed device link uses this overwrite to give the linked
   * device its own registration ID with the same keys:
   *
   * ```ts
   * const identity = await store.getIdentityKey('aci');
   * await store.storeIdentityKey({ ...identity!, registrationId: 4321 }, 'aci');
   * await store.getLocalRegistrationId('aci'); // 4321
   * (await store.getIdentityKey('aci'))!.registrationId; // 4321
   * ```
   *
   * @param keyPair - Identity key pair to store
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  storeIdentityKey(keyPair: IdentityKeyPair, identityType?: IdentityType): Promise<void>;

  /**
   * Retrieve our identity key pair.
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  getIdentityKey(identityType?: IdentityType): Promise<IdentityKeyPair | null>;

  /**
   * Check if identity key exists.
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  hasIdentityKey(identityType?: IdentityType): Promise<boolean>;

  /**
   * Get our local registration ID.
   *
   * The registration ID is a random integer from 1 through 16383. Each
   * install gets one, and a managed device link gives the linked device its
   * own. A peer uses it to detect that a device was installed again.
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  getLocalRegistrationId(identityType?: IdentityType): Promise<number>;

  /**
   * Set our local registration ID.
   *
   * A call overwrites the stored ID of `identityType` and leaves the other
   * identity type unchanged. Keep it equal to the `registrationId` of the
   * stored key pair of the same type.
   * @param id - Registration ID
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  setLocalRegistrationId(id: number, identityType?: IdentityType): Promise<void>;

  /**
   * Save a contact's identity key and detect changes.
   *
   * This supports Trust On First Use (TOFU) and post-pinning change
   * detection. Returns whether either composite component changed.
   *
   * @param address - Contact's protocol address
   * @param identity - Contact's complete canonical composite identity
   * @param identityType - ACI or PNI trust namespace
   * @param suppliedCommitment - Optional redundant commitment that must match
   * @returns IdentityKeyChange indicating if key is new or changed
   */
  saveContactIdentity(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType,
    suppliedCommitment?: Uint8Array
  ): Promise<IdentityKeyChange>;

  /**
   * Get a contact's saved identity key.
   *
   * Returns null if the store holds no identity key for this address.
   *
   * @param address - Contact's protocol address
   * @returns Contact's identity key or null
   */
  getContactIdentity(
    address: ProtocolAddress,
    identityType?: IdentityType
  ): Promise<ContactIdentityRecord | null>;

  /**
   * Explicitly accept a changed tuple and atomically delete every session for
   * that user. The previous tuple becomes rollback history.
   */
  acceptContactIdentityRotation(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType,
    suppliedCommitment?: Uint8Array
  ): Promise<ContactIdentityRecord>;

  /** Promote the exact current tuple after authenticated comparison. */
  verifyContactIdentity(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType,
    suppliedCommitment?: Uint8Array
  ): Promise<ContactIdentityRecord>;

  /**
   * Clear the verification of the exact current tuple. The pin, its revision,
   * and its rollback history stay, and the trust state becomes
   * `UNVERIFIED_TOFU`. A record that is not verified stays unchanged.
   * `unverifyContactIdentityRecord` from `@open-e2ee/signal-protocol-sdk/keys`
   * computes the new record.
   *
   * The client calls it when another device of the own account syncs the
   * `default` verification state for the current tuple. Each built-in store
   * implements it. A custom store without it keeps the verification, and the
   * client logs `VERIFICATION_STATE_SYNC_NOT_APPLIED`.
   *
   * @param address - Contact's protocol address
   * @param identity - The current tuple of the contact
   * @param identityType - ACI or PNI trust namespace
   * @returns The record after the change
   * @throws Error when the store holds no pin, or `identity` is not the
   *   current tuple
   */
  unverifyContactIdentity?(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType
  ): Promise<ContactIdentityRecord>;

  /**
   * Check whether the store trusts a contact's identity key.
   *
   * Trust verification behavior depends on direction:
   * - SENDING: Stricter - do not send to untrusted identities
   * - RECEIVING: More permissive - allow receiving but warn user
   *
   * From Signal Protocol:
   * "It's safer to receive from an unknown identity than to send to one"
   *
   * The SDK does not call this method for a device of the local user. Each
   * linked device holds the account identity, so the SDK trusts such a
   * device only with the local identity of the same type.
   *
   * @param address - Contact's protocol address
   * @param identity - Complete composite identity candidate
   * @param direction - Whether the local device sends or receives
   * @param identityType - ACI or PNI trust namespace
   * @returns true if the store trusts the identity
   */
  isTrustedIdentity(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    direction: TrustDirection,
    identityType?: IdentityType
  ): Promise<boolean>;
}

/**
 * EC one-time PreKey store with an SDK-oriented API.
 *
 * Manages EC one-time prekeys for forward secrecy.
 * The protocol consumes a one-time prekey after use, and no caller may reuse it.
 *
 */
export interface EcOneTimePreKeyStore {
  /**
   * Store EC one-time prekeys.
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  storeEcOneTimePreKeys(prekeys: EcOneTimePreKey[], identityType?: IdentityType): Promise<void>;

  /**
   * Retrieve all EC one-time prekeys.
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  getEcOneTimePreKeys(identityType?: IdentityType): Promise<EcOneTimePreKey[]>;

  /**
   * Remove an EC one-time prekey after a session uses it.
   *
   * @param preKeyId - ID of the prekey to remove
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  removeEcOneTimePreKey(preKeyId: number, identityType?: IdentityType): Promise<void>;
}

/**
 * EC Signed PreKey store with an SDK-oriented API.
 *
 * Manages rotating EC signed prekeys for medium-term forward secrecy.
 * The client rotates EC signed prekeys on the configured refresh interval
 * (2 days by default). The store must keep OLD prekeys for a grace period
 * (~30 days) to handle in-flight messages.
 *
 * Per X3DH Spec Section 4.4:
 *
 * > "After uploading a new signed prekey, Bob may keep the private key
 * > corresponding to the previous signed prekey around for some period
 * > of time, to handle messages using it that have been delayed in transit."
 *
 * @see https://signal.org/docs/specifications/x3dh/
 */
export interface EcSignedPreKeyStore {
  /**
   * Store EC signed prekey.
   *
   * When storing a new EC signed prekey (rotation), archive the old one
   * instead of deleting it, to handle in-flight messages.
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  storeEcSignedPreKey(signedPreKey: EcSignedPreKey, identityType?: IdentityType): Promise<void>;

  /**
   * Retrieve EC signed prekey by ID.
   *
   * @param keyId - Optional key ID to retrieve. If not provided, returns the current (most recent) EC signed prekey.
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   * @returns The EC signed prekey, or null if not found
   */
  getEcSignedPreKey(keyId?: number, identityType?: IdentityType): Promise<EcSignedPreKey | null>;

  /**
   * Get all stored EC signed prekeys (current + archived).
   *
   * Used for cleanup and debugging.
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  getAllEcSignedPreKeys?(identityType?: IdentityType): Promise<EcSignedPreKey[]>;

  /**
   * Remove an EC signed prekey by ID.
   *
   * Called during cleanup to remove expired archived prekeys.
   * Should NEVER remove the current (most recent) EC signed prekey.
   *
   * @param keyId - The key ID to remove
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  removeEcSignedPreKey?(keyId: number, identityType?: IdentityType): Promise<void>;
}

/**
 * Kyber Last-Resort PreKey store interface (post-quantum security).
 *
 * Manages the ML-KEM-1024 (Kyber) last-resort prekey for post-quantum forward secrecy.
 * This is a reusable fallback key (like EC signed prekeys) that rotates on the
 * configured refresh interval (2 days by default).
 *
 * Naming convention matches EC prekeys:
 * - `EcOneTimePreKeyStore` → one-time EC prekeys (`ecPreKeys`)
 * - `EcSignedPreKeyStore` → reusable EC prekey (`ecSignedPreKeys`)
 * - `KemPreKeyStore` → one-time KEM prekeys (`kemOneTimePreKeys`) - FUTURE
 * - `KyberLastResortPreKeyStore` → reusable KEM prekey (`kemLastResortPreKeys`)
 *
 * @see https://signal.org/docs/specifications/pqxdh/
 */
export interface KyberLastResortPreKeyStore {
  /**
   * Store Kyber prekey (post-quantum security).
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  storeKyberPreKey(kyberPreKey: KyberPreKey, identityType?: IdentityType): Promise<void>;

  /**
   * Retrieve Kyber prekey.
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  getKyberPreKey(identityType?: IdentityType): Promise<KyberPreKey | null>;

  /** Retrieve the exact retained Kyber prekey instance named by a message. */
  getKyberPreKeyById(
    keyId: number,
    identityType?: IdentityType
  ): Promise<RetainedKyberPreKey | null>;

  /**
   * Mark a Kyber prekey as used.
   *
   * Callers may reuse Kyber prekeys (unlike one-time prekeys), and the store
   * must track them so rotation stays correct.
   *
   * @param kyberPreKeyId - ID of the Kyber prekey the session used
   * @param signedPreKeyId - ID of the signed prekey used in combination
   * @param baseKeyBytes - Base key bytes for the session
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  markKyberPreKeyUsed(
    kyberPreKeyId: number,
    signedPreKeyId: number,
    baseKeyBytes: Uint8Array,
    identityType?: IdentityType
  ): Promise<void>;
}

/**
 * Kyber One-Time PreKey store interface (post-quantum security).
 *
 * Manages one-time ML-KEM-1024 (Kyber) prekeys for per-session post-quantum forward secrecy.
 * The protocol consumes a one-time KEM prekey after use. Each one adds a
 * security layer beyond the last-resort Kyber prekey.
 *
 * Naming convention matches EC prekeys:
 * - `EcOneTimePreKeyStore` → one-time EC prekeys (`ecPreKeys`)
 * - `KemPreKeyStore` → one-time KEM prekeys (`kemOneTimePreKeys`)
 *
 * @see https://signal.org/docs/specifications/pqxdh/ Section 3.2
 */
export interface KemPreKeyStore {
  /**
   * Store one-time KEM prekeys (batch storage).
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  storeKemOneTimePreKeys(prekeys: KemOneTimePreKey[], identityType?: IdentityType): Promise<void>;

  /**
   * Retrieve all one-time KEM prekeys.
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  getKemOneTimePreKeys(identityType?: IdentityType): Promise<KemOneTimePreKey[]>;

  /**
   * Retrieve a specific one-time KEM prekey by ID.
   * Used during session establishment to find the key for decapsulation.
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  getKemOneTimePreKey(keyId: number, identityType?: IdentityType): Promise<KemOneTimePreKey | null>;

  /**
   * Remove a one-time KEM prekey after a session uses it.
   *
   * CRITICAL: Call this immediately after successful decapsulation
   * to provide per-session post-quantum forward secrecy.
   *
   * @param keyId - ID of the prekey to remove
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  removeKemOneTimePreKey(keyId: number, identityType?: IdentityType): Promise<void>;

  /**
   * Get count of available one-time KEM prekeys.
   * Used to determine when to replenish the prekey pool.
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  getKemOneTimePreKeyCount(identityType?: IdentityType): Promise<number>;
}

/**
 * Session store for current package session records.
 *
 * Manages Double Ratchet session state with support for session archiving
 * and the Sesame algorithm for session convergence.
 *
 */
export interface SessionStore {
  /**
   * Store session record with current + archived sessions.
   *
   * This is the preferred API for session storage, supporting session archiving
   * and handling race conditions.
   *
   * @param address - Protocol address for this session
   * @param record - SessionRecord containing current and archived sessions
   */
  storeSessionRecord(address: ProtocolAddress, record: SessionRecord): Promise<void>;

  /**
   * Retrieve session record.
   *
   * @param address - Protocol address
   * @returns SessionRecord or null if no session exists
   */
  getSessionRecord(address: ProtocolAddress): Promise<SessionRecord | null>;

  /**
   * Delete session record. The same write deletes the sender-key handoff
   * rows of the device in every group.
   *
   * @param address - Protocol address
   */
  deleteSessionRecord(address: ProtocolAddress): Promise<void>;

  /**
   * Archive the current session and optionally start a new one.
   *
   * Used when:
   * - Identity key changes (possible MITM)
   * - Registration ID changes (app reinstall detected)
   * - Manual session reset
   *
   * The same write deletes the sender-key handoff rows of the device in every
   * group.
   *
   * @param address - Protocol address
   * @param newSession - Optional new session to set as current
   */
  archiveCurrentSession(address: ProtocolAddress, newSession?: SessionState | null): Promise<void>;

  /**
   * Get all sessions for a user (across all their devices).
   *
   * Useful for multi-device scenarios where one user has multiple devices.
   *
   * @param userId - User ID (not including device ID)
   * @returns Array of session records for all of this user's devices
   */
  getSessionsForUser(userId: string): Promise<SessionRecord[]>;

  /**
   * Check if a session exists for the given address.
   *
   * @param address - Protocol address
   * @returns true if session exists
   */
  hasSession(address: ProtocolAddress): Promise<boolean>;

  /**
   * Get the count of active sessions.
   *
   * @returns Number of sessions stored
   */
  getSessionCount(): Promise<number>;
}

/**
 * SESAME store interface for multi-device session management.
 *
 * Implements the SESAME algorithm for automatic session convergence
 * across multiple devices.
 *
 * Each `DeviceRecord` holds its session state directly.
 *
 * @see https://signal.org/docs/specifications/sesame/
 */
export interface SesameStore {
  /**
   * Get user record containing all devices for a user.
   */
  getUserRecord(userId: string): Promise<UserRecord | null>;

  /**
   * Store user record.
   */
  setUserRecord(userId: string, record: UserRecord): Promise<void>;

  /**
   * Get device record for a specific user's device.
   */
  getDeviceRecord(userId: string, deviceId: number): Promise<DeviceRecord | null>;

  /**
   * Store device record.
   *
   * @param options - With `senderKeyHandoffInvalidation`, the same write
   *   deletes the sender-key handoff rows of that device in every group
   */
  setDeviceRecord(
    userId: string,
    deviceId: number,
    record: DeviceRecord,
    options?: SetDeviceRecordOptions
  ): Promise<void>;

  /**
   * Delete device record. The same write deletes the sender-key handoff rows
   * of the device in every group.
   */
  deleteDeviceRecord(userId: string, deviceId: number): Promise<void>;

  /**
   * Get the session for a device.
   * @returns The SessionRecord, or null if no session exists.
   */
  getDeviceSession(userId: string, deviceId: number): Promise<SessionRecord | null>;

  /**
   * Set the session for a device.
   * This updates DeviceRecord.session.
   */
  setDeviceSession(userId: string, deviceId: number, session: SessionRecord): Promise<void>;

  /**
   * Delete the stale device records with their sessions. A record is stale
   * when it has no session and is older than `maxLatency`, or when it is
   * marked removed and its removal is older than `maxLatency`
   * (`isExpiredRemovedDevice`). A user record with no device left goes too.
   */
  deleteStaleRecords(maxLatency: number): Promise<number>;

  /**
   * Delete expired sessions (sessions older than MAXRECV threshold).
   */
  cleanupExpiredSessions(maxRecv: number): Promise<number>;

  /**
   * Get all user IDs with SESAME records.
   */
  getAllUserIds(): Promise<string[]>;

  /**
   * Get all device IDs for a specific user. The list includes the devices
   * whose record is marked removed. A caller that sends to the devices skips
   * them with `isRemovedDevice`.
   */
  getSesameDeviceIds(userId: string): Promise<number[]>;
}

/** One device whose recorded sender-key handoffs an event invalidates. */
export interface SenderKeyHandoffDevice {
  userId: string;
  deviceId: number;
}

/**
 * The Relay accepted a distribution of the local device's own sender key for
 * this recipient device. A row records a handoff. It is never proof that the
 * recipient installed the key.
 */
export interface SenderKeyHandoffRecord {
  groupId: string;
  senderKeyId: string;
  generation: number;
  recipientUserId: string;
  recipientDeviceId: number;
  /** The registration ID of the recipient's current session when the Relay accepted the post. */
  recipientRegistrationId: number;
  acceptedAt: number;
}

/**
 * The sender-key handoff ledger of the local device.
 *
 * A group send gives the current own sender key to each listed device that
 * has no row for the current key. The store keeps the rows and deletes them.
 * It never decides which device needs the key. Rows have no expiry. A row
 * leaves the store only through an invalidation, a write that replaces or
 * deletes the own key, a reset of the store, or the sweep at client start.
 */
export interface SenderKeyHandoffStore {
  /**
   * Insert or replace the row keyed by group, sender key ID, generation,
   * recipient user, recipient device, and recipient registration ID.
   */
  recordSenderKeyHandoff(record: SenderKeyHandoffRecord): Promise<void>;

  /** The rows of one group at one generation. */
  listSenderKeyHandoffs(groupId: string, generation: number): Promise<SenderKeyHandoffRecord[]>;

  /**
   * Delete the rows of one device in one group.
   *
   * @returns True when at least one row was deleted
   */
  invalidateSenderKeyHandoff(groupId: string, device: SenderKeyHandoffDevice): Promise<boolean>;

  /**
   * Delete the rows of every device of one account in every group, as an
   * identity rotation of the account does.
   *
   * @returns True when at least one row was deleted
   */
  invalidateAccountSenderKeyHandoffs(userId: string): Promise<boolean>;

  /** The distinct group IDs that hold rows. For the sweep only. */
  listSenderKeyHandoffGroupIds(): Promise<string[]>;

  /**
   * Delete the rows of a group whose sender key ID differs from the given one.
   * Null deletes every row of the group.
   *
   * @returns The number of deleted rows
   */
  retainSenderKeyHandoffs(groupId: string, senderKeyId: string | null): Promise<number>;
}

/** Options for the own-key writes that replace or remove the key. */
export interface SenderKeyRecordWriteOptions {
  /** Delete every sender-key handoff row of the group in the same write. */
  deleteSenderKeyHandoffs?: true;
}

/** Options for a device-record write that replaces the current session. */
export interface SetDeviceRecordOptions {
  /** Delete the sender-key handoff rows of this device in every group in the same write. */
  senderKeyHandoffInvalidation?: SenderKeyHandoffDevice;
}

/**
 * Sender Key store interface for group messaging.
 *
 * Manages sender keys for efficient group encryption using the
 * Sender Key Distribution Message protocol.
 */
export interface SenderKeyStore {
  /**
   * Store sender key state for a group member device.
   */
  storeSenderKey(
    groupId: string,
    userId: string,
    deviceId: number,
    state: SenderKeyState
  ): Promise<void>;

  /**
   * Retrieve sender key state for a group member device.
   */
  getSenderKey(groupId: string, userId: string, deviceId: number): Promise<SenderKeyState | null>;

  /**
   * Delete sender key for a group member device.
   *
   * @param options - With `deleteSenderKeyHandoffs`, the same write deletes
   *   every sender-key handoff row of the group. The manager sets it when it
   *   deletes the local device's own key.
   */
  deleteSenderKey(
    groupId: string,
    userId: string,
    deviceId: number,
    options?: SenderKeyRecordWriteOptions
  ): Promise<void>;

  /**
   * Resolve the group a sender key belongs to, given only the identifier that
   * travels on the wire.
   *
   * A received group message names its sender key by `senderKeyId` and nothing
   * else. The identifier is opaque, and the envelope no longer carries a
   * group. This is the receiver's only way back to a group, so it is what
   * decides which sender key state to decrypt against.
   *
   * Searches previous states as well as current ones. A message encrypted just
   * before a rotation is still in flight when the rotation lands, and its
   * `senderKeyId` names the superseded key. Resolving only against current
   * state would strand exactly the messages the rotation window exists to
   * cover.
   *
   * @param senderKeyId - Opaque identifier read from the SenderKeyMessage frame
   * @param userId - Sender user identifier, from the envelope
   * @param deviceId - Sender device identifier, from the envelope
   * @returns The group ID, or null if this device has no such sender key
   */
  resolveGroupForSenderKeyId(
    senderKeyId: string,
    userId: string,
    deviceId: number
  ): Promise<string | null>;

  /**
   * Get all sender keys for a group (for admin operations).
   */
  getAllSenderKeysForGroup(groupId: string): Promise<SenderKeyState[]>;

  /**
   * Delete all sender keys, skipped sender message keys, and sender-key
   * handoff rows for a group (when the caller deletes the group), in one
   * write. Returns the number of sender keys deleted.
   */
  deleteAllSenderKeysForGroup(groupId: string): Promise<number>;

  // ════════════════════════════════════════════════════════════════
  // SENDER KEY RECORD (current + previous states for rotation window)
  // ════════════════════════════════════════════════════════════════

  /**
   * Store all sender key states (current + previous) for a group member device.
   *
   * The first element is the current state. The remaining entries are previous states
   * retained during the rotation window for decrypting in-flight messages.
   *
   * Per Sender Keys spec Section 5.1: "Implementations MUST store sender key
   * state persistently." This method persists the full record atomically with
   * every receive effect. A rejection preserves the prior record, skipped keys,
   * and received content. The same guarantee applies without a content receipt.
   *
   * @param groupId - Group identifier
   * @param userId - User identifier
   * @param deviceId - Device identifier
   * @param states - Array of states (current first, then previous, capped at MAX_SENDER_KEY_STATES)
   * @param receive - The receive effects to commit with the record
   * @param options - With `deleteSenderKeyHandoffs`, the same write deletes
   *   every sender-key handoff row of the group. The manager sets it when it
   *   writes a new own key.
   */
  storeSenderKeyRecord(
    groupId: string,
    userId: string,
    deviceId: number,
    states: SenderKeyState[],
    receive?: SenderKeyReceiveCommit,
    options?: SenderKeyRecordWriteOptions
  ): Promise<void>;

  /**
   * Retrieve all sender key states (current + previous) for a group member device.
   *
   * First element is the current state. The remaining entries are previous states.
   *
   * @param groupId - Group identifier
   * @param userId - User identifier
   * @param deviceId - Device identifier
   * @returns Array of states, or null if none exist
   */
  getSenderKeyRecord(
    groupId: string,
    userId: string,
    deviceId: number
  ): Promise<SenderKeyState[] | null>;

  // ════════════════════════════════════════════════════════════════
  // SKIPPED SENDER KEYS (for out-of-order message handling - Spec 4.1)
  // ════════════════════════════════════════════════════════════════

  /**
   * Store skipped message key for out-of-order decryption.
   *
   * When the chain advances past a message (gap in chainIndex),
   * store the derived key so a later call can decrypt the skipped message.
   *
   * @param groupId - Group identifier
   * @param senderId - Sender user identifier
   * @param senderDeviceId - Sender device identifier
   * @param senderKeyId - Distribution identifier for this sender-key generation
   * @param chainIndex - The message index this key is for
   * @param messageKey - Derived IV and cipher key (base64 encoded)
   */
  storeSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number,
    messageKey: SkippedSenderMessageKey
  ): Promise<void>;

  /**
   * Retrieve skipped message key for out-of-order decryption.
   *
   * @param groupId - Group identifier
   * @param senderId - Sender user identifier
   * @param senderDeviceId - Sender device identifier
   * @param senderKeyId - Distribution identifier for this sender-key generation
   * @param chainIndex - The message index to look up
   * @returns Message key or null if not found/expired
   */
  getSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<SkippedSenderMessageKey | null>;

  /**
   * Delete skipped message key after use.
   *
   * Called after successfully decrypting an out-of-order message.
   *
   * @param groupId - Group identifier
   * @param senderId - Sender user identifier
   * @param senderDeviceId - Sender device identifier
   * @param senderKeyId - Distribution identifier for this sender-key generation
   * @param chainIndex - The message index to delete
   */
  deleteSkippedSenderKey(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    senderKeyId: string,
    chainIndex: number
  ): Promise<void>;

  /**
   * Count skipped keys for a sender (for enforcing maxSkippedKeys limit).
   *
   * @param groupId - Group identifier
   * @param senderId - Sender user identifier
   * @param senderDeviceId - Sender device identifier
   * @returns Number of stored skipped keys for this sender
   */
  countSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number
  ): Promise<number>;

  /**
   * Delete oldest skipped keys to make room for new ones.
   *
   * The store calls this when the chain reaches the maxSkippedKeys limit.
   *
   * @param groupId - Group identifier
   * @param senderId - Sender user identifier
   * @param senderDeviceId - Sender device identifier
   * @param count - Number of oldest keys to delete
   * @returns Number of deleted keys
   */
  deleteOldestSkippedSenderKeys(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    count: number
  ): Promise<number>;
}

/**
 * Skipped message key for out-of-order sender key decryption.
 * Contains pre-derived IV and cipher key in base64 format.
 */
export interface SkippedSenderMessageKey {
  /** AES-256-CBC cipher key (base64) */
  cipherKey: string;
  /** Initialization vector (base64) */
  iv: string;
}

/**
 * Aggregate protocol store interface.
 *
 * Combines the five focused local-store responsibilities into one interface.
 *
 */
export interface ProtocolStore
  extends
    IdentityKeyStore,
    EcOneTimePreKeyStore,
    EcSignedPreKeyStore,
    KyberLastResortPreKeyStore,
    KemPreKeyStore,
    SessionStore {
  /** Atomically pin/match trust, store the session, and consume referenced one-time prekeys. */
  commitSessionTrust(commit: SessionTrustCommit): Promise<void>;

  /**
   * Atomically rotate one per-user identity tuple and delete every bound
   * device session. The same write deletes the sender-key handoff rows of
   * every device of the account.
   */
  acceptContactIdentityRotationAndDeleteSessions(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType?: IdentityType,
    suppliedCommitment?: Uint8Array
  ): Promise<ContactIdentityRecord>;
}
