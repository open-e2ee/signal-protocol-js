/**
 * Public and internal types, option contracts, and input classification helpers for GroupManager.
 */

import { SERVICE_ID_ACI, SERVICE_ID_PNI, type ServiceId } from "../protocol/zk/groups";


import type { CredentialPublicKey } from "../protocol/zk/credentials/credentials";
import type { receiveProfileKeyCredential } from "../protocol/zk/groups/profile-key-credential";
import { isStoredMemberRole } from "./access-control";
import type { GroupId } from "./group-id";
import type { GroupReceiveRecord } from "./receive-record";
import type { DecryptedGroup, MemberRole } from "./types";

/**
 * Serialized auth credential for server verification.
 *
 * The value combines group public parameters with an authentication credential
 * presentation. Relay adapters pass both byte strings explicitly.
 */
export interface GroupAuthorization {
  /** Public issuer selection, not account or group authority. */
  authorityKeyId?: string;
  /** Serialized AuthCredentialPresentation (ZK proof of group membership). */
  presentation: Uint8Array;
  /** Serialized GroupPublicParams (identifies the group for credential verification). */
  groupPublicParams: Uint8Array;
}

/**
 * Interface for local group state storage.
 *
 * Stores master keys (the root secret for each group) and decrypted state
 * cache for offline access.
 */
export interface GroupStateStore {
  /** Store a group master key. */
  storeMasterKey(groupId: string, masterKey: Uint8Array): Promise<void>;
  /** Get a group master key. */
  getMasterKey(groupId: string): Promise<Uint8Array | null>;
  /** Delete a group master key. */
  deleteMasterKey(groupId: string): Promise<void>;

  /**
   * Store decrypted group state cache. Verified state also clears the
   * `unverified` origin of the group's receive record in the same write.
   */
  storeGroupState(groupId: string, state: DecryptedGroup): Promise<void>;
  /**
   * Atomically store accepted group state and establish C7's sender-key
   * rotation barrier at that state's revision. It clears the `unverified`
   * origin as `storeGroupState` does.
   */
  storeGroupStateWithSenderKeyRotationBarrier(
    groupId: string,
    state: DecryptedGroup
  ): Promise<void>;
  /** Get cached decrypted group state. */
  getGroupState(groupId: string): Promise<DecryptedGroup | null>;
  /** Get the accepted revision whose C7 rotation is still pending. */
  getSenderKeyRotationBarrier(groupId: string): Promise<number | null>;
  /**
   * Clear C7's barrier only when it still names `expectedRevision`.
   * A stale completion must never clear a newer accepted transition.
   */
  clearSenderKeyRotationBarrier(
    groupId: string,
    expectedRevision: number
  ): Promise<void>;
  /** Delete cached group state. */
  deleteGroupState(groupId: string): Promise<void>;

  /** Get the group's receive record, or null when the group has no record. */
  getGroupReceiveRecord(groupId: string): Promise<GroupReceiveRecord | null>;
  /**
   * Atomically replace the group's receive record with `apply(current)`.
   *
   * `apply` is synchronous and may run more than once. A null result deletes
   * the group's whole record, including its master key and cached state. The
   * store returns the record that it wrote.
   */
  updateGroupReceiveRecord(
    groupId: string,
    apply: (current: GroupReceiveRecord | null) => GroupReceiveRecord | null
  ): Promise<GroupReceiveRecord | null>;
  /** List the IDs of the groups that have a receive record. */
  listGroupReceiveRecords(): Promise<string[]>;
}

/**
 * Interface for server-side group operations.
 *
 * The server stores encrypted group state, verifies presentations, evaluates
 * policy through deterministic ciphertext comparison, and enforces version
 * sequencing. It never decrypts group content.
 */
export interface GroupServer {
  /** Create a new group on the server. */
  createGroup(
    groupId: Uint8Array,
    encryptedState: Uint8Array,
    authorization: GroupAuthorization
  ): Promise<void>;

  /**
   * Get encrypted group state.
   *
   * When the caller supplies `version`, the server must return that exact historical
   * snapshot or null. Versioned reads make the post-join baseline race-safe:
   * clients must not jump over unverified changes to a newer snapshot.
   */
  getGroup(
    groupId: Uint8Array,
    authorization: GroupAuthorization,
    version?: number
  ): Promise<GroupSnapshot | null>;

  /** Get the reduced invite-link projection after server-side password verification. */
  getGroupJoinInfo(
    groupId: Uint8Array,
    inviteLinkPassword: Uint8Array,
    authorization: GroupAuthorization
  ): Promise<{ encryptedJoinInfo: Uint8Array; version: number } | null>;

  /**
   * Get one page of the authorized change log after a historical version.
   *
   * Authorization runs at the `fromVersion` snapshot, and the
   * requester must be a member there (S10, and S10a governs how a refused
   * pending requester advances instead). The page includes the first
   * transition whose post-state drops the requester from `members`, then
   * stops. The server refuses a requester who is not a member at that snapshot.
   * `hasMore` signals a page cut for size, resumable from the last served
   * version.
   */
  getGroupChanges(
    groupId: Uint8Array,
    fromVersion: number,
    authorization: GroupAuthorization
  ): Promise<GroupChangeLogPage>;

  /** Submit a group change (optimistic concurrency). */
  submitGroupChange(
    groupId: Uint8Array,
    expectedVersion: number,
    actions: Uint8Array,
    inviteLinkPassword: Uint8Array,
    authorization: GroupAuthorization
  ): Promise<GroupChangeLogEntry>;
}

/** A canonical encrypted state and the server's S14 commitment to it. */
export interface GroupSnapshot {
  encryptedState: Uint8Array;
  version: number;
  baselineSignature: Uint8Array;
}

/** A single change log entry from the server. */
export interface GroupChangeLogEntry {
  version: number;
  actions: Uint8Array;
  serverSignature: Uint8Array;
  changeEpoch: number;
  timestamp: number;
}

/**
 * One page of the change log.
 *
 * The log is served in bounded pages so one request cannot be made to carry
 * a group's whole history. The `hasMore` flag is true only when the server
 * stopped for size with the requester still readable. The client resumes from the
 * version of the last entry served. A walk that ends at the log's tip, or
 * at the transition that revokes the requester, is complete and says so.
 */
export interface GroupChangeLogPage {
  entries: GroupChangeLogEntry[];
  hasMore: boolean;
}

// ---------------------------------------------------------------------------
// Sender key rotation callback
// ---------------------------------------------------------------------------

/**
 * Callback to rotate sender keys when membership changes.
 *
 * Called by the manager when a member is removed or banned,
 * delegating to SenderKeyManager.
 */
export type OnSenderKeyRotation = (groupId: GroupId) => Promise<void>;

/**
 * Callback to invalidate endorsement cache when membership changes.
 *
 * Called by the manager when members are added, removed, or banned.
 * The implementation should delegate to the app-owned endorsement cache adapter.
 * Non-fatal. Endorsements are lazily refreshed on next send.
 */
export type OnEndorsementsInvalidated = (groupId: string) => Promise<void>;

// ---------------------------------------------------------------------------
// Manager options
// ---------------------------------------------------------------------------

export interface GroupManagerOptions {
  /** Keeps issuance and verification on the same rotating issuer. */
  authorityKeyId?: string;
  /** Local group state storage. */
  store: GroupStateStore;
  /** Server-side group operations. */
  server: GroupServer;
  /** Callback for sender key rotation on membership removal. */
  onSenderKeyRotation?: OnSenderKeyRotation;
  /** Callback to invalidate endorsement cache on membership changes. */
  onEndorsementsInvalidated?: OnEndorsementsInvalidated;
  /** Issue a fresh auth credential from the server (calls relay.issueAuthCredential). */
  issueCredential: () => Promise<Uint8Array>;
  /** Server's credential public key for verifying issuance proofs. */
  credentialPublicKey: CredentialPublicKey;
  /**
   * Pinned server change-signing key.
   *
   * When omitted, `allowUnauthenticatedGroupHistory` must be explicitly set
   * to enter the documented non-conforming deployment mode.
   */
  serverSigningPublicKey?: Uint8Array;
  /**
   * Explicitly accept group history without server signatures.
   *
   * This is a security downgrade for deployments whose group server does not
   * implement the enforcing-server obligations. It is consulted only when
   * `serverSigningPublicKey` is absent.
   */
  allowUnauthenticatedGroupHistory?: boolean;
  /** Receive non-conforming group-server configuration warnings. */
  onConfigurationWarning?: (warning: GroupConfigurationWarning) => void;
  /** User's ACI for credential presentation. */
  aci: ServiceId;
  /** User's PNI for credential presentation, when the account has one. */
  pni?: ServiceId;
  /** Send a blinded profile-key request and return the serialized issuer response. */
  issueProfileKeyCredential: (request: Uint8Array) => Promise<Uint8Array>;
  /** Server's profile key credential public key. */
  profileKeyCredentialPublicKey: CredentialPublicKey;
  /** User's 32-byte profile key for profile key credential. */
  profileKey: Uint8Array;
}

/** A target whose profile-key credential is available for an immediate add. */
export interface PresentedGroupMemberInput {
  aciBytes: Uint8Array;
  profileKey: Uint8Array;
  profileKeyCredential: ReturnType<typeof receiveProfileKeyCredential>;
  role?: MemberRole;
}

/** A target invited without a profile key. They present when accepting. */
export interface InvitedGroupMemberInput {
  serviceIdBytes: Uint8Array;
  role?: MemberRole;
}

/** A member introduction accepted by createGroup() and addMember(). */
export type GroupMemberInput =
  | PresentedGroupMemberInput
  | InvitedGroupMemberInput;

export function classifyGroupMemberInput(
  member: GroupMemberInput
): 'presented' | 'invited' {
  const invalid = (detail: string): never => {
    throw new Error(`INVALID_GROUP_MEMBER_INPUT: ${detail}`);
  };
  if (
    typeof member !== 'object' ||
    member === null ||
    Array.isArray(member)
  ) {
    return invalid('Member must be exactly one supported input variant');
  }
  const hasOwn = (field: string): boolean =>
    Object.prototype.hasOwnProperty.call(member, field);
  const hasPresentation = hasOwn('profileKeyCredential');
  const hasServiceId = hasOwn('serviceIdBytes');
  if (hasPresentation === hasServiceId) {
    return invalid(
      'Member must be exactly one of a presented member or an invitation'
    );
  }

  const allowedFields = new Set(
    hasPresentation
      ? ['aciBytes', 'profileKey', 'profileKeyCredential', 'role']
      : ['serviceIdBytes', 'role']
  );
  const unexpected = Object.keys(member).find(
    (field) => !allowedFields.has(field)
  );
  if (unexpected !== undefined) {
    return invalid(`Member contains unsupported field ${unexpected}`);
  }
  if (
    member.role !== undefined &&
    !isStoredMemberRole(member.role)
  ) {
    return invalid('Member role is outside its stored-role domain');
  }

  if (hasPresentation) {
    const presented = member as PresentedGroupMemberInput;
    if (
      !(presented.aciBytes instanceof Uint8Array) ||
      presented.aciBytes.length !== 16
    ) {
      return invalid('Presented member ACI must be 16-byte data');
    }
    if (
      !(presented.profileKey instanceof Uint8Array) ||
      presented.profileKey.length !== 32
    ) {
      return invalid('Presented member profile key must be 32-byte data');
    }
    const credential = presented.profileKeyCredential as unknown;
    const credentialRecord =
      typeof credential === 'object' && credential !== null
        ? (credential as Record<string, unknown>)
        : undefined;
    const hasObjectField = (field: string): boolean => {
      const value = credentialRecord?.[field];
      return typeof value === 'object' && value !== null;
    };
    if (
      credentialRecord === undefined ||
      !hasObjectField('credential') ||
      !hasObjectField('aci') ||
      !hasObjectField('profileKey') ||
      !Number.isSafeInteger(credentialRecord.redemptionTime)
    ) {
      return invalid(
        'Presented member must carry a complete verified profile-key credential'
      );
    }
    return 'presented';
  }

  const invited = member as InvitedGroupMemberInput;
  if (!(invited.serviceIdBytes instanceof Uint8Array)) {
    return invalid('Invitation ServiceId must be byte data');
  }
  try {
    assertServiceIdBytes(invited.serviceIdBytes);
  } catch (error) {
    return invalid(
      error instanceof Error ? error.message : 'Invitation ServiceId is invalid'
    );
  }
  return 'invited';
}

export interface GroupConfigurationWarning {
  code: 'GROUP_SERVER_SIGNATURE_VERIFICATION_DISABLED';
  message: string;
}

/** Default maximum group size enforced by the manager. */
export const MAX_GROUP_SIZE = 1000;
export const MAX_SUPPORTED_CHANGE_EPOCH = 6;

/** The FORBIDDEN reason a server rejection carries, if any. */
export function forbiddenReason(error: unknown): string | undefined {
  const data =
    error != null && typeof error === "object" && "data" in error
      ? (error as { data?: { code?: string; reason?: string } }).data
      : undefined;
  return data?.code === "FORBIDDEN" ? data.reason : undefined;
}

/** Whether a server rejection means "you may not read this group at all". */
export function isNotReadableRejection(error: unknown): boolean {
  return forbiddenReason(error) === "not_readable";
}

/**
 * Convert a 16-byte ACI UUID to a 17-byte ServiceId binary (ACI kind prefix + UUID).
 */
export function aciToServiceIdBytes(aciBytes: Uint8Array): Uint8Array {
  if (aciBytes.length !== 16) {
    throw new Error(`ACI must be 16 bytes, got ${aciBytes.length}`);
  }
  const sid = new Uint8Array(17);
  sid[0] = SERVICE_ID_ACI;
  sid.set(aciBytes, 1);
  return sid;
}

export function assertServiceIdBytes(serviceIdBytes: Uint8Array): void {
  if (serviceIdBytes.length !== 17) {
    throw new Error(`ServiceId must be 17 bytes, got ${serviceIdBytes.length}`);
  }
  if (serviceIdBytes[0] !== SERVICE_ID_ACI && serviceIdBytes[0] !== SERVICE_ID_PNI) {
    throw new Error(`Invalid ServiceId kind: ${serviceIdBytes[0]}`);
  }
}
