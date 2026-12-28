/**
 * Group manager
 *
 * Orchestrates group lifecycle operations:
 * - Group creation/deletion
 * - Membership changes (add, remove, promote, ban)
 * - Attribute updates (title, description, avatar, timer)
 * - State sync from server (change log replay)
 * - Invite link management
 * - Sender key rotation on membership removal
 *
 * @module groups/manager
 */

import {
  type GroupSecretParams,
  type ServiceId,
  serviceIdBinary,
  groupMasterKey,
  deriveGroupSecretParams,
  getGroupPublicParams,
  GROUP_MASTER_KEY_LEN,
  serverVerifySignature,
} from "../protocol/zk/groups";
import { type DecryptedGroup, type DecryptedMember, type DecryptedGroupChange, type DecryptedPendingMember, type AccessControl, MemberRole, EnabledState, defaultAccessControl } from "./types";

import {
  encryptGroupState,
  decryptGroupState,
  type PresentationContext,
} from "./encrypted-state";
import {
  applyGroupChange,
  validateChangeStructure,
} from "./change-actions";
import { canPerformAction, GroupAction, isMember, isPending, isBanned, satisfiesLiveGroupAdministratorInvariant } from "./access-control";

import { validateChangeAuthorization } from "./change-authorization";
import type { GroupId } from "./group-id";
import { createGroupId, extractGroupId } from "./group-id";
import { constantTimeEqual as bytesEqual } from "../crypto/utils";
import { generateRandomBytes } from "../crypto/random";

import { bytesToHex } from "../../encoding/hex";
import type { CredentialPublicKey } from "../protocol/zk/credentials/credentials";
import type { AuthCredentialWithPni } from "../protocol/zk/groups/auth-credential";
import {
  receiveAuthCredential,
  presentAuthCredential,
  deserializeAuthCredentialResponse,
  serializeAuthCredentialPresentation,
  serializeGroupPublicParams,
} from "../protocol/zk/groups/auth-credential";
import type { ExpiringProfileKeyCredential } from "../protocol/zk/groups/profile-key-credential";
import {
  createProfileKeyCredentialRequest,
  receiveProfileKeyCredential,
  deserializeProfileKeyCredentialResponse,
  serializeProfileKeyCredentialRequest,
} from "../protocol/zk/groups/profile-key-credential";
import { isUnauthorizedServerError, withGroupMutationLock } from "./group-locks";
import { SECONDS_PER_DAY } from "../protocol/zk/groups/group-params";
import { KeyedLock } from "../concurrency/keyed-lock";
import {
  assertValidEncryptedGroupChangeWire,
  assertValidEncryptedGroupWire,
  deserializeEncryptedGroup,
  deserializeEncryptedGroupChange,
  deserializeSignedGroupChange,
  countGroupChangeActions,
  requiredGroupChangeEpoch,
  serializeEncryptedGroupCreationSubmission,
  serializeGroupBaseline,
  serializeGroupChangeCommitment,
  toEncryptedGroupCreationSubmission,
} from "./wire";
import {
  MAX_GROUP_SIZE,
  MAX_SUPPORTED_CHANGE_EPOCH,
  classifyGroupMemberInput,
  type GroupAuthorization,
  type GroupChangeLogEntry,
  type GroupChangeLogPage,
  type GroupConfigurationWarning,
  type GroupManagerOptions,
  type GroupMemberInput,
  type GroupServer,
  type GroupSnapshot,
  type GroupStateStore,
  type InvitedGroupMemberInput,
  type OnEndorsementsInvalidated,
  type OnSenderKeyRotation,
  type PresentedGroupMemberInput,
} from "./manager-types";
import {
  assertServiceIdBytes,
  decryptChangeFields,
  deserializeAndDecryptChange,
  encryptAndSerializeChange,
} from "./change-crypto";
import {
  acceptGroupMemberInvitation,
  addGroupMember,
  banGroupMember,
  createGroupInviteLinkAction,
  declineGroupMemberInvitation,
  leaveGroupMember,
  modifyGroupMemberRole,
  removeGroupMember,
  setGroupAnnouncementMode,
  terminateGroupState,
  updateGroupAccessControl,
  updateGroupDescription,
  updateGroupDisappearingMessagesTimer,
  updateGroupTitle,
  type GroupMemberOpsContext,
} from "./member-ops";
import {
  executeJoinViaInviteLink,
  type InviteJoinContext,
} from "./invite-join";

export {
  MAX_GROUP_SIZE,
  MAX_SUPPORTED_CHANGE_EPOCH,
  deserializeAndDecryptChange,
  encryptAndSerializeChange,
  type GroupAuthorization,
  type GroupChangeLogEntry,
  type GroupChangeLogPage,
  type GroupConfigurationWarning,
  type GroupManagerOptions,
  type GroupMemberInput,
  type GroupServer,
  type GroupSnapshot,
  type GroupStateStore,
  type InvitedGroupMemberInput,
  type OnEndorsementsInvalidated,
  type OnSenderKeyRotation,
  type PresentedGroupMemberInput,
};

export class GroupManager {
  private readonly store: GroupStateStore;
  private readonly server: GroupServer;
  private readonly authorityKeyId?: string;
  private readonly onSenderKeyRotation?: OnSenderKeyRotation;
  private readonly onEndorsementsInvalidated?: OnEndorsementsInvalidated;
  private readonly issueCredential: () => Promise<Uint8Array>;
  private readonly credentialPublicKey: CredentialPublicKey;
  private readonly serverSigningPublicKey?: Uint8Array;
  private readonly aci: ServiceId;
  private readonly pni?: ServiceId;
  private readonly issueProfileKeyCredentialFn: (request: Uint8Array) => Promise<Uint8Array>;
  private readonly profileKeyCredentialPublicKey: CredentialPublicKey;
  private readonly profileKey: Uint8Array;
  private cachedCredential: { redemptionTime: number; credential: AuthCredentialWithPni } | null =
    null;
  private cachedProfileKeyCredential: {
    redemptionTime: number;
    credential: ExpiringProfileKeyCredential;
  } | null = null;
  /** Serializes credential fetches to prevent duplicate network requests. */
  private readonly credentialLock = new KeyedLock();

  constructor(options: GroupManagerOptions) {
    this.store = options.store;
    this.server = options.server;
    this.authorityKeyId = options.authorityKeyId;
    this.onSenderKeyRotation = options.onSenderKeyRotation;
    this.onEndorsementsInvalidated = options.onEndorsementsInvalidated;
    this.issueCredential = options.issueCredential;
    this.credentialPublicKey = options.credentialPublicKey;
    this.serverSigningPublicKey = options.serverSigningPublicKey
      ? new Uint8Array(options.serverSigningPublicKey)
      : undefined;
    if (this.serverSigningPublicKey && this.serverSigningPublicKey.length !== 32) {
      throw new Error(
        `Server signing public key must be 32 bytes, got ${this.serverSigningPublicKey.length}`
      );
    }
    if (!this.serverSigningPublicKey) {
      if (options.allowUnauthenticatedGroupHistory !== true) {
        throw new Error(
          'Group server signing key is required unless allowUnauthenticatedGroupHistory is explicitly enabled'
        );
      }
      const warning: GroupConfigurationWarning = {
        code: 'GROUP_SERVER_SIGNATURE_VERIFICATION_DISABLED',
        message:
          'Group server signing key is not configured; authenticated group history is disabled.',
      };
      if (options.onConfigurationWarning) {
        options.onConfigurationWarning(warning);
      } else {
        console.warn(warning.message);
      }
    }
    this.aci = options.aci;
    this.pni = options.pni;
    this.issueProfileKeyCredentialFn = options.issueProfileKeyCredential;
    this.profileKeyCredentialPublicKey = options.profileKeyCredentialPublicKey;
    this.profileKey = new Uint8Array(options.profileKey);
    if (this.profileKey.length !== 32) {
      throw new Error(`Profile key must be 32 bytes, got ${this.profileKey.length}`);
    }
  }

  // =========================================================================
  // Authorization
  // =========================================================================

  /**
   * Build authorization for a group operation.
   *
   * Flow: issue credential -> receive (verify issuance) -> present (create ZK proof)
   *
   * Public so the endorsement refresher (SignalProtocolClient) can build auth for
   * relay.refreshGroupSendEndorsements(). Safe because:
   *  - Credential is day-cached (one server round-trip per UTC day max)
   *  - Each presentation uses fresh randomness → unlinkable
   *  - No secret material is exposed. Only the ZK proof + group public params
   */
  async getAuthorization(rawGroupId: string): Promise<GroupAuthorization> {
    const secretParams = await this.getSecretParams(rawGroupId);
    const groupPublicParams = getGroupPublicParams(secretParams);

    // Get or refresh credential (day-aligned).
    // The lock prevents concurrent fetches for the same day-scoped credential.
    const credential = await this.credentialLock.acquire('credential', async () => {
      const today = Math.floor(Date.now() / 1000 / SECONDS_PER_DAY) * SECONDS_PER_DAY;

      if (this.cachedCredential?.redemptionTime === today) {
        return this.cachedCredential.credential;
      }

      const responseBytes = await this.issueCredential();
      const response = deserializeAuthCredentialResponse(new Uint8Array(responseBytes));
      const cred = receiveAuthCredential(
        this.credentialPublicKey,
        response,
        this.aci,
        this.pni,
        today
      );
      this.cachedCredential = { redemptionTime: today, credential: cred };
      return cred;
    });

    // Create fresh presentation (new randomness each time for unlinkability)
    const presentation = presentAuthCredential(
      this.credentialPublicKey,
      credential,
      secretParams,
      await generateRandomBytes(32)
    );

    return {
      ...(this.authorityKeyId === undefined ? {} : { authorityKeyId: this.authorityKeyId }),
      presentation: serializeAuthCredentialPresentation(presentation),
      groupPublicParams: serializeGroupPublicParams(groupPublicParams),
    };
  }

  /**
   * Get or refresh the profile key credential for the current user.
   * Group profile-key introductions are never permitted without this proof.
   */
  private async getPresentationContext(): Promise<PresentationContext> {
    const credential = await this.credentialLock.acquire('profile-key-credential', async () => {
      const nowSeconds = Math.floor(Date.now() / 1000);
      if (this.cachedProfileKeyCredential && nowSeconds + SECONDS_PER_DAY < this.cachedProfileKeyCredential.redemptionTime) {
        return this.cachedProfileKeyCredential.credential;
      }
      const requestContext = createProfileKeyCredentialRequest(this.aci, this.profileKey, await generateRandomBytes(32));
      const responseBytes = await this.issueProfileKeyCredentialFn(serializeProfileKeyCredentialRequest(requestContext.request));
      const response = deserializeProfileKeyCredentialResponse(new Uint8Array(responseBytes));
      const next = receiveProfileKeyCredential(
        this.profileKeyCredentialPublicKey,
        response,
        requestContext,
        response.redemptionTime,
        Math.floor(Date.now() / 1000)
      );
      this.cachedProfileKeyCredential = { redemptionTime: response.redemptionTime, credential: next };
      return next;
    });
    return { credential, credentialPublicKey: this.profileKeyCredentialPublicKey };
  }

  /**
   * Execute a group server operation with one credential-refresh retry.
   * On `UNAUTHORIZED`, clears the credential cache and retries once.
   *
   * This is an SDK transport convenience, not specified behavior.
   * Day-aligned auth credentials can expire mid-flight, and one refresh is
   * cheaper than surfacing a spurious authorization failure.
   */
  private async withAuthRetry<T>(
    rawGroupId: string,
    operation: (authorization: GroupAuthorization) => Promise<T>
  ): Promise<T> {
    const authorization = await this.getAuthorization(rawGroupId);
    try {
      return await operation(authorization);
    } catch (err: unknown) {
      if (!isUnauthorizedServerError(err)) throw err;
      this.cachedCredential = null;
      const freshAuth = await this.getAuthorization(rawGroupId);
      return await operation(freshAuth);
    }
  }

  /**
   * Invalidate endorsement cache for a group (non-fatal).
   *
   * Called after membership changes. Failures are logged but do not
   * propagate. Endorsements are lazily refreshed on next send.
   */
  private async invalidateEndorsements(rawGroupId: string): Promise<void> {
    if (!this.onEndorsementsInvalidated) return;
    try {
      await this.onEndorsementsInvalidated(rawGroupId);
    } catch {
      // Non-fatal. Endorsements will be refreshed on next send
    }
  }

  // =========================================================================
  // Group Creation
  // =========================================================================

  /**
   * Create a new group.
   *
   * Generates a GroupMasterKey, derives all secrets, creates the initial
   * encrypted state, and uploads to the server.
   *
   * @param creatorAci - 16-byte ACI of the group creator
   * @param creatorProfileKey - 32-byte profile key of the creator
   * @param members - Targets with presentation material to add, or ServiceIds
   *   to invite without profile material
   * @param title - Group title
   * @param options - Optional settings (description, access control, avatar, timer)
   * @returns GroupId and master key
   */
  async createGroup(
    creatorAci: Uint8Array,
    creatorProfileKey: Uint8Array,
    members: GroupMemberInput[],
    title: string,
    options?: {
      description?: string;
      accessControl?: Partial<AccessControl>;
      avatarUrl?: string;
      disappearingMessagesDuration?: number;
    }
  ): Promise<{ groupId: GroupId; masterKey: Uint8Array }> {
    // Generate random master key
    const masterKeyBytes = await generateRandomBytes(GROUP_MASTER_KEY_LEN);
    const mk = groupMasterKey(masterKeyBytes);

    // Derive all group secrets
    const secretParams = deriveGroupSecretParams(mk);

    // Build initial decrypted state
    const ac = {
      ...defaultAccessControl(),
      ...options?.accessControl,
    };

    const creatorMember: DecryptedMember = {
      aciBytes: creatorAci,
      role: MemberRole.ADMINISTRATOR,
      profileKey: creatorProfileKey,
      joinedAtRevision: 0,
      pniBytes: new Uint8Array(0),
      labelEmoji: '',
      labelString: '',
    };

    const presentedMembers: PresentedGroupMemberInput[] = [];
    const invitedMembers: InvitedGroupMemberInput[] = [];
    for (const member of members) {
      if (classifyGroupMemberInput(member) === 'presented') {
        presentedMembers.push(member as PresentedGroupMemberInput);
      } else {
        invitedMembers.push(member as InvitedGroupMemberInput);
      }
    }
    const additionalMembers: DecryptedMember[] = presentedMembers.map((member) => ({
      aciBytes: member.aciBytes,
      role: member.role ?? MemberRole.DEFAULT,
      profileKey: member.profileKey,
      joinedAtRevision: 0,
      pniBytes: new Uint8Array(0),
      labelEmoji: '',
      labelString: '',
    }));
    const pendingMembers: DecryptedPendingMember[] = invitedMembers.map((member) => {
      assertServiceIdBytes(member.serviceIdBytes);
      return {
        serviceIdBytes: member.serviceIdBytes,
        role: member.role ?? MemberRole.DEFAULT,
        addedByAci: creatorAci,
        timestamp: Date.now(),
        serviceIdCipherText: new Uint8Array(0),
      };
    });

    const initialState: DecryptedGroup = {
      title,
      avatar: options?.avatarUrl ?? '',
      disappearingMessagesTimer: {
        duration: options?.disappearingMessagesDuration ?? 0,
      },
      accessControl: ac,
      revision: 0,
      members: [creatorMember, ...additionalMembers],
      pendingMembers,
      requestingMembers: [],
      inviteLinkPassword: new Uint8Array(0),
      description: options?.description ?? '',
      isAnnouncementGroup: EnabledState.DISABLED,
      bannedMembers: [],
      terminated: false,
    };

    // Get presentation context for the creator's member entry
    const presentationCtx = await this.getPresentationContext();
    const memberContexts = new Map<string, PresentationContext>();
    const creatorAciHex = Array.from(creatorAci)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    memberContexts.set(creatorAciHex, presentationCtx);
    for (const member of presentedMembers) {
      const { profileKeyCredential: proof } = member;
      memberContexts.set(bytesToHex(member.aciBytes), {
        credential: proof,
        credentialPublicKey: this.profileKeyCredentialPublicKey,
      });
    }

    // Encrypt the initial state
    const encryptedState = encryptGroupState(
      secretParams,
      initialState,
      memberContexts
    );

    // Creation submits no provenance. The server derives it before signing
    // canonical version zero.
    const serialized = serializeEncryptedGroupCreationSubmission(
      toEncryptedGroupCreationSubmission(encryptedState)
    );

    // Derive group identifier
    const groupIdHex = bytesToHex(secretParams.groupId);
    const groupId = createGroupId(groupIdHex);

    // Store master key first so getAuthorization can derive secret params
    await this.store.storeMasterKey(groupIdHex, masterKeyBytes);

    try {
      // Upload to server with auth credential (+ retry on UNAUTHORIZED)
      await this.withAuthRetry(groupIdHex, (auth) =>
        this.server.createGroup(secretParams.groupId, serialized, auth)
      );
    } catch (err) {
      // Clean up orphan master key. Server does not have this group
      await this.store.deleteMasterKey(groupIdHex);
      throw err;
    }

    // Creation is C9's first-baseline path. Cache only the exact canonical
    // version-zero state the server signed, never the optimistic submission.
    const snapshot = await this.withAuthRetry(groupIdHex, (auth) =>
      this.server.getGroup(secretParams.groupId, auth, 0)
    );
    if (!snapshot) {
      throw new Error(
        'GROUP_SNAPSHOT_NOT_FOUND: Server did not return canonical version zero'
      );
    }
    const canonicalState = this.decryptVerifiedSnapshot(secretParams, snapshot);
    await this.store.storeGroupState(groupIdHex, canonicalState);

    return { groupId, masterKey: masterKeyBytes };
  }

  // =========================================================================
  // State Retrieval
  // =========================================================================

  /**
   * Get the decrypted group state.
   *
   * Returns cached state if available, otherwise fetches from server.
   *
   * @param groupId - Group identifier
   * @returns Decrypted group state
   */
  async getGroupState(groupId: GroupId): Promise<DecryptedGroup> {
    const rawId = extractGroupId(groupId);

    // Try cache first
    const cached = await this.store.getGroupState(rawId);
    if (cached) return cached;

    // Fetch from server
    return this.syncGroup(groupId);
  }

  /**
   * Sync group state from server.
   *
   * Fetches the latest state or change log and applies updates.
   *
   * @param groupId - Group identifier
   * @returns Updated decrypted group state
   */
  async syncGroup(groupId: GroupId): Promise<DecryptedGroup> {
    const rawId = extractGroupId(groupId);
    return withGroupMutationLock(this.store, rawId, () => this.syncGroupLocked(rawId));
  }

  private async syncGroupLocked(rawId: string): Promise<DecryptedGroup> {
    await this.retryPendingSenderKeyRotationLocked(rawId);
    const secretParams = await this.getSecretParams(rawId);

    // Check current cached revision
    const cached = await this.store.getGroupState(rawId);
    const currentRevision = cached?.revision ?? -1;

    if (currentRevision >= 0) {
      if (!this.isReadableBySelf(cached!)) {
        const baseline = await this.withAuthRetry(rawId, (auth) =>
          this.server.getGroup(secretParams.groupId, auth)
        );
        if (!baseline) {
          throw new Error(`GROUP_NOT_FOUND: Group ${rawId} not found on server`);
        }
        const restored = this.decryptVerifiedSnapshot(secretParams, baseline);
        if (
          restored.revision <= currentRevision ||
          !this.isReadableBySelf(restored)
        ) {
          throw new Error(
            'INVALID_CHANGE_SEQUENCE: Re-entitlement baseline does not follow the revoked span'
          );
        }
        await this.store.storeGroupState(rawId, restored);
        return restored;
      }

      // A pending principal holds an entitlement to the current state, not a
      // tenure. The server refuses them the change log outright. C1/C3's
      // verified-transition requirement starts at the baseline their
      // acceptance will establish, not at the invitation (S10a). So they
      // catch up the way the reference ecosystem's clients do when the
      // server does not recognize them as a member. A fresh signed
      // snapshot, verified and installed whole.
      if (!isMember(cached!, this.aci.uuid)) {
        let result: GroupSnapshot | null;
        try {
          result = await this.withAuthRetry(rawId, (auth) =>
            this.server.getGroup(secretParams.groupId, auth)
          );
        } catch (error: unknown) {
          if (!GroupManager.isNotReadableRejection(error)) throw error;
          // The invitation this principal held was revoked. Nothing is
          // installed: the cached pending view stays the last verified
          // state, and a later re-invitation serves a fresh snapshot.
          throw new Error(
            'GROUP_ACCESS_REVOKED: Invitation was revoked before it could be accepted'
          );
        }
        if (!result) {
          throw new Error(`GROUP_NOT_FOUND: Group ${rawId} not found on server`);
        }
        const state = this.decryptVerifiedSnapshot(secretParams, result);
        if (state.revision < currentRevision) {
          throw new Error(
            'INVALID_CHANGE_SEQUENCE: Server snapshot regressed behind the verified baseline'
          );
        }
        await this.store.storeGroupState(rawId, state);
        return state;
      }

      // Once a member has a baseline it may advance only through
      // individually verified transitions. A full snapshot must never bypass
      // a bad or missing log entry (C1/C3). The log arrives in pages. Each
      // page resumes from the last verified revision, so an aborted sync
      // resumes exactly where the applied prefix ends.
      let state = cached!;
      for (;;) {
        const page = await this.withAuthRetry(rawId, (auth) =>
          this.server.getGroupChanges(secretParams.groupId, state.revision, auth)
        );
        for (const entry of page.entries) {
          state = await this.applyVerifiedChange(rawId, state, entry);
        }
        if (!page.hasMore) break;
        // hasMore with an empty page is a server that claims progress it
        // did not make. Looping on it would spin forever, and breaking
        // would report a stale state as current.
        if (page.entries.length === 0) {
          throw new Error(
            'INVALID_CHANGE_SEQUENCE: Server reported more changes but served none'
          );
        }
      }
      if (!this.isReadableBySelf(state)) {
        let baseline: GroupSnapshot | null = null;
        try {
          baseline = await this.withAuthRetry(rawId, (auth) =>
            this.server.getGroup(secretParams.groupId, auth)
          );
        } catch (error: unknown) {
          if (!GroupManager.isNotReadableRejection(error)) throw error;
        }
        if (baseline) {
          const restored = this.decryptVerifiedSnapshot(
            secretParams,
            baseline
          );
          if (
            restored.revision <= state.revision ||
            !this.isReadableBySelf(restored)
          ) {
            throw new Error(
              'INVALID_CHANGE_SEQUENCE: Re-entitlement baseline does not follow the revoked span'
            );
          }
          await this.store.storeGroupState(rawId, restored);
          return restored;
        }
      }
      return state;
    }

    // Full state fetch
    const result = await this.withAuthRetry(rawId, (auth) =>
      this.server.getGroup(secretParams.groupId, auth)
    );
    if (!result) {
      throw new Error(`GROUP_NOT_FOUND: Group ${rawId} not found on server`);
    }

    const state = this.decryptVerifiedSnapshot(secretParams, result);
    await this.store.storeGroupState(rawId, state);
    return state;
  }

  /**
   * Apply the signed group change that a message carries in its group
   * context, as Signal applies a carried change that is exactly one
   * revision up and whose signature verifies.
   *
   * The change never applies without a server signing key: a client with
   * `allowUnauthenticatedGroupHistory` updates only from the group server.
   * It also does not apply when the client has no state for the group, is
   * not a member of it, or the change is not exactly one revision up. A
   * change that fails verification does not apply either. In each case
   * the result is null, and the caller fetches from the group server.
   *
   * @param groupId - The group identifier
   * @param revision - The revision that the carrying context claims
   * @param change - The bytes of the carried change
   * @returns The new state, or null when the change does not apply
   */
  async applyCarriedGroupChange(
    groupId: GroupId | string,
    revision: number,
    change: Uint8Array
  ): Promise<DecryptedGroup | null> {
    if (!this.serverSigningPublicKey) return null;
    const rawId = extractGroupId(groupId);
    return withGroupMutationLock(this.store, rawId, async () => {
      const state = await this.store.getGroupState(rawId);
      if (!state || revision !== state.revision + 1 || !isMember(state, this.aci.uuid) || !this.isReadableBySelf(state)) {
        return null;
      }
      try {
        await this.retryPendingSenderKeyRotationLocked(rawId);
        const signed = deserializeSignedGroupChange(change);
        return await this.applyVerifiedChange(rawId, state, {
          version: revision,
          actions: signed.actions,
          serverSignature: signed.serverSignature,
          changeEpoch: signed.changeEpoch,
          timestamp: 0,
        });
      } catch {
        return null;
      }
    });
  }

  /**
   * Verify, authorize, structurally validate, and apply one server change.
   *
   * This is the only path by which a signed Actions value advances cached
   * state. Each successful prefix is persisted before the next entry is read.
   */
  private async applyVerifiedChange(
    rawGroupId: string,
    state: DecryptedGroup,
    entry: GroupChangeLogEntry,
    options: {
      persist?: boolean;
      react?: boolean;
      stateVisibility?: 'complete' | 'group_join_info';
    } = {}
  ): Promise<DecryptedGroup> {
    if (
      this.serverSigningPublicKey &&
      !serverVerifySignature(
        { signingPublicKey: this.serverSigningPublicKey },
        serializeGroupChangeCommitment(entry.changeEpoch, entry.actions),
        entry.serverSignature
      )
    ) {
      throw new Error('INVALID_SERVER_SIGNATURE: Group change signature verification failed');
    }
    if (
      !Number.isInteger(entry.changeEpoch) ||
      entry.changeEpoch < 0 ||
      entry.changeEpoch > MAX_SUPPORTED_CHANGE_EPOCH
    ) {
      throw new Error(
        `UNSUPPORTED_CHANGE_EPOCH: Maximum ${MAX_SUPPORTED_CHANGE_EPOCH}, got ${entry.changeEpoch}`
      );
    }

    const encrypted = deserializeEncryptedGroupChange(entry.actions);
    try {
      assertValidEncryptedGroupChangeWire(encrypted, 'canonical');
    } catch (error) {
      throw new Error(
        `INVALID_CHANGE: ${
          error instanceof Error ? error.message : 'Signed Actions are malformed'
        }`
      );
    }
    const requiredEpoch = requiredGroupChangeEpoch(encrypted);
    if (entry.changeEpoch !== requiredEpoch) {
      throw new Error(
        `INVALID_CHANGE_EPOCH: Signed epoch ${entry.changeEpoch} does not match required epoch ${requiredEpoch}`
      );
    }
    const secretParams = await this.getSecretParams(rawGroupId);
    if (!encrypted.groupId || !bytesEqual(encrypted.groupId, secretParams.groupId)) {
      throw new Error('GROUP_BINDING_MISMATCH: Signed change names a different group');
    }
    if (encrypted.revision !== state.revision + 1 || entry.version !== encrypted.revision) {
      throw new Error(
        `INVALID_CHANGE_SEQUENCE: Expected ${state.revision + 1}, got Actions ${encrypted.revision} / entry ${entry.version}`
      );
    }

    const change = decryptChangeFields(encrypted, secretParams);
    const authorizationErrors = validateChangeAuthorization(state, change);
    if (authorizationErrors.length > 0) {
      throw new Error(`UNAUTHORIZED_CHANGE: ${authorizationErrors.join(', ')}`);
    }
    const structuralErrors = validateChangeStructure(state, change);
    if (structuralErrors.length > 0) {
      throw new Error(`INVALID_CHANGE: ${structuralErrors.join(', ')}`);
    }

    const nextState = applyGroupChange(state, change);
    if (options.stateVisibility === 'group_join_info') {
      if (
        !this.isRestrictedGroupJoinInfoChange(
          change,
          countGroupChangeActions(encrypted)
        )
      ) {
        throw new Error(
          'INVALID_CHANGE: GroupJoinInfo validation is restricted to one link-join action'
        );
      }
    } else if (!satisfiesLiveGroupAdministratorInvariant(nextState)) {
      throw new Error(
        'INVALID_CHANGE: Every non-terminated group must have at least one administrator'
      );
    }
    if (options.persist !== false) {
      if (this.requiresSenderKeyRotation(change)) {
        await this.store.storeGroupStateWithSenderKeyRotationBarrier(
          rawGroupId,
          nextState
        );
      } else {
        await this.store.storeGroupState(rawGroupId, nextState);
      }
    }
    if (options.react !== false) {
      if (this.requiresSenderKeyRotation(change)) {
        if (options.persist === false) {
          throw new Error(
            'INVALID_GROUP_REACTION: Cannot rotate without a persisted C7 barrier'
          );
        }
        await this.completePendingSenderKeyRotation(
          rawGroupId,
          nextState.revision
        );
      }
      if (this.changesMembership(change)) {
        await this.invalidateEndorsements(rawGroupId);
      }
    }
    return nextState;
  }

  /**
   * Revision 20's two §11 projection-only action surfaces.
   *
   * The normal C6 path evaluates result-state invariants against complete
   * verified state. A prospective link joiner cannot see the member list, so
   * only these additive self-actions may skip predicates that need it.
   */
  private isRestrictedGroupJoinInfoChange(
    change: DecryptedGroupChange,
    actionCount: number
  ): boolean {
    if (actionCount !== 1) return false;
    if (!bytesEqual(change.editorServiceIdBytes, serviceIdBinary(this.aci))) {
      return false;
    }
    if (change.newMembers.length === 1) {
      const member = change.newMembers[0]!;
      return (
        member.role === MemberRole.DEFAULT &&
        bytesEqual(member.aciBytes, this.aci.uuid)
      );
    }
    if (change.newRequestingMembers.length === 1) {
      return bytesEqual(
        change.newRequestingMembers[0]!.aciBytes,
        this.aci.uuid
      );
    }
    return false;
  }

  private changesMembership(
    change: DecryptedGroupChange
  ): boolean {
    return (
      change.newMembers.length > 0 ||
      change.deleteMembers.length > 0 ||
      change.newPendingMembers.length > 0 ||
      change.deletePendingMembers.length > 0 ||
      change.promotePendingMembers.length > 0 ||
      change.promotePendingPniAciMembers.length > 0 ||
      change.newRequestingMembers.length > 0 ||
      change.deleteRequestingMembers.length > 0 ||
      change.promoteRequestingMembers.length > 0 ||
      change.newBannedMembers.length > 0 ||
      change.deleteBannedMembers.length > 0
    );
  }

  private requiresSenderKeyRotation(
    change: DecryptedGroupChange
  ): boolean {
    return (
      change.deleteMembers.length > 0 ||
      change.newBannedMembers.length > 0 ||
      change.terminate === true
    );
  }

  private securityReactionPendingError(
    rawGroupId: string,
    revision: number,
    cause?: unknown
  ): Error {
    const error = new Error(
      `GROUP_CHANGE_ACCEPTED_SECURITY_REACTION_PENDING: Group ${rawGroupId} accepted revision ${revision}, but sender-key rotation remains pending`
    );
    error.name = 'GroupSecurityReactionPendingError';
    if (cause !== undefined) {
      (error as Error & { cause?: unknown }).cause = cause;
    }
    return error;
  }

  private async completePendingSenderKeyRotation(
    rawGroupId: string,
    revision: number
  ): Promise<void> {
    const acceptedState = await this.store.getGroupState(rawGroupId);
    if (!acceptedState || acceptedState.revision < revision) {
      throw this.securityReactionPendingError(rawGroupId, revision);
    }
    if (!this.onSenderKeyRotation) {
      throw this.securityReactionPendingError(rawGroupId, revision);
    }
    try {
      await this.onSenderKeyRotation(createGroupId(rawGroupId));
      await this.store.clearSenderKeyRotationBarrier(rawGroupId, revision);
    } catch (cause) {
      throw this.securityReactionPendingError(
        rawGroupId,
        revision,
        cause
      );
    }
  }

  /**
   * Retry and clear a durable C7 barrier, including after reconstruction.
   */
  async retryPendingSenderKeyRotation(groupId: GroupId | string): Promise<void> {
    const rawGroupId = extractGroupId(groupId);
    await withGroupMutationLock(this.store, rawGroupId, () => this.retryPendingSenderKeyRotationLocked(rawGroupId));
  }

  private async retryPendingSenderKeyRotationLocked(rawGroupId: string): Promise<void> {
    const revision = await this.store.getSenderKeyRotationBarrier(rawGroupId);
    if (revision === null) return;
    await this.completePendingSenderKeyRotation(rawGroupId, revision);
    await this.invalidateEndorsements(rawGroupId);
  }

  /**
   * Enforce C7 rotation readiness and C10 send eligibility.
   */
  async assertGroupSendAllowed(groupId: GroupId | string): Promise<void> {
    const rawGroupId = extractGroupId(groupId);
    const revision =
      await this.store.getSenderKeyRotationBarrier(rawGroupId);
    if (revision !== null) {
      throw new Error(
        `GROUP_SEND_BLOCKED_BY_SECURITY_REACTION: Sender-key rotation is pending for group ${rawGroupId} at accepted revision ${revision}`
      );
    }

    // The durable master key is the local boundary between Group System
    // groups and the pre-existing ad-hoc Sender Keys API. No master key means
    // this manager has no group authorization state to enforce.
    const masterKey = await this.store.getMasterKey(rawGroupId);
    if (masterKey === null) return;

    const state = await this.store.getGroupState(rawGroupId);
    if (state === null) {
      throw new Error(
        `GROUP_SEND_BLOCKED_BY_ELIGIBILITY: Managed group ${rawGroupId} has no verified accepted state`
      );
    }
    if (state.terminated) {
      throw new Error(
        `GROUP_SEND_BLOCKED_BY_ELIGIBILITY: Group ${rawGroupId} is terminated`
      );
    }
    if (!isMember(state, this.aci.uuid)) {
      throw new Error(
        `GROUP_SEND_BLOCKED_BY_ELIGIBILITY: Sender is not a member of group ${rawGroupId}`
      );
    }
    const aciServiceId = serviceIdBinary(this.aci);
    const pniServiceId =
      this.pni === undefined ? undefined : serviceIdBinary(this.pni);
    if (
      isBanned(state, aciServiceId) ||
      (pniServiceId !== undefined && isBanned(state, pniServiceId))
    ) {
      throw new Error(
        `GROUP_SEND_BLOCKED_BY_ELIGIBILITY: Sender is banned from group ${rawGroupId}`
      );
    }
    if (!canPerformAction(state, aciServiceId, GroupAction.SEND_MESSAGE)) {
      throw new Error(
        `GROUP_SEND_BLOCKED_BY_ELIGIBILITY: Sender cannot send messages under the permissions of group ${rawGroupId}`
      );
    }
  }


  // =========================================================================
  // Membership, Attribute & Invite-Link Operations (delegated)
  // =========================================================================

  private memberOpsContext(): GroupMemberOpsContext {
    return {
      store: this.store,
      aci: this.aci,
      pni: this.pni,
      profileKey: this.profileKey,
      profileKeyCredentialPublicKey: this.profileKeyCredentialPublicKey,
      getGroupState: (groupId) => this.getGroupState(groupId),
      getPresentationContext: () => this.getPresentationContext(),
      submitChange: (rawGroupId, currentState, change, memberPresentationContexts) =>
        this.submitChange(rawGroupId, currentState, change, memberPresentationContexts),
    };
  }

  private inviteJoinContext(): InviteJoinContext {
    return {
      store: this.store,
      server: this.server,
      aci: this.aci,
      withAuthRetry: (rawGroupId, fn) => this.withAuthRetry(rawGroupId, fn),
      getPresentationContext: () => this.getPresentationContext(),
      applyVerifiedChange: (rawGroupId, currentState, entry, options) =>
        this.applyVerifiedChange(rawGroupId, currentState, entry, options),
      decryptVerifiedSnapshot: (secretParams, snapshot) =>
        this.decryptVerifiedSnapshot(secretParams, snapshot),
      isReadableBySelf: (state) => this.isReadableBySelf(state),
      syncGroupLocked: (rawGroupId) => this.syncGroupLocked(rawGroupId),
      invalidateEndorsements: (rawGroupId) => this.invalidateEndorsements(rawGroupId),
    };
  }

  async addMember(groupId: GroupId, editorAci: Uint8Array, member: GroupMemberInput): Promise<void> {
    return addGroupMember(this.memberOpsContext(), groupId, editorAci, member);
  }

  async acceptMemberInvitation(groupId: GroupId): Promise<void> {
    return acceptGroupMemberInvitation(this.memberOpsContext(), groupId);
  }

  async declineMemberInvitation(groupId: GroupId, identity: "aci" | "pni" = "aci"): Promise<void> {
    return declineGroupMemberInvitation(this.memberOpsContext(), groupId, identity);
  }

  async removeMember(groupId: GroupId, editorAci: Uint8Array, targetAci: Uint8Array): Promise<void> {
    return removeGroupMember(this.memberOpsContext(), groupId, editorAci, targetAci);
  }

  async leaveGroup(groupId: GroupId, userAci: Uint8Array): Promise<void> {
    return leaveGroupMember(this.memberOpsContext(), groupId, userAci);
  }

  async modifyMemberRole(
    groupId: GroupId,
    editorAci: Uint8Array,
    targetAci: Uint8Array,
    newRole: MemberRole
  ): Promise<void> {
    return modifyGroupMemberRole(this.memberOpsContext(), groupId, editorAci, targetAci, newRole);
  }

  async banMember(groupId: GroupId, editorAci: Uint8Array, targetAci: Uint8Array): Promise<void> {
    return banGroupMember(this.memberOpsContext(), groupId, editorAci, targetAci);
  }

  async updateTitle(groupId: GroupId, editorAci: Uint8Array, title: string): Promise<void> {
    return updateGroupTitle(this.memberOpsContext(), groupId, editorAci, title);
  }

  async updateDescription(groupId: GroupId, editorAci: Uint8Array, description: string): Promise<void> {
    return updateGroupDescription(this.memberOpsContext(), groupId, editorAci, description);
  }

  async updateDisappearingMessagesTimer(
    groupId: GroupId,
    editorAci: Uint8Array,
    timerSeconds: number
  ): Promise<void> {
    return updateGroupDisappearingMessagesTimer(this.memberOpsContext(), groupId, editorAci, timerSeconds);
  }

  async updateAccessControl(
    groupId: GroupId,
    editorAci: Uint8Array,
    updates: Partial<AccessControl>
  ): Promise<void> {
    return updateGroupAccessControl(this.memberOpsContext(), groupId, editorAci, updates);
  }

  async setAnnouncementMode(
    groupId: GroupId,
    editorAci: Uint8Array,
    announcementsOnly: boolean
  ): Promise<void> {
    return setGroupAnnouncementMode(this.memberOpsContext(), groupId, editorAci, announcementsOnly);
  }

  async terminateGroup(groupId: GroupId, editorAci: Uint8Array): Promise<void> {
    return terminateGroupState(this.memberOpsContext(), groupId, editorAci);
  }

  async createInviteLink(groupId: GroupId, editorAci: Uint8Array): Promise<string> {
    return createGroupInviteLinkAction(this.memberOpsContext(), groupId, editorAci);
  }

  async joinViaInviteLink(
    url: string,
    userAci: Uint8Array,
    userProfileKey: Uint8Array
  ): Promise<{ groupId: GroupId; status: "joined" | "pending_approval" }> {
    return executeJoinViaInviteLink(this.inviteJoinContext(), url, userAci, userProfileKey);
  }

  // =========================================================================
  // Internal helpers
  // =========================================================================

  /**
   * Whether a server rejection means "you may not read this group at all".
   *
   * Only the `not_readable` FORBIDDEN carries that meaning. It is what the
   * server raises when the requester is banned or absent from the authorizing
   * roster. It is the sole rejection a client may interpret as revocation.
   *
   * The same code with reason `before_join` is the join-version floor. It
   * refuses one historical version while saying nothing about current access.
   * Treating it as revocation would mistranslate a live membership into
   * "revoked". Anything else (bad presentation, malformed request) is not an
   * access answer at all.
   *
   * @internal The client's group fetcher reads the same answer.
   */
  static isNotReadableRejection(error: unknown): boolean {
    return GroupManager.forbiddenReason(error) === 'not_readable';
  }

  /** The FORBIDDEN reason a server rejection carries, if any. */
  private static forbiddenReason(error: unknown): string | undefined {
    const data =
      error != null && typeof error === 'object' && 'data' in error
        ? (error as { data?: { code?: string; reason?: string } }).data
        : undefined;
    return data?.code === 'FORBIDDEN' ? data.reason : undefined;
  }

  /** Whether this client's verified local span still carries full-state read access. */
  private isReadableBySelf(state: DecryptedGroup): boolean {
    const aciServiceId = serviceIdBinary(this.aci);
    const pniServiceId =
      this.pni === undefined ? undefined : serviceIdBinary(this.pni);
    if (
      isBanned(state, aciServiceId) ||
      (pniServiceId !== undefined && isBanned(state, pniServiceId))
    ) {
      return false;
    }
    return (
      isMember(state, this.aci.uuid) ||
      isPending(state, aciServiceId) ||
      (pniServiceId !== undefined && isPending(state, pniServiceId))
    );
  }

  /** Verify the S14 commitment before parsing or installing a snapshot. */
  private verifyBaselineSignature(
    groupId: Uint8Array,
    snapshot: GroupSnapshot
  ): void {
    if (
      this.serverSigningPublicKey &&
      !serverVerifySignature(
        { signingPublicKey: this.serverSigningPublicKey },
        serializeGroupBaseline(
          groupId,
          snapshot.version,
          snapshot.encryptedState
        ),
        snapshot.baselineSignature
      )
    ) {
      throw new Error(
        'INVALID_SERVER_SIGNATURE: Group baseline signature verification failed'
      );
    }
  }

  /** Verify, bind, and decrypt one canonical full-state response. */
  private decryptVerifiedSnapshot(
    secretParams: GroupSecretParams,
    snapshot: GroupSnapshot
  ): DecryptedGroup {
    this.verifyBaselineSignature(secretParams.groupId, snapshot);
    const encryptedState = deserializeEncryptedGroup(snapshot.encryptedState);
    try {
      assertValidEncryptedGroupWire(encryptedState);
    } catch (error) {
      throw new Error(
        `INVALID_GROUP_SNAPSHOT: ${
          error instanceof Error ? error.message : 'Encrypted state is malformed'
        }`
      );
    }
    const expectedPublicParams = serializeGroupPublicParams(
      getGroupPublicParams(secretParams)
    );
    if (!bytesEqual(encryptedState.publicKey, expectedPublicParams)) {
      throw new Error(
        'GROUP_BINDING_MISMATCH: Snapshot public parameters do not match group'
      );
    }
    if (encryptedState.version !== snapshot.version) {
      throw new Error(
        `INVALID_CHANGE_SEQUENCE: Snapshot is ${encryptedState.version}, response is ${snapshot.version}`
      );
    }
    const state = decryptGroupState(secretParams, encryptedState);
    if (state.revision !== snapshot.version) {
      throw new Error(
        `INVALID_GROUP_SNAPSHOT: State revision ${state.revision} does not match ${snapshot.version}`
      );
    }
    return state;
  }

  /**
   * Get GroupSecretParams for a group from stored master key.
   */
  private async getSecretParams(rawGroupId: string): Promise<GroupSecretParams> {
    const masterKeyBytes = await this.store.getMasterKey(rawGroupId);
    if (!masterKeyBytes) {
      throw new Error(`MASTER_KEY_NOT_FOUND: No master key for group ${rawGroupId}`);
    }
    const mk = groupMasterKey(masterKeyBytes);
    return deriveGroupSecretParams(mk);
  }

  /**
   * Submit a change to the server and update local state.
   *
   * @param memberPresentationContexts - Optional presentation contexts for members
   *   being added. Keyed by ACI hex. The reference implementation always includes a presentation when
   *   adding a full member (AddMemberAction, PromotePending, etc.).
   */
  private async submitChange(
    rawGroupId: string,
    currentState: DecryptedGroup,
    change: DecryptedGroupChange,
    memberPresentationContexts?: ReadonlyMap<string, PresentationContext>
  ): Promise<void> {
    await withGroupMutationLock(this.store, rawGroupId, async () => {
      const MAX_VERSION_CONFLICT_RETRIES = 3;
      const latestCached = await this.store.getGroupState(rawGroupId);
      let state = latestCached && latestCached.revision > currentState.revision ? latestCached : currentState;
      for (let attempt = 0; attempt <= MAX_VERSION_CONFLICT_RETRIES; attempt++) {
        const editorServiceIdBytes =
          this.actionNamedSourceServiceId(change) ?? this.sourceServiceIdForState(state);
        const rebasedChange = { ...change, editorServiceIdBytes, revision: state.revision + 1 };
        const authorizationErrors = validateChangeAuthorization(state, rebasedChange);
        if (authorizationErrors.length > 0) throw new Error(`UNAUTHORIZED_CHANGE: ${authorizationErrors.join(', ')}`);
        const structuralErrors = validateChangeStructure(state, rebasedChange, 'submission');
        if (structuralErrors.length > 0) throw new Error(`INVALID_CHANGE: ${structuralErrors.join(', ')}`);
        const secretParams = await this.getSecretParams(rawGroupId);
        const actions = encryptAndSerializeChange(rebasedChange, secretParams, memberPresentationContexts);
        try {
          const entry = await this.withAuthRetry(rawGroupId, (auth) =>
            this.server.submitGroupChange(secretParams.groupId, state.revision, actions, new Uint8Array(0), auth)
          );
          await this.applyVerifiedChange(rawGroupId, state, entry);
          return;
        } catch (err: unknown) {
          const conflictData =
            err != null && typeof err === 'object' && 'data' in err
              ? (err as { data?: { code?: string } }).data
              : undefined;
          if (conflictData?.code !== 'VERSION_CONFLICT' || attempt === MAX_VERSION_CONFLICT_RETRIES) throw err;
          state = await this.syncGroupLocked(rawGroupId);
        }
      }
    });
  }

  /**
   * Mirror S3's action-named attribution before falling back to state lookup.
   *
   * A self-targeted pending delete exercises the named alias, as does a
   * PNI-to-ACI promotion. One accepted change may exercise only one alias.
   */
  private actionNamedSourceServiceId(
    change: DecryptedGroupChange
  ): Uint8Array | undefined {
    const aciServiceId = serviceIdBinary(this.aci);
    const pniServiceId =
      this.pni === undefined ? undefined : serviceIdBinary(this.pni);
    const candidates: Uint8Array[] = [];
    const addCandidate = (candidate: Uint8Array): void => {
      if (!candidates.some((current) => bytesEqual(current, candidate))) {
        candidates.push(candidate);
      }
    };

    for (const promotion of change.promotePendingPniAciMembers) {
      if (
        pniServiceId !== undefined &&
        bytesEqual(promotion.pniBytes, this.pni!.uuid)
      ) {
        addCandidate(pniServiceId);
      }
    }
    for (const removal of change.deletePendingMembers) {
      if (bytesEqual(removal.serviceIdBytes, aciServiceId)) {
        addCandidate(aciServiceId);
      } else if (
        pniServiceId !== undefined &&
        bytesEqual(removal.serviceIdBytes, pniServiceId)
      ) {
        addCandidate(pniServiceId);
      }
    }
    if (
      change.deleteRequestingMembers.some((target) =>
        bytesEqual(target, this.aci.uuid)
      )
    ) {
      addCandidate(aciServiceId);
    }

    if (candidates.length > 1) {
      throw new Error(
        'AMBIGUOUS_CHANGE_ATTRIBUTION: A change cannot exercise self-rights under multiple aliases'
      );
    }
    return candidates[0];
  }

  /**
   * Mirror S3's deterministic pre-state attribution for ordinary actions.
   *
   * ACI wins when both aliases occur in state. A PNI-only pending invitee is
   * attributed to that PNI so self-decline remains possible.
   */
  private sourceServiceIdForState(state: DecryptedGroup): Uint8Array {
    const aciServiceId = serviceIdBinary(this.aci);
    const aciMatches =
      isMember(state, this.aci.uuid) ||
      isPending(state, aciServiceId) ||
      state.requestingMembers.some((member) =>
        bytesEqual(member.aciBytes, this.aci.uuid)
      );
    if (aciMatches || this.pni === undefined) return aciServiceId;

    const pniServiceId = serviceIdBinary(this.pni);
    return isPending(state, pniServiceId)
      ? pniServiceId
      : aciServiceId;
  }
}
