/**
 * Invite-link join workflow for GroupManager (both immediate join and admin-approval request).
 */

import { deriveGroupSecretParams, getGroupPublicParams, groupMasterKey, type GroupSecretParams, type ServiceId } from "../protocol/zk/groups";

import { serializeGroupPublicParams } from "../protocol/zk/groups/auth-credential";
import { bytesToHex } from "../../encoding/hex";
import { constantTimeEqual as bytesEqual } from "../crypto/utils";
import {
  AccessRequired,
  EnabledState,
  MemberRole,
  defaultAccessControl,
  emptyGroupChange,
  type DecryptedGroup,
} from "./types";
import { decryptGroupJoinInfo, type PresentationContext } from "./encrypted-state";
import { isMember } from "./access-control";

import { parseGroupInviteLink } from "./invite-link";
import { createGroupId, type GroupId } from "./group-id";
import { withGroupMutationLock } from "./group-locks";
import { deserializeEncryptedGroupJoinInfo } from "./wire";
import { aciToServiceIdBytes, encryptAndSerializeChange } from "./change-crypto";
import {
  MAX_GROUP_SIZE,
  forbiddenReason,
  isNotReadableRejection,
  type GroupAuthorization,
  type GroupChangeLogEntry,
  type GroupServer,
  type GroupSnapshot,
  type GroupStateStore,
} from "./manager-types";

export interface InviteJoinContext {
  readonly store: GroupStateStore;
  readonly server: GroupServer;
  readonly aci: ServiceId;
  withAuthRetry<T>(rawGroupId: string, fn: (auth: GroupAuthorization) => Promise<T>): Promise<T>;
  getPresentationContext(): Promise<PresentationContext>;
  applyVerifiedChange(
    rawGroupId: string,
    currentState: DecryptedGroup,
    entry: GroupChangeLogEntry,
    options?: {
      persist?: boolean;
      react?: boolean;
      stateVisibility?: "complete" | "group_join_info";
    }
  ): Promise<DecryptedGroup>;
  decryptVerifiedSnapshot(
    secretParams: GroupSecretParams,
    snapshot: GroupSnapshot
  ): DecryptedGroup;
  isReadableBySelf(state: DecryptedGroup): boolean;
  syncGroupLocked(rawGroupId: string): Promise<DecryptedGroup>;
  invalidateEndorsements(rawGroupId: string): Promise<void>;
}

export async function executeJoinViaInviteLink(ctx: InviteJoinContext, 
    url: string,
    userAci: Uint8Array,
    userProfileKey: Uint8Array
  ): Promise<{ groupId: GroupId; status: 'joined' | 'pending_approval' }> {
    if (!bytesEqual(userAci, ctx.aci.uuid)) {
      throw new Error('INVALID_JOIN_PRINCIPAL: Join target must match the authenticated ACI');
    }
    const parsed = parseGroupInviteLink(url);
    if (!parsed) {
      throw new Error('INVALID_INVITE_LINK: Could not parse invite link');
    }

    const mk = groupMasterKey(parsed.masterKey);
    const secretParams = deriveGroupSecretParams(mk);
    const groupIdHex = bytesToHex(secretParams.groupId);
    const groupIdPrefixed = createGroupId(groupIdHex);

    return withGroupMutationLock(ctx.store, groupIdHex, async () => {
      const hadMasterKey = (await ctx.store.getMasterKey(groupIdHex)) !== null;
      if (!hadMasterKey) {
        await ctx.store.storeMasterKey(groupIdHex, parsed.masterKey);
      }
      try {
        const cachedBaseline = await ctx.store.getGroupState(groupIdHex);

    // A non-member receives only the reduced projection. The password is
    // independently checked here and again with the eventual submission
    // (S10/S11).
    const result = await ctx.withAuthRetry(groupIdHex, (auth) =>
      ctx.server.getGroupJoinInfo(secretParams.groupId, parsed.inviteLinkPassword, auth)
    );
    if (!result) {
      throw new Error('GROUP_NOT_FOUND: Group no longer exists');
    }

    const encryptedJoinInfo = deserializeEncryptedGroupJoinInfo(result.encryptedJoinInfo);
    const joinInfo = decryptGroupJoinInfo(secretParams, encryptedJoinInfo);
    const expectedPublicParams = serializeGroupPublicParams(
      getGroupPublicParams(secretParams)
    );
    if (!bytesEqual(joinInfo.publicKey, expectedPublicParams)) {
      throw new Error(
        'GROUP_BINDING_MISMATCH: Join-info public parameters do not match invite'
      );
    }
    if (joinInfo.revision !== result.version) {
      throw new Error(
        `INVALID_CHANGE_SEQUENCE: Join info is ${joinInfo.revision}, response is ${result.version}`
      );
    }

    // An existing request is enough to read its own pending status even after
    // link rotation or disablement. It does not grant access to full state.
    if (joinInfo.pendingAdminApproval) {
      return { groupId: groupIdPrefixed, status: 'pending_approval' };
    }

    // Validate invite link access is enabled for a new request.
    if (
      joinInfo.addFromInviteLink === AccessRequired.UNSATISFIABLE ||
      joinInfo.addFromInviteLink === AccessRequired.UNKNOWN
    ) {
      throw new Error('INVITE_LINK_DISABLED: Invite links are disabled');
    }

    const decryptBoundSnapshot = (
      snapshot: GroupSnapshot,
      expectedVersion?: number
    ): DecryptedGroup => {
      if (expectedVersion !== undefined && snapshot.version !== expectedVersion) {
        throw new Error(
          `INVALID_CHANGE_SEQUENCE: Expected snapshot ${expectedVersion}, got ${snapshot.version}`
        );
      }
      return ctx.decryptVerifiedSnapshot(secretParams, snapshot);
    };

    // Preserve idempotency without exposing member lists to non-members. The
    // server either returns a full state, because the authenticated requester
    // is already readable under S10, or it rejects with FORBIDDEN. The link
    // flow then continues using only GroupJoinInfo.
    let readableResult: GroupSnapshot | null = null;
    try {
      readableResult = await ctx.withAuthRetry(groupIdHex, (auth) =>
        ctx.server.getGroup(secretParams.groupId, auth)
      );
    } catch (error: unknown) {
      if (!isNotReadableRejection(error)) throw error;
    }
    if (readableResult) {
      const readableState = decryptBoundSnapshot(readableResult);
      if (isMember(readableState, userAci)) {
        if (!cachedBaseline) {
          await ctx.store.storeGroupState(groupIdHex, readableState);
          return { groupId: groupIdPrefixed, status: 'joined' };
        }

        if (!ctx.isReadableBySelf(cachedBaseline)) {
          if (readableState.revision <= cachedBaseline.revision) {
            throw new Error(
              'INVALID_CHANGE_SEQUENCE: Re-entitlement baseline does not follow the revoked span'
            );
          }
          await ctx.store.storeGroupState(groupIdHex, readableState);
          return { groupId: groupIdPrefixed, status: 'joined' };
        }

        const synced = await ctx.syncGroupLocked(groupIdHex);
        if (synced.revision < readableState.revision) {
          if (ctx.isReadableBySelf(synced)) {
            throw new Error(
              'INVALID_CHANGE_SEQUENCE: Snapshot cannot bridge living group history'
            );
          }
          await ctx.store.storeGroupState(groupIdHex, readableState);
          return { groupId: groupIdPrefixed, status: 'joined' };
        }
        if (!isMember(synced, userAci)) {
          throw new Error(
            'INVALID_GROUP_STATE: Idempotent join no longer has member status'
          );
        }
        return { groupId: groupIdPrefixed, status: 'joined' };
      }
    }

    // Check group capacity
    if (joinInfo.memberCount >= MAX_GROUP_SIZE) {
      throw new Error(
        `GROUP_FULL: Group has reached maximum capacity of ${MAX_GROUP_SIZE} members`
      );
    }

    // This intentionally contains no member list. It is sufficient for the
    // state-decidable half of link-join authorization and for validating the
    // self-add transition without exposing existing membership (S10).
    const state: DecryptedGroup = {
      title: joinInfo.title,
      avatar: joinInfo.avatar,
      disappearingMessagesTimer: { duration: 0 },
      accessControl: {
        ...defaultAccessControl(),
        addFromInviteLink: joinInfo.addFromInviteLink,
      },
      revision: joinInfo.revision,
      members: [],
      pendingMembers: [],
      requestingMembers: [],
      inviteLinkPassword: new Uint8Array(0),
      description: joinInfo.description,
      isAnnouncementGroup: EnabledState.DISABLED,
      bannedMembers: [],
      terminated: false,
    };

    // editorServiceIdBytes must be 17 bytes (1 byte kind + 16 byte UUID)
    const editorServiceIdBytes = aciToServiceIdBytes(userAci);
    const change = emptyGroupChange(editorServiceIdBytes, state.revision + 1);
    const presentationCtx = await ctx.getPresentationContext();
    const memberContexts = new Map<string, PresentationContext>([
      [bytesToHex(userAci), presentationCtx],
    ]);

    // Admin approval path: add to requestingMembers instead of members
    if (joinInfo.addFromInviteLink === AccessRequired.ADMINISTRATOR) {
      change.newRequestingMembers = [
        {
          aciBytes: userAci,
          profileKey: userProfileKey,
        },
      ];

      const actions = encryptAndSerializeChange(change, secretParams, memberContexts);
      const entry = await ctx.withAuthRetry(groupIdHex, (auth) =>
        ctx.server.submitGroupChange(
          secretParams.groupId,
          state.revision,
          actions,
          parsed.inviteLinkPassword,
          auth
        )
      );
      await ctx.applyVerifiedChange(groupIdHex, state, entry, {
        persist: false,
        react: false,
        stateVisibility: 'group_join_info',
      });
      await ctx.invalidateEndorsements(groupIdHex);
      return { groupId: groupIdPrefixed, status: 'pending_approval' };
    }
    if (joinInfo.addFromInviteLink !== AccessRequired.ANY) {
      throw new Error(`INVITE_LINK_DISABLED: Unsupported invite-link mode`);
    }

    // Direct join path: add self as member
    change.newMembers = [
      {
        aciBytes: userAci,
        role: MemberRole.DEFAULT,
        profileKey: userProfileKey,
      },
    ];

    const actions = encryptAndSerializeChange(change, secretParams, memberContexts);
    const entry = await ctx.withAuthRetry(groupIdHex, (auth) =>
      ctx.server.submitGroupChange(
        secretParams.groupId,
        state.revision,
        actions,
        parsed.inviteLinkPassword,
        auth
      )
    );
    await ctx.applyVerifiedChange(groupIdHex, state, entry, {
      persist: false,
      react: false,
      stateVisibility: 'group_join_info',
    });

    if (cachedBaseline && ctx.isReadableBySelf(cachedBaseline)) {
      const synced = await ctx.syncGroupLocked(groupIdHex);
      if (isMember(synced, userAci)) {
        await ctx.invalidateEndorsements(groupIdHex);
        return { groupId: groupIdPrefixed, status: 'joined' };
      }
      if (ctx.isReadableBySelf(synced)) {
        throw new Error(
          'INVALID_CHANGE_SEQUENCE: Snapshot cannot bridge living group history'
        );
      }
      if (entry.version <= synced.revision) {
        throw new Error(
          'INVALID_CHANGE_SEQUENCE: Re-entitlement baseline does not follow the revoked span'
        );
      }
      // S10 intentionally stops a stale reader at its own revoking
      // transition. The accepted, signed rejoin establishes a new entitlement
      // boundary, so continue below and install that exact accepted snapshot
      // as the new baseline.
    } else if (cachedBaseline && entry.version <= cachedBaseline.revision) {
      throw new Error(
        'INVALID_CHANGE_SEQUENCE: Re-entitlement baseline does not follow the revoked span'
      );
    }

    // The accepted, signed self-add makes the requester a member. Only now may
    // the client request the full state. Fetch the exact historical version
    // established by that verified transition so a concurrent later mutation
    // cannot force an unverified snapshot jump.
    let fullResult: GroupSnapshot | null;
    try {
      fullResult = await ctx.withAuthRetry(groupIdHex, (auth) =>
        ctx.server.getGroup(secretParams.groupId, auth, entry.version)
      );
    } catch (error: unknown) {
      // This is a *versioned* read, so a 403 can carry three answers.
      //
      // The `not_readable` reason is revocation outright.
      //
      // The `not_a_member` reason means the membership the accepted self-add
      // just established is already gone. The requester is at most pending
      // again, so the join was revoked between acceptance and this read.
      //
      // The `before_join` reason is the one benign 403 here. The engine
      // raises it only for a requester holding a live tenure whose floor sits
      // above the requested version. Translating that into
      // GROUP_ACCESS_REVOKED would report a live member as removed, so it,
      // like every unreasoned rejection, propagates untranslated.
      const reason = forbiddenReason(error);
      if (reason !== 'not_readable' && reason !== 'not_a_member') throw error;
      // The join was accepted and signed, then revoked before this read. The
      // server authorizes reads at the current state, and the current state
      // no longer lists us. Surface the revocation instead of claiming a
      // membership we can neither read nor verify. No state is installed,
      // and from here this principal is the ordinary re-entitlement case: a
      // later re-add or approval serves a fresh signed baseline.
      throw new Error(
        'GROUP_ACCESS_REVOKED: Join was accepted, then revoked before its baseline could be read'
      );
    }
    if (!fullResult) {
      throw new Error(
        `GROUP_SNAPSHOT_NOT_FOUND: Accepted join snapshot ${entry.version} is unavailable`
      );
    }
    const joinedState = decryptBoundSnapshot(fullResult, entry.version);
    if (!isMember(joinedState, userAci)) {
      throw new Error('INVALID_GROUP_SNAPSHOT: Accepted join is absent from returned state');
    }
        await ctx.store.storeGroupState(groupIdHex, joinedState);
        await ctx.invalidateEndorsements(groupIdHex);
        return { groupId: groupIdPrefixed, status: 'joined' };
      } catch (error: unknown) {
        if (!hadMasterKey) await ctx.store.deleteMasterKey(groupIdHex).catch(() => undefined);
        throw error;
      }
    });
  }
