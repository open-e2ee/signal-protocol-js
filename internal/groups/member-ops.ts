/**
 * Membership, attribute, access-control, termination, and invite-link mutation
 * operations for GroupManager.
 */

import {
  SERVICE_ID_ACI,
  serviceIdBinary,
  type ServiceId,
} from "../protocol/zk/groups";
import type { CredentialPublicKey } from "../protocol/zk/credentials/credentials";
import { bytesToHex } from "../../encoding/hex";
import { constantTimeEqual as bytesEqual } from "../crypto/utils";
import {
  AccessRequired,
  EnabledState,
  MemberRole,
  emptyGroupChange,
  type AccessControl,
  type DecryptedGroup,
  type DecryptedGroupChange,
  type DecryptedPendingMemberPromotion,
} from "./types";
import { GroupAction, canPerformAction, isBanned, isMember, isPending } from "./access-control";

import { createGroupInviteLink, generateInviteLinkPassword } from "./invite-link";
import { extractGroupId, type GroupId } from "./group-id";
import type { PresentationContext } from "./encrypted-state";
import { aciToServiceIdBytes, assertServiceIdBytes } from "./change-crypto";
import { classifyGroupMemberInput, type GroupMemberInput, type GroupStateStore, type InvitedGroupMemberInput, type PresentedGroupMemberInput } from "./manager-types";


export interface GroupMemberOpsContext {
  readonly store: GroupStateStore;
  readonly aci: ServiceId;
  readonly pni?: ServiceId;
  readonly profileKey: Uint8Array;
  readonly profileKeyCredentialPublicKey: CredentialPublicKey;
  getGroupState(groupId: GroupId): Promise<DecryptedGroup>;
  getPresentationContext(): Promise<PresentationContext>;
  submitChange(
    rawGroupId: string,
    currentState: DecryptedGroup,
    change: DecryptedGroupChange,
    memberPresentationContexts?: ReadonlyMap<string, PresentationContext>
  ): Promise<void>;
}

  // =========================================================================
  // Membership Operations
  // =========================================================================

  /**
   * Add a member to the group.
   *
   * @param groupId - Group identifier
   * @param editorAci - ACI of the user performing the action
   * A target with presentation material is added immediately. Otherwise the
   * target is invited without a profile key and presents when accepting.
   */
export async function addGroupMember(ctx: GroupMemberOpsContext, 
    groupId: GroupId,
    editorAci: Uint8Array,
    member: GroupMemberInput
  ): Promise<void> {
    const inputKind = classifyGroupMemberInput(member);
    const rawId = extractGroupId(groupId);
    const state = await ctx.getGroupState(groupId);

    // Authorization check
    const editorServiceIdBytes = aciToServiceIdBytes(editorAci);
    const change = emptyGroupChange(editorServiceIdBytes, state.revision + 1);
    if (inputKind === 'presented') {
      const presentedMember = member as PresentedGroupMemberInput;
      const assignedRole = member.role ?? MemberRole.DEFAULT;
      if (
        !canPerformAction(state, editorServiceIdBytes, GroupAction.ADD_MEMBER, {
          targetAciBytes: presentedMember.aciBytes,
          assignedRole,
        })
      ) {
        throw new Error('UNAUTHORIZED: Insufficient permissions to add member');
      }
      if (isMember(state, presentedMember.aciBytes)) {
        throw new Error('ALREADY_MEMBER: User is already a group member');
      }
      const targetServiceId = aciToServiceIdBytes(presentedMember.aciBytes);
      if (isBanned(state, targetServiceId)) {
        throw new Error('BANNED_MEMBER: User is banned from this group');
      }
      change.newMembers = [
        {
          aciBytes: presentedMember.aciBytes,
          role: assignedRole,
          profileKey: presentedMember.profileKey,
        },
      ];
      const { profileKeyCredential: proof } = presentedMember;
      const contexts = new Map<string, PresentationContext>([
        [
          bytesToHex(presentedMember.aciBytes),
          {
            credential: proof,
            credentialPublicKey: ctx.profileKeyCredentialPublicKey,
          },
        ],
      ]);
      await ctx.submitChange(rawId, state, change, contexts);
      return;
    }

    const invitedMember = member as InvitedGroupMemberInput;
    assertServiceIdBytes(invitedMember.serviceIdBytes);
    if (
      !canPerformAction(
        state,
        editorServiceIdBytes,
        GroupAction.ADD_MEMBER_PENDING_PROFILE_KEY,
        {
          targetServiceIdBytes: invitedMember.serviceIdBytes,
          assignedRole: invitedMember.role ?? MemberRole.DEFAULT,
        }
      )
    ) {
      throw new Error('UNAUTHORIZED: Insufficient permissions to invite member');
    }
    if (isPending(state, invitedMember.serviceIdBytes)) {
      throw new Error('ALREADY_PENDING: User already has an invitation');
    }
    if (isBanned(state, invitedMember.serviceIdBytes)) {
      throw new Error('BANNED_MEMBER: User is banned from this group');
    }
    change.newPendingMembers = [
      {
        serviceIdBytes: invitedMember.serviceIdBytes,
        role: invitedMember.role ?? MemberRole.DEFAULT,
      },
    ];
    await ctx.submitChange(rawId, state, change);
  }

  /**
   * Accept this client's pending profile-key invitation.
   *
   * The pending entry carries no profile key. Acceptance introduces the
   * client's own profile-key ciphertext together with the mandatory S12
   * presentation. It uses the PNI-to-ACI promotion when the invitation is
   * keyed by this account's PNI.
   */
export async function acceptGroupMemberInvitation(ctx: GroupMemberOpsContext, groupId: GroupId): Promise<void> {
    const rawId = extractGroupId(groupId);
    const state = await ctx.getGroupState(groupId);
    const aciServiceIdBytes = serviceIdBinary(ctx.aci);
    const pniServiceIdBytes =
      ctx.pni === undefined ? undefined : serviceIdBinary(ctx.pni);
    const pendingByPni =
      pniServiceIdBytes === undefined
        ? undefined
        : state.pendingMembers.find((member) =>
            bytesEqual(member.serviceIdBytes, pniServiceIdBytes)
          );
    const pendingByAci = state.pendingMembers.find((member) =>
      bytesEqual(member.serviceIdBytes, aciServiceIdBytes)
    );
    const pending = pendingByPni ?? pendingByAci;
    if (!pending) {
      throw new Error('INVITATION_NOT_FOUND: No pending invitation for this account');
    }
    if (
      pendingByPni &&
      pendingByAci &&
      pendingByPni.role !== pendingByAci.role
    ) {
      throw new Error(
        'INVITATION_ROLE_CONFLICT: ACI and PNI invitations assign different roles; decline one invitation before accepting'
      );
    }

    const change = emptyGroupChange(
      pendingByPni ? pniServiceIdBytes! : aciServiceIdBytes,
      state.revision + 1
    );
    const promoted: DecryptedPendingMemberPromotion = {
      aciBytes: ctx.aci.uuid,
      profileKey: ctx.profileKey,
    };
    if (pendingByPni) {
      change.promotePendingPniAciMembers = [
        { ...promoted, pniBytes: ctx.pni!.uuid },
      ];
    } else {
      change.promotePendingMembers = [promoted];
    }

    const presentationContext = await ctx.getPresentationContext();
    await ctx.submitChange(
      rawId,
      state,
      change,
      new Map([[bytesToHex(ctx.aci.uuid), presentationContext]])
    );
  }

  /**
   * Decline one of this account's pending profile-key invitations.
   *
   * Selecting the ACI invitation is the self-service resolution for a
   * conflicting dual ACI+PNI invitation before accepting the PNI invitation.
   */
export async function declineGroupMemberInvitation(ctx: GroupMemberOpsContext, 
    groupId: GroupId,
    identity: 'aci' | 'pni' = 'aci'
  ): Promise<void> {
    const rawId = extractGroupId(groupId);
    const state = await ctx.getGroupState(groupId);
    const serviceId =
      identity === 'aci'
        ? ctx.aci
        : ctx.pni;
    if (!serviceId) {
      throw new Error(
        'INVITATION_NOT_FOUND: This account has no PNI invitation identity'
      );
    }
    const serviceIdBytes = serviceIdBinary(serviceId);
    const pending = state.pendingMembers.find((member) =>
      bytesEqual(member.serviceIdBytes, serviceIdBytes)
    );
    if (!pending) {
      throw new Error(
        `INVITATION_NOT_FOUND: No pending ${identity.toUpperCase()} invitation for this account`
      );
    }

    const change = emptyGroupChange(serviceIdBytes, state.revision + 1);
    change.deletePendingMembers = [
      {
        serviceIdBytes,
        serviceIdCipherText: pending.serviceIdCipherText,
      },
    ];
    await ctx.submitChange(rawId, state, change);
  }

  /**
   * Remove a member from the group.
   *
   * Triggers sender key rotation for forward secrecy.
   *
   * @param groupId - Group identifier
   * @param editorAci - ACI of the user performing the action
   * @param targetAci - ACI of the member to remove
   */
export async function removeGroupMember(ctx: GroupMemberOpsContext, 
    groupId: GroupId,
    editorAci: Uint8Array,
    targetAci: Uint8Array
  ): Promise<void> {
    const rawId = extractGroupId(groupId);
    const state = await ctx.getGroupState(groupId);

    if (
      !canPerformAction(state, aciToServiceIdBytes(editorAci), GroupAction.REMOVE_MEMBER, {
        targetAciBytes: targetAci,
      })
    ) {
      throw new Error('UNAUTHORIZED: Insufficient permissions to remove member');
    }

    if (!isMember(state, targetAci)) {
      throw new Error('NOT_MEMBER: User is not a group member');
    }

    const change = emptyGroupChange(aciToServiceIdBytes(editorAci), state.revision + 1);
    change.deleteMembers = [targetAci];

    await ctx.submitChange(rawId, state, change);
  }

  /**
   * Leave the group (self-remove).
   *
   * @param groupId - Group identifier
   * @param userAci - ACI of the user leaving
   */
export async function leaveGroupMember(ctx: GroupMemberOpsContext, groupId: GroupId, userAci: Uint8Array): Promise<void> {
    await removeGroupMember(ctx, groupId, userAci, userAci);
  }

  /**
   * Modify a member's role.
   *
   * @param groupId - Group identifier
   * @param editorAci - ACI of the admin performing the action
   * @param targetAci - ACI of the member to modify
   * @param newRole - New role
   */
export async function modifyGroupMemberRole(ctx: GroupMemberOpsContext, 
    groupId: GroupId,
    editorAci: Uint8Array,
    targetAci: Uint8Array,
    newRole: MemberRole
  ): Promise<void> {
    const rawId = extractGroupId(groupId);
    const state = await ctx.getGroupState(groupId);

    const editorServiceIdBytes = aciToServiceIdBytes(editorAci);
    if (!canPerformAction(state, editorServiceIdBytes, GroupAction.MODIFY_MEMBER_ROLE)) {
      throw new Error('UNAUTHORIZED: Only admins can modify member roles');
    }

    if (!isMember(state, targetAci)) {
      throw new Error('NOT_MEMBER: User is not a group member');
    }

    const change = emptyGroupChange(editorServiceIdBytes, state.revision + 1);
    change.modifyMemberRoles = [{ aciBytes: targetAci, role: newRole }];

    await ctx.submitChange(rawId, state, change);
  }

  /**
   * Ban a member from the group.
   *
   * Removes the member if present and adds to ban list.
   * Triggers sender key rotation.
   *
   * @param groupId - Group identifier
   * @param editorAci - ACI of the admin
   * @param targetServiceId - ServiceId bytes of the user to ban
   */
export async function banGroupMember(ctx: GroupMemberOpsContext, 
    groupId: GroupId,
    editorAci: Uint8Array,
    targetServiceId: Uint8Array
  ): Promise<void> {
    const rawId = extractGroupId(groupId);
    const state = await ctx.getGroupState(groupId);
    assertServiceIdBytes(targetServiceId);

    const editorServiceIdBytes = aciToServiceIdBytes(editorAci);
    if (!canPerformAction(state, editorServiceIdBytes, GroupAction.BAN_MEMBER)) {
      throw new Error('UNAUTHORIZED: Only admins can ban members');
    }

    const change = emptyGroupChange(editorServiceIdBytes, state.revision + 1);

    // Only an ACI principal can occupy the full-member list.
    if (targetServiceId[0] === SERVICE_ID_ACI) {
      const targetAci = targetServiceId.slice(1);
      if (isMember(state, targetAci)) {
        change.deleteMembers = [targetAci];
      }
    }

    change.newBannedMembers = [{ serviceIdBytes: targetServiceId }];

    await ctx.submitChange(rawId, state, change);
  }

  // =========================================================================
  // Attribute Updates
  // =========================================================================

  /**
   * Apply a single attribute change to a group.
   *
   * Handles the common pattern: load state, check permissions, create change,
   * apply mutation, submit to server.
   */
async function applyAttributeChange(ctx: GroupMemberOpsContext, 
    groupId: GroupId,
    editorAci: Uint8Array,
    action: GroupAction,
    mutate: (change: DecryptedGroupChange) => void
  ): Promise<void> {
    const rawId = extractGroupId(groupId);
    const state = await ctx.getGroupState(groupId);
    const editorServiceIdBytes = aciToServiceIdBytes(editorAci);
    if (!canPerformAction(state, editorServiceIdBytes, action)) {
      throw new Error(`UNAUTHORIZED: Cannot perform ${action} — insufficient permissions`);
    }
    const change = emptyGroupChange(editorServiceIdBytes, state.revision + 1);
    mutate(change);
    await ctx.submitChange(rawId, state, change);
  }

  /**
   * Update the group title.
   */
export async function updateGroupTitle(ctx: GroupMemberOpsContext, groupId: GroupId, editorAci: Uint8Array, title: string): Promise<void> {
    await applyAttributeChange(ctx, groupId, editorAci, GroupAction.MODIFY_TITLE, (change) => {
      change.newTitle = { value: title };
    });
  }

  /**
   * Update the group description.
   */
export async function updateGroupDescription(ctx: GroupMemberOpsContext, 
    groupId: GroupId,
    editorAci: Uint8Array,
    description: string
  ): Promise<void> {
    await applyAttributeChange(ctx, 
      groupId,
      editorAci,
      GroupAction.MODIFY_DESCRIPTION,
      (change) => {
        change.newDescription = { value: description };
      }
    );
  }

  /**
   * Update the disappearing messages timer.
   */
export async function updateGroupDisappearingMessagesTimer(ctx: GroupMemberOpsContext, 
    groupId: GroupId,
    editorAci: Uint8Array,
    duration: number
  ): Promise<void> {
    await applyAttributeChange(ctx, 
      groupId,
      editorAci,
      GroupAction.MODIFY_DISAPPEARING_MESSAGES,
      (change) => {
        change.newTimer = { duration };
      }
    );
  }

  /**
   * Update access control settings.
   */
export async function updateGroupAccessControl(ctx: GroupMemberOpsContext, 
    groupId: GroupId,
    editorAci: Uint8Array,
    updates: Partial<AccessControl>
  ): Promise<void> {
    const rawId = extractGroupId(groupId);
    const state = await ctx.getGroupState(groupId);

    // All access control changes require admin
    const actions = [
      updates.attributes !== undefined && GroupAction.MODIFY_ATTRIBUTES_ACCESS,
      updates.members !== undefined && GroupAction.MODIFY_MEMBERS_ACCESS,
      updates.addFromInviteLink !== undefined && GroupAction.MODIFY_INVITE_LINK_ACCESS,
      updates.memberLabel !== undefined && GroupAction.MODIFY_MEMBER_LABEL_ACCESS,
    ].filter(Boolean) as GroupAction[];

    for (const action of actions) {
      if (!canPerformAction(state, aciToServiceIdBytes(editorAci), action)) {
        throw new Error('UNAUTHORIZED: Only admins can modify access control');
      }
    }

    const change = emptyGroupChange(aciToServiceIdBytes(editorAci), state.revision + 1);
    if (updates.attributes !== undefined) {
      change.newAttributeAccess = updates.attributes;
    }
    if (updates.members !== undefined) {
      change.newMemberAccess = updates.members;
    }
    if (updates.addFromInviteLink !== undefined) {
      change.newInviteLinkAccess = updates.addFromInviteLink;
    }
    if (updates.memberLabel !== undefined) {
      change.newMemberLabelAccess = updates.memberLabel;
    }

    await ctx.submitChange(rawId, state, change);
  }

  /**
   * Toggle announcement-only mode.
   */
export async function setGroupAnnouncementMode(ctx: GroupMemberOpsContext, 
    groupId: GroupId,
    editorAci: Uint8Array,
    enabled: boolean
  ): Promise<void> {
    await applyAttributeChange(ctx, 
      groupId,
      editorAci,
      GroupAction.MODIFY_ANNOUNCEMENTS,
      (change) => {
        change.newIsAnnouncementGroup = enabled ? EnabledState.ENABLED : EnabledState.DISABLED;
      }
    );
  }

  /**
   * Permanently terminate a group.
   *
   * Termination is an administrator-only, irreversible state transition and
   * triggers sender-key rotation through the verified-change reaction path.
   */
export async function terminateGroupState(ctx: GroupMemberOpsContext, groupId: GroupId, editorAci: Uint8Array): Promise<void> {
    await applyAttributeChange(ctx, 
      groupId,
      editorAci,
      GroupAction.TERMINATE_GROUP,
      (change) => {
        change.terminate = true;
      }
    );
  }

  // =========================================================================
  // Invite Links
  // =========================================================================

  /**
   * Create an invite link for the group.
   *
   * @param groupId - Group identifier
   * @param editorAci - ACI of the admin
   * @returns The invite link URL
   */
export async function createGroupInviteLinkAction(ctx: GroupMemberOpsContext, groupId: GroupId, editorAci: Uint8Array): Promise<string> {
    const rawId = extractGroupId(groupId);
    const state = await ctx.getGroupState(groupId);

    if (
      !canPerformAction(
        state,
        aciToServiceIdBytes(editorAci),
        GroupAction.MODIFY_INVITE_LINK_PASSWORD
      )
    ) {
      throw new Error('UNAUTHORIZED: Only admins can create invite links');
    }

    const masterKeyBytes = await ctx.store.getMasterKey(rawId);
    if (!masterKeyBytes) {
      throw new Error('MASTER_KEY_NOT_FOUND: No master key for group');
    }

    const password = generateInviteLinkPassword();

    // Update group state with new invite link password
    // editorServiceIdBytes must be 17 bytes (1 byte kind + 16 byte UUID)
    const editorServiceIdBytes = aciToServiceIdBytes(editorAci);
    const change = emptyGroupChange(editorServiceIdBytes, state.revision + 1);
    change.newInviteLinkPassword = password;
    // Enable invite link access if not already
    if (state.accessControl.addFromInviteLink === AccessRequired.UNSATISFIABLE) {
      change.newInviteLinkAccess = AccessRequired.ANY;
    }

    await ctx.submitChange(rawId, state, change);

    return createGroupInviteLink(masterKeyBytes, password);
  }
