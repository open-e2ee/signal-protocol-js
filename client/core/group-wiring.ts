/**
 * DefaultSignalProtocolClient collaborator: group-wiring.
 *
 * Extracted from client/client.ts.
 */

import type { ClientCoreHost } from './client-host';
import {
  EncryptionError,
  EncryptionErrorCode,
} from '../../types';
import {
  ContentHint,
} from '../../types/messages';
import {
  type SenderKeyDistributionMessage,
} from '../../internal/protocol/sender-keys';
import {
  extractGroupId,
} from '../../internal/groups';
import {
  readGroupInitStatus,
  type GroupInitStatus,
} from '../groups/group-init-status';

import type {
  SignalProtocolClientContext,
} from '../contracts/types';
import * as GroupOps from '../groups/groups';

import type {
  DecryptedGroup,
  AccessControl,
  GroupMemberInput,
} from '../../internal/groups';
import type {
  GroupId,
} from '../../internal/groups/group-id';

/**
 * Get GroupManager, throwing if not configured.
 */
export async function resolveGroupSession(
host: ClientCoreHost
) {
  if (!host.groupSessionFor || !host.config.groups) {
    throw new EncryptionError(
      'Groups not configured. Provide groups config to DefaultSignalProtocolClient.create().',
      EncryptionErrorCode.INITIALIZATION_FAILED
    );
  }
  const authority = host.config.groups.resolveAuthority
    ? await host.config.groups.resolveAuthority()
    : host.config.groups;
  return host.groupSessionFor(authority);
}

/**
 * The content hint of a group send. A `DataMessage` send is `Resendable`
 * unless the application sets another hint. A `Resendable` send keeps its
 * content in the send log, so the sender can answer a retry request with
 * it. When content recovery is off, or the send is a string or bytes with
 * no content timestamp, the sender cannot answer. The send then goes out
 * as `Default`, so no recipient waits for an answer, and the client logs
 * the downgrade once.
 */
export function groupContentHint(
host: ClientCoreHost,
requested: ContentHint | undefined,
  dataMessage: boolean
): ContentHint | undefined {
  if (requested !== undefined && requested !== ContentHint.Resendable) return requested;
  if (requested === undefined && !dataMessage) return undefined;
  const status = host._contentRecoveryStatus;
  if (dataMessage && status.enabled) return ContentHint.Resendable;
  if (!host.resendableDowngradeLogged) {
    host.resendableDowngradeLogged = true;
    host.logger.info('A group send goes out as Default, because the sender keeps no content to resend', {
      category: 'E2EE',
      data: {
        contentRecovery: status.enabled ? 'enabled' : 'disabled',
        ...(status.reason && { reason: status.reason }),
        dataMessage,
      },
    });
  }
  return ContentHint.Default;
}

// ============================================================================
// GROUP MESSAGING (Sender Keys)
// ============================================================================

/**
 * Create a new sender key for group messaging
 *
 * Call this when joining a group or when the group needs key rotation.
 * Distribute the returned message to all group members via pairwise sessions.
 *
 * @param groupId - Unique identifier for the group
 * @returns Distribution message to share with group members
 *
 * @example
 * ```typescript
 * // Create sender key when joining a group
 * const { distributionMessage } = await signal.createGroupSenderKey('group-123');
 *
 * // Distribute to all members via pairwise encryption
 * for (const member of groupMembers) {
 *   const encrypted = await signal.encryptMessage(member.address, JSON.stringify(distributionMessage));
 *   await sendToMember(member, encrypted);
 * }
 * ```
 */
export async function createGroupSenderKey(
host: ClientCoreHost,
groupId: string
): Promise<{
  senderKeyId: string;
  distributionMessage: SenderKeyDistributionMessage;
}> {
  return host.groupSenderKeys.run(groupId, (rawGroupId) =>
    GroupOps.createGroupSenderKey(host.ctx, host.senderKeyManager, rawGroupId)
  );
}

/**
 * Process a sender key distribution message from another group member
 *
 * Call this when receiving a sender key distribution message from a group member.
 * After processing, you can decrypt messages from that member.
 *
 * @param groupId - Group identifier
 * @param senderId - Sender's user ID
 * @param senderDeviceId - Sender's device ID
 * @param message - Distribution message containing the sender key
 *
 * @example
 * ```typescript
 * // Receive and process distribution message
 * const distributionMessage = JSON.parse(decryptedContent);
 * await signal.processGroupSenderKeyDistribution(
 *   'group-123',
 *   senderId,
 *   senderDeviceId,
 *   distributionMessage
 * );
 * ```
 */
export async function processGroupSenderKeyDistribution(
host: ClientCoreHost,
groupId: string,
  senderId: string,
  senderDeviceId: number,
  message: SenderKeyDistributionMessage
): Promise<void> {
  // Signal installs a distribution from an authenticated session with no
  // group check. The key decrypts nothing until group content that names
  // it passes the group checks.
  return host.groupSenderKeys.run(groupId, async (rawGroupId) => {
    return GroupOps.processSenderKeyDistribution(
      host.ctx, host.senderKeyManager, rawGroupId, senderId, senderDeviceId, message
    );
  });
}

/**
 * Encrypt a message for group using sender key (O(1) encryption)
 *
 * After creating your sender key and distributing it to members,
 * use this to encrypt messages. All group members can decrypt
 * the same ciphertext, making it efficient for large groups.
 *
 * This primitive adds no group context and checks no group master key.
 * Unless the plaintext carries a group context, a
 * `processIncomingEnvelope` receiver denies the output for a managed
 * group. A receiver with a `groups` config gives the reason
 * `legacy-no-context`, or `blocked` when the group is blocked. A receiver
 * with no `groups` config refuses the output with a
 * `GroupReceiveRefusedError` of reason `configuration`. Send managed group
 * content with `send`. A caller that delivers the bytes itself decrypts
 * them with `decryptEnvelope`, as a `sender_key` envelope.
 *
 * @param groupId - Group identifier
 * @param plaintext - Message to encrypt
 * @returns Framed SenderKeyMessage bytes
 *
 * @example
 * ```typescript
 * // Encrypt once, send to all members
 * const encrypted = await signal.encryptGroupMessage('group-123', 'Hello everyone!');
 *
 * // Broadcast same ciphertext to all members
 * for (const member of groupMembers) {
 *   await sendToMember(member, encrypted);
 * }
 * ```
 */
export async function encryptGroupMessage(
host: ClientCoreHost,
groupId: string, plaintext: string
): Promise<Uint8Array> {
  return host.groupSenderKeys.run(groupId, (rawGroupId) =>
    GroupOps.encryptGroupMessage(
      host.ctx,
      host.senderKeyManager,
      rawGroupId,
      plaintext,
      host.groupManager
        ? (candidateGroupId) => host.groupManager!.assertGroupSendAllowed(candidateGroupId)
        : undefined
    )
  );
}

/**
 * Rotate sender key for a group (forward secrecy on membership changes).
 *
 * ## When to Call
 *
 * Per Signal Protocol specification, rotate sender keys on **membership changes**:
 *
 * | Event | Action |
 * |-------|--------|
 * | Member REMOVED | **ALL members** must rotate (forward secrecy) |
 * | Member ADDED | Distribute current key to new member (no rotation needed) |
 * | Group metadata changed | Rotate recommended |
 *
 * **Important**: The reference implementation does NOT use periodic or message-count-based rotation.
 * Only rotate when membership changes to maintain forward secrecy.
 *
 * ## Why Rotate on Member Removal?
 *
 * After the group removes a member, they still hold the old sender key and could decrypt
 * future messages if nothing rotates the key. ALL remaining members must generate
 * new sender keys to prevent the removed member from reading future messages.
 *
 * @param groupId - Group identifier
 * @returns New distribution message to share with remaining members
 *
 * @example
 * ```typescript
 * // When removing a member from a group
 * async function onMemberRemoved(groupId: string, remainingMembers: Member[]) {
 *   // Rotate our sender key (forward secrecy)
 *   const { distributionMessage } = await signal.rotateGroupSenderKey(groupId);
 *
 *   // Distribute new key to remaining members via pairwise encryption
 *   for (const member of remainingMembers) {
 *     const encrypted = await signal.encryptMessage(
 *       member.address,
 *       JSON.stringify(distributionMessage)
 *     );
 *     await sendToMember(member, encrypted);
 *   }
 * }
 *
 * // When adding a member - no rotation needed, just distribute current key
 * async function onMemberAdded(groupId: string, newMember: Member) {
 *   const { distributionMessage } = await signal.createGroupSenderKey(groupId);
 *   // Or get existing: signal.getGroupSenderKeyDistribution(groupId)
 *   const encrypted = await signal.encryptMessage(
 *     newMember.address,
 *     JSON.stringify(distributionMessage)
 *   );
 *   await sendToMember(newMember, encrypted);
 * }
 * ```
 *
 * @see handleGroupMembershipChange - Helper method for common membership patterns
 */
export async function rotateGroupSenderKey(
host: ClientCoreHost,
groupId: string
): Promise<{
  senderKeyId: string;
  distributionMessage: SenderKeyDistributionMessage;
}> {
  return host.groupSenderKeys.run(groupId, (rawGroupId) =>
    GroupOps.rotateGroupSenderKey(
      host.ctx, host.senderKeyManager, rawGroupId, host.config.onGroupSenderKeyRotated
    )
  );
}

/**
 * Delete sender key when leaving a group
 *
 * @param groupId - Group identifier
 */
export async function deleteGroupSenderKey(
host: ClientCoreHost,
groupId: string
): Promise<void> {
  return host.groupSenderKeys.run(groupId, (rawGroupId) =>
    GroupOps.deleteGroupSenderKey(host.ctx, host.senderKeyManager, rawGroupId)
  );
}

/**
 * Check if we have a sender key for a group
 *
 * @param groupId - Group identifier
 * @returns True if sender key exists for this device
 */
export async function hasGroupSenderKey(
host: ClientCoreHost,
groupId: string
): Promise<boolean> {
  return host.groupSenderKeys.run(groupId, (rawGroupId) =>
    GroupOps.hasGroupSenderKey(host.ctx, rawGroupId)
  );
}

/**
 * Get the current sender key distribution message for a group
 *
 * If no sender key exists, returns null. Use createGroupSenderKey() first.
 *
 * @param groupId - Group identifier
 * @returns Distribution message or null if no key exists
 */
export async function getGroupSenderKeyDistribution(
host: ClientCoreHost,
groupId: string
): Promise<SenderKeyDistributionMessage | null> {
  return host.groupSenderKeys.run(groupId, (rawGroupId) =>
    GroupOps.getGroupSenderKeyDistribution(host.ctx, rawGroupId)
  );
}

/**
 * Distribute sender key to a specific user via pairwise encryption.
 *
 * Distribution messages travel through authenticated, encrypted
 * pairwise channels.
 *
 * This method:
 * 1. Gets or creates sender key for this group
 * 2. Encrypts the distribution message using pairwise Signal Protocol
 * 3. Sends via SESAME to all of the recipient's devices
 *
 * @param groupId - Group identifier
 * @param recipientUserId - Recipient user ID to distribute key to
 *
 * @example
 * ```typescript
 * // Distribute key to a specific user
 * await signal.distributeSenderKeyToUser('group-123', 'bob');
 * ```
 */
export async function distributeSenderKeyToUser(
host: ClientCoreHost,
groupId: string, recipientUserId: string
): Promise<void> {
  if (recipientUserId === host.userId) return;
  return host.withDeferredHooks(host.ctx, (context) =>
    host.groupSenderKeys.run(groupId, async (rawGroupId) => {
      const distribution = await getOrCreateSenderKeyDistribution(host, rawGroupId);
      await sendSenderKeyDistribution(host, rawGroupId, recipientUserId, distribution, context);
    })
  );
}

/** Called only while this client holds the group's Sender Key operation. */
async function getOrCreateSenderKeyDistribution(
host: ClientCoreHost,
groupId: string
): Promise<SenderKeyDistributionMessage> {
  const distribution = await GroupOps.getGroupSenderKeyDistribution(host.ctx, groupId);
  if (distribution) return distribution;
  return (await GroupOps.createGroupSenderKey(host.ctx, host.senderKeyManager, groupId)).distributionMessage;
}

async function sendSenderKeyDistribution(
host: ClientCoreHost,
groupId: string,
  recipientUserId: string,
  distribution: SenderKeyDistributionMessage,
  context: SignalProtocolClientContext
): Promise<void> {
  const payload = host.contentAdapter.serializeSenderKeyDistributionText(groupId, distribution);
  // An internal send: its intent stores `internal`, so no end reaches onSendOutcome.
  await host.sendWithContext(recipientUserId, payload, undefined, context, undefined, {
    driven: false,
    internal: true,
  });
  host.logger.debug('Distributed sender key to user', {
    category: 'E2EE',
    data: { groupId, recipientUserId, generation: distribution.generation },
  });
}

/**
 * Distribute sender key to all group members.
 *
 * Called after group creation or after key rotation.
 * Skips self and sends to all other members via pairwise encryption.
 *
 * @param groupId - Group identifier
 * @param memberUserIds - Array of all member user IDs
 *
 * @example
 * ```typescript
 * // After creating a group
 * const memberIds = ['alice', 'bob', 'charlie'];
 * await signal.distributeGroupSenderKey('group-123', memberIds);
 * ```
 */
export async function distributeGroupSenderKey(
host: ClientCoreHost,
groupId: string, memberUserIds: string[]
): Promise<void> {
  const recipients = memberUserIds.filter((id) => id !== host.userId);
  if (recipients.length === 0) return;
  return host.withDeferredHooks(host.ctx, (context) =>
    host.groupSenderKeys.run(groupId, async (rawGroupId) => {
    const distribution = await getOrCreateSenderKeyDistribution(host, rawGroupId);
    // Distribute to each member
    const results = await Promise.allSettled(
      recipients.map((userId) =>
        sendSenderKeyDistribution(host, rawGroupId, userId, distribution, context)
      )
    );

    // Count successes and failures
    const succeeded = results.filter((r) => r.status === 'fulfilled').length;
    const failed = results.filter((r) => r.status === 'rejected').length;

    host.logger.debug('Distributed sender key to group', {
      category: 'E2EE',
      data: { groupId: rawGroupId, succeeded, failed, total: recipients.length },
    });

    // If all failed, throw an error
    if (failed === recipients.length) {
      throw new EncryptionError(
        `Failed to distribute sender key to any group members`,
        EncryptionErrorCode.ENCRYPTION_FAILED
      );
    }
  })
  );
}

/**
 * Get statistics for a group sender key.
 *
 * Useful for debugging and monitoring group messaging health.
 *
 * @param groupId - Group identifier
 * @param senderId - Sender user identifier
 * @param senderDeviceId - Sender device identifier
 * @returns Stats including chain position, generation, and skipped keys count
 *
 * @example
 * ```typescript
 * const stats = await signal.getGroupSenderKeyStats('group-123', 'alice', 1);
 * console.log(`Chain at ${stats.chainIndex}, gen ${stats.generation}`);
 * console.log(`${stats.skippedKeysCount} skipped keys stored`);
 * ```
 */
export async function getGroupSenderKeyStats(
host: ClientCoreHost,
groupId: string,
  senderId: string,
  senderDeviceId: number
): Promise<{
  chainIndex: number;
  generation: number;
  skippedKeysCount: number;
}> {
  return host.groupSenderKeys.run(groupId, (rawGroupId) =>
    host.senderKeyManager.getStats(rawGroupId, senderId, senderDeviceId)
  );
}

/**
 * Handle group membership change with appropriate sender key actions.
 *
 * This convenience method applies the sender-key lifecycle for membership
 * changes:
 * - Member removed: Rotate sender key (forward secrecy)
 * - Member added: No rotation needed (just distribute current key)
 * - Metadata changed: Rotate recommended
 *
 * @param groupId - Group identifier
 * @param change - Type of membership change
 * @returns Distribution message if rotation occurred, for sending to members
 *
 * @example
 * ```typescript
 * // When a member is removed
 * const result = await signal.handleGroupMembershipChange(
 *   'group-123',
 *   'member_removed'
 * );
 *
 * if (result.rotated) {
 *   // Distribute new key to remaining members
 *   for (const member of remainingMembers) {
 *     const encrypted = await signal.encryptMessage(
 *       member.address,
 *       JSON.stringify(result.distributionMessage)
 *     );
 *     await sendToMember(member, encrypted);
 *   }
 * }
 * ```
 */
export async function handleGroupMembershipChange(
host: ClientCoreHost,
groupId: string,
  change: 'member_added' | 'member_removed' | 'metadata_changed'
): Promise<{
  rotated: boolean;
  distributionMessage?: SenderKeyDistributionMessage;
}> {
  if (change === 'member_removed' || change === 'metadata_changed') {
    // Per the Signal Protocol sender-key model: rotate on removal or metadata
    // change for forward secrecy.
    const { distributionMessage } = await rotateGroupSenderKey(host, groupId);
    return { rotated: true, distributionMessage };
  }

  // member_added: no rotation needed, just distribute current key
  return { rotated: false };
}

// ============================================================================
// GROUP STATE (Signal Private Group System)
// ============================================================================

/**
 * Create a new group.
 */
export async function createGroup(
host: ClientCoreHost,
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
  const created = await GroupOps.createGroup(
    host.ctx,
    await host.groups,
    creatorAci,
    creatorProfileKey,
    members,
    title,
    options
  );
  void host.groupKeySync?.groupJoined(extractGroupId(created.groupId));
  return created;
}

/**
 * Get decrypted group state (from cache or server).
 */
export async function getGroupState(
host: ClientCoreHost,
groupId: GroupId
): Promise<DecryptedGroup> {
  return GroupOps.getGroupState(host.ctx, await host.groups, groupId);
}

/**
 * Get the init status of a group on this device.
 *
 * @returns The status, or null when this device has no record of the group
 * @throws {EncryptionError} When the client has no groups config
 */
export async function getGroupInitStatus(
host: ClientCoreHost,
groupId: GroupId
): Promise<GroupInitStatus | null> {
  if (!host.groupStore) {
    throw new EncryptionError(
      'Groups not configured. Provide groups config to DefaultSignalProtocolClient.create().',
      EncryptionErrorCode.INITIALIZATION_FAILED
    );
  }
  return readGroupInitStatus(host.groupStore, extractGroupId(groupId));
}

/**
 * Sync group state from server.
 */
export async function syncGroup(
host: ClientCoreHost,
groupId: GroupId
): Promise<DecryptedGroup> {
  // A manual sync joins the receive fetch of the group, as one fetcher
  // owns each group's server work.
  const fetcher = host.groupFetcher;
  return GroupOps.syncGroup(
    host.ctx,
    fetcher
      ? { syncGroup: (id: GroupId) => fetcher.sync(extractGroupId(id)) }
      : await host.groups,
    groupId
  );
}

/**
 * Add a member to a group.
 */
export async function addGroupMember(
host: ClientCoreHost,
groupId: GroupId,
  editorAci: Uint8Array,
  member: GroupMemberInput
): Promise<void> {
  return GroupOps.addGroupMember(host.ctx, await host.groups, groupId, editorAci, member);
}

/** Accept this client's pending profile-key invitation. */
export async function acceptGroupMemberInvitation(
host: ClientCoreHost,
groupId: GroupId
): Promise<void> {
  await GroupOps.acceptGroupMemberInvitation(host.ctx, await host.groups, groupId);
  void host.groupKeySync?.groupJoined(extractGroupId(groupId));
}

/**
 * Decline this account's ACI- or PNI-keyed pending invitation.
 */
export async function declineGroupMemberInvitation(
host: ClientCoreHost,
groupId: GroupId,
  identity: 'aci' | 'pni' = 'aci'
): Promise<void> {
  return GroupOps.declineGroupMemberInvitation(host.ctx, await host.groups, groupId, identity);
}

/**
 * Remove a member from a group. Triggers sender key rotation.
 */
export async function removeGroupMember(
host: ClientCoreHost,
groupId: GroupId,
  editorAci: Uint8Array,
  targetAci: Uint8Array
): Promise<void> {
  return GroupOps.removeGroupMember(host.ctx, await host.groups, groupId, editorAci, targetAci);
}

/**
 * Leave a group.
 */
export async function leaveGroup(
host: ClientCoreHost,
groupId: GroupId, userAci: Uint8Array
): Promise<void> {
  return GroupOps.leaveGroup(host.ctx, await host.groups, groupId, userAci);
}

/**
 * Update a group's title.
 */
export async function updateGroupTitle(
host: ClientCoreHost,
groupId: GroupId, editorAci: Uint8Array, title: string
): Promise<void> {
  return GroupOps.updateGroupTitle(host.ctx, await host.groups, groupId, editorAci, title);
}

/**
 * Update a group's description.
 */
export async function updateGroupDescription(
host: ClientCoreHost,
groupId: GroupId,
  editorAci: Uint8Array,
  description: string
): Promise<void> {
  return GroupOps.updateGroupDescription(host.ctx, await host.groups, groupId, editorAci, description);
}

/**
 * Update a group's access control.
 */
export async function updateGroupAccessControl(
host: ClientCoreHost,
groupId: GroupId,
  editorAci: Uint8Array,
  updates: Partial<AccessControl>
): Promise<void> {
  return GroupOps.updateGroupAccessControl(host.ctx, await host.groups, groupId, editorAci, updates);
}

/**
 * Create an invite link for a group.
 */
export async function createGroupInviteLink(
host: ClientCoreHost,
groupId: GroupId, editorAci: Uint8Array
): Promise<string> {
  return GroupOps.createGroupInviteLink(host.ctx, await host.groups, groupId, editorAci);
}

/**
 * Join a group via invite link.
 */
export async function joinGroupViaInviteLink(
host: ClientCoreHost,
url: string,
  userAci: Uint8Array,
  userProfileKey: Uint8Array
): Promise<{ groupId: GroupId; status: 'joined' | 'pending_approval' }> {
  const joined = await GroupOps.joinGroupViaInviteLink(
    host.ctx,
    await host.groups,
    url,
    userAci,
    userProfileKey
  );
  // Only a join with membership sends the key now. A join that waits for
  // approval or fails stores the master key and no state, so no pass sends
  // its key until its state arrives. The next start, join or first sight
  // of an own device after that sends it.
  if (joined.status === 'joined') {
    void host.groupKeySync?.groupJoined(extractGroupId(joined.groupId));
  }
  return joined;
}
