/**
 * SignalProtocolServiceCipher collaborator: sender-key-handoffs.
 *
 * Extracted from client/signal-service-cipher.ts.
 */

import type { ServiceCipherHost } from './cipher-host';
import type {
  GroupMemberDevice,
} from '../../remote/signal-relay/types';
import type {
  SenderKeyHandoffDevice,
} from '../../types/api';
import {
  EncryptionError,
  EncryptionErrorCode,
} from '../../types';
import {
  isRemovedDevice,
  type SesameMessage,
} from '../../internal/sesame/types';
import {
  type SenderKeyDistributionMessage,
} from '../../internal/protocol/sender-keys';
import {
  type SenderKeyHandoffKey,
  type SenderKeyHandoffTarget,
} from '../../internal/protocol/sender-keys/handoff-ledger';
import type {
  SendOptions,
} from '../contracts/types';
import * as CryptoUtils from '../../internal/crypto';
import {
  getOutgoingMessageIntent,
  getSentClientMessageIds,
  type StoredOutgoingDeviceMessage,
  type StoredOutgoingMessageIntent,
} from '../../local/store/reliability';
import {
  firstItemError,
} from '../../internal/concurrency/bounded-fan-out';
import {
  SignalProtocolRelayWorkStopped,
} from '../signal-relay-wire/signal-relay-work';
import {
  groupDeviceKey,
} from '../groups/group-device-set';
import {
  type ResolvedSealedSenderContext,
} from './sealed-sender';
import {
  type SenderKeyHandoffDistribution,
  type PreMessageRepair,
  type SendSessionCallbacks,
} from './cipher-contracts';

/**
 * The group of the group send that this client sent to the user at this
 * client timestamp, if any. A retry request names the failed message by
 * its timestamp, and the pre-messages of a group send have the timestamp
 * of the send. The members of a send name only its recipients. They are
 * never a source of current membership.
 */
export async function findSentGroupId(
host: ServiceCipherHost,
recipientUserId: string,
  clientTimestamp: number
): Promise<string | undefined> {
  for (const clientMessageId of await getSentClientMessageIds(host.storage, clientTimestamp)) {
    const intent = await getOutgoingMessageIntent(host.storage, clientMessageId);
    if (intent?.kind === 'group' && intent.groupMemberUserIds?.includes(recipientUserId)) {
      return intent.recipientId;
    }
  }
  return undefined;
}

/**
 * The current sender-key distribution of this device for a group, at the
 * current chain index, or null when the device has no sender key for the
 * group. It is read in the group operation, so no send or rotation of the
 * group runs at the same time.
 */
export async function currentGroupDistribution(
host: ServiceCipherHost,
groupId: string,
  stopSignal?: AbortSignal
): Promise<{ groupId: string; distribution: SenderKeyDistributionMessage } | null> {
  return host.groupSenderKeys.run(
    groupId,
    async (rawGroupId) => {
      const distribution = await host.senderKeyManager.getCurrentSenderKeyDistribution(
        rawGroupId,
        host.userId,
        host.deviceId
      );
      return distribution && { groupId: rawGroupId, distribution };
    },
    stopSignal
  );
}

/**
 * Delete the sender-key handoff rows of one device in one group, so the
 * next send gives the current key to that device. True when a row was
 * deleted. The caller runs it in the sender-key turn of the group.
 */
export function invalidateSenderKeyHandoff(
host: ServiceCipherHost,
groupId: string, device: SenderKeyHandoffDevice
): Promise<boolean> {
  return host.senderKeyHandoffs.invalidate(groupId, device);
}

/**
 * Delete the sender-key handoff rows of every device of one account in
 * every group. True when a row was deleted.
 */
export function invalidateAccountSenderKeyHandoffs(
host: ServiceCipherHost,
userId: string
): Promise<boolean> {
  return host.senderKeyHandoffs.invalidateAccount(userId);
}

/**
 * Delete the sender-key handoff rows that no current own key covers: every
 * row of a group with no own sender key, and each row whose senderKeyId is
 * not the current one. Each group runs in its own sender-key turn.
 *
 * @returns The count of deleted rows.
 */
export function sweepSenderKeyHandoffs(
host: ServiceCipherHost
): Promise<number> {
  return host.senderKeyHandoffs.sweep({
    currentSenderKeyId: async (groupId) =>
      (
        await host.senderKeyManager.getCurrentSenderKeyDistribution(
          groupId,
          host.userId,
          host.deviceId
        )
      )?.senderKeyId ?? null,
    inTurn: (groupId, task) => host.groupSenderKeys.run(groupId, () => task()),
  });
}

/**
 * Record the handoff row of a pre-message that the Relay accepted. A
 * pre-message with no handoff key or no registration ID, as an intent from
 * an earlier SDK version stores it, records no row, so the next send gives
 * the key again.
 */
export async function recordSenderKeyHandoff(
host: ServiceCipherHost,
groupId: string,
  message: StoredOutgoingDeviceMessage
): Promise<void> {
  if (!message.senderKeyHandoff || message.recipientRegistrationId === undefined) return;
  await host.senderKeyHandoffs.record(
    groupId,
    message.senderKeyHandoff,
    { userId: message.recipientUserId, deviceId: message.recipientDeviceId },
    message.recipientRegistrationId
  );
}

/**
 * The distribution of a replayed send. The attempt that prepared the send
 * kept its distribution in memory only, because the outbox is not
 * encrypted and must hold no chain key. A replay rebuilds the distribution
 * from the current sender key. Its chain index is past the group message
 * of the send, so a device that installs it decrypts the later group
 * messages of the sender, but not this one. Resolves to undefined when the
 * current sender key is not the key of the send: a rotation since the
 * send deleted the handoff rows of the group, and the next send gives the
 * current key to each device.
 */
export async function currentDistribution(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent
): Promise<SenderKeyHandoffDistribution | undefined> {
  const groupId = intent.recipientId;
  const current = await host.senderKeyManager.getCurrentSenderKeyDistribution(
    groupId,
    host.userId,
    host.deviceId
  );
  if (!current || current.senderKeyId !== intent.groupSenderKeyDistributionId) {
    host.logger.info('The sender key of a replayed group send is no longer current', {
      category: 'E2EE',
      data: { groupId, behavior: 'REPLAY_SENDER_KEY_ROTATED' },
    });
    return undefined;
  }
  return {
    key: { senderKeyId: current.senderKeyId, generation: current.generation },
    bytes: () => serializeSenderKeyDistribution(host, groupId, current),
  };
}

/**
 * The sender-key pre-messages that give the key of a stored group send to
 * the listed devices of other members that need it. The attempt that
 * prepared the send gives the distribution at the chain index of its group
 * message. A replay gives the current distribution when the current key is
 * still the key of the send. When the key rotated, a replay gives no
 * pre-message. The added devices recover through a retry request, and the
 * next send gives them the current key. `listed` holds only the devices
 * that can get a pre-message, as `GroupOutboxContext.prepareSenderKeyHandoffs`
 * states. A device that a stored pre-message of the intent targets gets no
 * second one. Each pre-message gets a new transport identity.
 */
export async function prepareIntentSenderKeyHandoffs(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  listed: readonly GroupMemberDevice[],
  repair: PreMessageRepair,
  sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined
): Promise<StoredOutgoingDeviceMessage[]> {
  const otherMembers = listed.filter((member) => member.userId !== host.userId);
  if (otherMembers.length === 0) return [];
  const distribution = repair.distribution ?? (await currentDistribution(host, intent));
  if (!distribution) return [];
  const preMessages = await prepareSenderKeyHandoffMessages(host, 
    intent.recipientId,
    otherMembers,
    distribution.key,
    distribution.bytes,
    intent.clientTimestamp,
    sessions,
    stopSignal,
    intent.preMessages ?? []
  );
  for (const message of preMessages) {
    const handoffId = await CryptoUtils.generateUuidV4();
    message.clientMessageId = `${intent.clientMessageId}:sender-key-distribution:${handoffId}`;
  }
  return preMessages;
}

/** The plaintext bytes of a sender-key distribution pre-message. */
function serializeSenderKeyDistribution(
host: ServiceCipherHost,
groupId: string,
  distributionMessage: SenderKeyDistributionMessage
): Uint8Array {
  return host.contentAdapter
    ? host.contentAdapter.serializeSenderKeyDistributionBytes(groupId, distributionMessage)
    : new TextEncoder().encode(
        JSON.stringify({
          senderKeyDistributionMessage: JSON.stringify({
            groupId,
            ...distributionMessage,
          }),
        })
      );
}

/**
 * Resolve the group roster to concrete devices via the relay.
 *
 * `options.groupMemberUserIds` is required for relayed group sends. Group
 * membership is local-first: each client derives it from its own decrypted
 * group state, and the relay deliberately keeps no server-side membership
 * map. A groupId → member lookup would hand the relay the social graph
 * the zero-knowledge group design exists to hide.
 */
export async function resolveGroupMemberDevices(
host: ServiceCipherHost,
groupId: string,
  options: SendOptions | undefined,
  stopSignal: AbortSignal | undefined
): Promise<GroupMemberDevice[]> {
  if (!options?.groupMemberUserIds?.length) {
    throw new EncryptionError(
      `Group send for ${groupId} requires options.groupMemberUserIds. ` +
        'The relay keeps no server-side membership map; resolve the roster ' +
        'from local group state and pass the member user IDs.',
      EncryptionErrorCode.ENCRYPTION_FAILED,
      { groupId }
    );
  }
  const deviceResults = await host.fanOut
    .all(
      options.groupMemberUserIds,
      (userId) => host.fanOut.request(() => host.signalProtocolRelay!.getActiveDevices(userId), stopSignal),
      stopSignal
    )
    .catch((error: unknown) => {
      throw firstItemError(error);
    });
  return deviceResults.flat();
}

export async function prepareGroupSenderKeyPayload(
host: ServiceCipherHost,
actualGroupId: string,
  plaintextBytes: Uint8Array,
  options: SendOptions & { clientMessageId: string; timestamp: number },
  sessions: SendSessionCallbacks | undefined,
  readMembers: () => Promise<GroupMemberDevice[]>,
  stopSignal: AbortSignal | undefined
): Promise<{
  ciphertext: Uint8Array;
  preMessages: StoredOutgoingDeviceMessage[];
  senderKeyDistributionId?: string;
  /** The distribution, for a repair in this attempt only. */
  distribution?: SenderKeyHandoffDistribution;
}> {
  const existingKey = await host.storage.getSenderKey(actualGroupId, host.userId, host.deviceId);
  if (!existingKey) {
    throw new EncryptionError(
      `No sender key for group ${actualGroupId}. Call createGroupSenderKey() first to create and distribute the key.`,
      EncryptionErrorCode.SESSION_NOT_FOUND,
      {
        groupId: actualGroupId,
        userId: host.userId,
        deviceId: host.deviceId,
      }
    );
  }

  // The age bound refuses an expired key at the encrypt below. An expired
  // key therefore rotates first. The rotation deletes the handoff rows of
  // the group, so every listed device gets the new key.
  if (await host.senderKeyManager.isOwnSenderKeyExpired(actualGroupId, host.userId, host.deviceId)) {
    host.logger.info('Sender key expired, auto-rotating', {
      category: 'E2EE',
      data: { groupId: actualGroupId },
    });
    await host.senderKeyManager.rotateSenderKey(actualGroupId, host.userId, host.deviceId);
  }
  let encrypted: { distribution: SenderKeyDistributionMessage; ciphertext: Uint8Array };
  try {
    encrypted = await encryptWithCurrentDistribution(host, actualGroupId, plaintextBytes);
  } catch (error) {
    if (
      !(error instanceof EncryptionError) ||
      error.code !== EncryptionErrorCode.SENDER_KEY_EXPIRED
    ) {
      throw error;
    }
    host.logger.info('Sender key expired, auto-rotating', {
      category: 'E2EE',
      data: { groupId: actualGroupId },
    });
    await host.senderKeyManager.rotateSenderKey(actualGroupId, host.userId, host.deviceId);
    encrypted = await encryptWithCurrentDistribution(host, actualGroupId, plaintextBytes);
  }
  const { distribution, ciphertext } = encrypted;
  if (!host.signalProtocolRelay) return { ciphertext, preMessages: [] };

  // The distribution is at the chain index of this message, so a device
  // that installs it decrypts this message. The bytes hold the chain key:
  // they stay in memory and never reach the outbox.
  const serialized = serializeSenderKeyDistribution(host, actualGroupId, distribution);
  const distributionBytes = () => serialized;
  const key: SenderKeyHandoffKey = {
    senderKeyId: distribution.senderKeyId,
    generation: distribution.generation,
  };
  const members = await readMembers();
  const preMessages = await prepareSenderKeyHandoffMessages(host, 
    actualGroupId,
    members.filter((member) => member.userId !== host.userId),
    key,
    distributionBytes,
    options.timestamp,
    sessions,
    stopSignal
  );
  // The index of each pre-message follows the member order.
  preMessages.forEach((message, index) => {
    message.clientMessageId = `${options.clientMessageId}:sender-key-distribution:${index}`;
  });
  return {
    ciphertext,
    preMessages,
    senderKeyDistributionId: distribution.senderKeyId,
    distribution: { key, bytes: distributionBytes },
  };
}

/**
 * Read the current distribution of the own sender key, then encrypt the
 * group message with that key. The distribution is at the chain index of
 * the message.
 */
async function encryptWithCurrentDistribution(
host: ServiceCipherHost,
groupId: string,
  plaintextBytes: Uint8Array
): Promise<{ distribution: SenderKeyDistributionMessage; ciphertext: Uint8Array }> {
  const distribution = await host.senderKeyManager.getCurrentSenderKeyDistribution(
    groupId,
    host.userId,
    host.deviceId
  );
  if (!distribution) {
    throw new EncryptionError(
      `No sender key for group ${groupId}. Call createGroupSenderKey() first to create and distribute the key.`,
      EncryptionErrorCode.SESSION_NOT_FOUND,
      { groupId, userId: host.userId, deviceId: host.deviceId }
    );
  }
  const ciphertext = await host.senderKeyManager.encryptGroupMessage(
    groupId,
    host.userId,
    host.deviceId,
    plaintextBytes
  );
  return { distribution, ciphertext };
}

/**
 * The sender-key pre-messages of a send: one distribution pre-message for
 * each listed device of another member that has no handoff row for the
 * current key and the current session with the device. A device with no
 * session gets one first, and the freshness window of the device list
 * does not apply to it. The sender's own devices are never targets: they
 * get the transcript.
 *
 * Each recipient has a session and a resolved privacy policy before the
 * first distribution encryption, so a required send that cannot seal a
 * pre-message makes no peer ratchet effect.
 *
 * A device that cannot take the distribution is skipped, and the next send
 * tries it again, because it has no row. Only the listed devices count for
 * the failure rule. The send fails for a member when each listed device of
 * the member that needs the key fails, and no other listed device of the
 * member has the key. A listed device has the key when it has a row, or
 * when a `pending` pre-message targets it, so such a device is not a
 * target. `GroupOutboxContext.prepareSenderKeyHandoffs` states the same
 * rule.
 */
async function prepareSenderKeyHandoffMessages(
host: ServiceCipherHost,
groupId: string,
  otherMembers: readonly GroupMemberDevice[],
  key: SenderKeyHandoffKey,
  distributionBytes: () => Uint8Array,
  timestamp: number,
  sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined,
  pending: readonly StoredOutgoingDeviceMessage[] = []
): Promise<StoredOutgoingDeviceMessage[]> {
  const targets = await senderKeyHandoffTargets(host, otherMembers);
  const pendingDevices = new Set(
    pending.map((message) =>
      groupDeviceKey({ userId: message.recipientUserId, deviceId: message.recipientDeviceId })
    )
  );
  const needing = (await host.senderKeyHandoffs.devicesNeedingKey(groupId, key, targets)).filter(
    (target) => !pendingDevices.has(groupDeviceKey(target))
  );
  if (needing.length === 0) return [];
  const bytes = distributionBytes();
  const recipientUserIds = [...new Set(needing.map((target) => target.userId))];
  await host.refreshPreMessageEndorsements(groupId, recipientUserIds);
  const sealedSenders = await host.fanOut
    .all(
      recipientUserIds,
      async (recipientUserId) => {
        await ensureSenderKeyHandoffSessions(host, 
          recipientUserId,
          needing.filter((target) => target.userId === recipientUserId),
          otherMembers.filter((member) => member.userId === recipientUserId),
          sessions
        );
        return host.signalProtocolRelay?.sendMultiRecipientUnidentified
          ? host.resolveDistributionSealedSender(recipientUserId, groupId)
          : host.useIdentifiedDeliveryOrThrow(
              recipientUserId,
              'anonymous relay capability is not configured'
            );
      },
      stopSignal
    )
    .catch((error: unknown) => {
      throw firstItemError(error);
    });
  const prepared = await host.fanOut
    .all(
      recipientUserIds,
      (recipientUserId, index) =>
        prepareUserSenderKeyHandoffs(host, 
          groupId,
          recipientUserId,
          needing.filter((target) => target.userId === recipientUserId),
          targets.filter(
            (target) => target.userId === recipientUserId && !needing.includes(target)
          ).length,
          key,
          bytes,
          timestamp,
          sealedSenders[index] ?? null
        ),
      stopSignal
    )
    .catch((error: unknown) => {
      throw firstItemError(error);
    });
  return prepared.flat();
}

/**
 * Each member device with the registration ID of its current session. A
 * device whose record is marked removed has none, so it needs the key and
 * the session step reads its device list again, which relists it.
 */
function senderKeyHandoffTargets(
host: ServiceCipherHost,
members: readonly GroupMemberDevice[]
): Promise<SenderKeyHandoffTarget[]> {
  return Promise.all(
    members.map(async ({ userId, deviceId }) => {
      const record = await host.sesameManager.getDeviceRecord(userId, deviceId);
      return {
        userId,
        deviceId,
        registrationId:
          record && !isRemovedDevice(record)
            ? record.session?.currentSession?.remoteRegistrationId
            : undefined,
      };
    })
  );
}

/**
 * Give a session to each device of one member that needs the sender key
 * and has none. The freshness window of the device list does not apply.
 * The list is the one that this send read.
 */
async function ensureSenderKeyHandoffSessions(
host: ServiceCipherHost,
recipientUserId: string,
  needing: readonly SenderKeyHandoffTarget[],
  listed: readonly GroupMemberDevice[],
  sessions: SendSessionCallbacks | undefined
): Promise<void> {
  if (needing.every((target) => target.registrationId !== undefined)) return;
  const hasActiveSession = await host.hasActiveSession(recipientUserId);
  if (!sessions) {
    if (hasActiveSession) return;
    throw new EncryptionError(
      `No session with ${recipientUserId} and auto-establishment not configured`,
      EncryptionErrorCode.SESSION_NOT_FOUND,
      { recipientUserId }
    );
  }
  await host.readRecipientDeviceList(
    recipientUserId,
    sessions,
    hasActiveSession,
    undefined,
    listed
  );
}

/**
 * Encrypt the distribution for each device of one member that needs it.
 * Each pre-message carries the registration ID of the session that
 * encrypted it and the key that it gives, for the handoff row.
 *
 * @param handedOff - The count of listed devices of the member that have a
 *   row or that a pending pre-message targets
 */
async function prepareUserSenderKeyHandoffs(
host: ServiceCipherHost,
groupId: string,
  recipientUserId: string,
  needing: readonly SenderKeyHandoffTarget[],
  handedOff: number,
  key: SenderKeyHandoffKey,
  distributionBytes: Uint8Array,
  timestamp: number,
  sealedSender: ResolvedSealedSenderContext | null
): Promise<StoredOutgoingDeviceMessage[]> {
  const stored: StoredOutgoingDeviceMessage[] = [];
  const failures: string[] = [];
  for (const { deviceId } of needing) {
    let message: SesameMessage;
    let registrationId: number | undefined;
    try {
      // A device that is still removed after the session step gets no
      // distribution. Its device list read failed, and the next send tries
      // it again, because it has no row.
      const record = await host.sesameManager.getDeviceRecord(recipientUserId, deviceId);
      if (record && isRemovedDevice(record)) {
        throw new Error('the device record is marked removed');
      }
      message = await host.sesameManager.sendMessage(recipientUserId, deviceId, distributionBytes, {
        clientTimestamp: timestamp,
        includeSyncMessages: false,
      });
      registrationId = await host.sesameManager.getRemoteRegistrationId(
        recipientUserId,
        deviceId
      );
    } catch (error) {
      if (error instanceof SignalProtocolRelayWorkStopped) throw error;
      const reason = error instanceof Error ? error.message : String(error);
      failures.push(`${String(deviceId)}: ${reason}`);
      host.logger.warn('Skipped the sender-key distribution of a device', {
        category: 'E2EE',
        error: error instanceof Error ? error : new Error(reason),
        data: { groupId, recipientUserId, recipientDeviceId: deviceId },
      });
      continue;
    }
    const identified = await host.prepareStoredDirectDeviceMessage(message, null, undefined);
    if (registrationId !== undefined) identified.recipientRegistrationId = registrationId;
    identified.senderKeyHandoff = { senderKeyId: key.senderKeyId, generation: key.generation };
    stored.push(
      sealedSender
        ? await host.sealStoredDeviceMessage(
            identified,
            sealedSender,
            sealedSender.config.deliveryMode === 'required' ? 'required' : 'preferred'
          )
        : identified
    );
  }
  if (stored.length === 0 && failures.length > 0 && handedOff === 0) {
    throw new EncryptionError(
      `Failed to send the sender key to all ${String(failures.length)} devices of ${recipientUserId}: ${failures.join(', ')}`,
      EncryptionErrorCode.ENCRYPTION_FAILED,
      { groupId, recipientUserId }
    );
  }
  return stored;
}
