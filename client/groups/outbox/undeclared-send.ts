import { SealedSenderAuthError } from '../../../types/errors';
import * as CryptoUtils from '../../../internal/crypto';
import type { GroupMemberDevice } from '../../../remote/signal-relay/types';
import {
  completeOutgoingMessageIntent,
  getOutgoingMessageIntent,
  outgoingMessageDeadlineAt,
  outgoingMessageIntentResult,
  reconcileOutgoingGroupDeviceSet,
  storeOutgoingMessageIntent,
  withOutgoingMessageIntentLock,
  type StoredOutgoingMessageIntent,
} from '../../../local/store/reliability';
import { releaseNewSendTimestamp, reserveNewSendTimestamp, type SendTimestampOrigin } from '../../send/send-timestamp';
import { intentBinaryAttachment } from '../../send/binary-send';
import type { SendOptions, SendResult } from '../../contracts/types';
import { groupDeviceKey, listedGroupDeviceChange, sharedBodyDevices } from '../group-device-set';
import { aggregateSignalProtocolRelayAcceptance, sendResultAcceptance, type SignalProtocolRelayPostAcceptance } from '../../signal-relay-wire/signal-relay-acceptance';
import { SEND_END_REPORT, storedSendEndError, type SendEndReportMark } from '../../send/send-deadline';
import {
  sealedSenderRequiredError,
  sharedBodyDestinations,
  messageDevice,
  postSharedBody,
  sentTranscript,
  isLoggedSend,
  sendLogDevices,
  storeSendLog,
  completeSendLog,
  type GroupOutboxContext,
  type SyncCopyRebuild,
  type SentTranscript,
} from './shared-body';
import {
  sendGroupDeviceMessage,
  dispatchPreMessages,
  leaveStaleSharedBody,
  renewRefreshedDeviceMessages,
} from './pre-messages';
import {
  sendDeclaredGroupIntent,
  replayDeclaredGroupIntent,
  rereadStoredGroupDevices,
} from './declared-send';

export async function sendStoredGroupIntent(
  context: GroupOutboxContext,
  initialIntent: StoredOutgoingMessageIntent,
  transcript: SentTranscript
): Promise<SendResult> {
  let intent = initialIntent;
  if (intent.kind !== 'group') throw new Error('Expected a group outbox intent');
  const groupCiphertext = intent.groupCiphertext;
  if (!groupCiphertext) throw new Error('Corrupt group outbox intent');
  const signalProtocolRelay = context.signalProtocolRelay;
  if (!signalProtocolRelay) {
    const localResult = {
      clientMessageId: intent.clientMessageId,
      messageId: `local-${intent.clientTimestamp}`,
      timestamp: intent.clientTimestamp,
      recipientDeviceCount: intent.groupRecipientDeviceCount ?? 0,
      groupId: intent.recipientId,
    };
    await completeOutgoingMessageIntent(context.storage, intent.clientMessageId, localResult);
    await completeSendLog(context, intent);
    return { ...localResult, clientTimestamp: intent.clientTimestamp };
  }

  let messageId = `group-${intent.recipientId}-${String(intent.clientTimestamp)}`;
  let timestamp = intent.clientTimestamp;
  let sharedSucceeded = false;
  let skippedUsers: string[] = [];
  let refusedDestinationCount: number | undefined;
  let sharedRefusals: readonly { userId: string; deviceId: number; code: string }[] = [];
  // The relay's answer to each post of the group message, for the send's acceptance.
  const acceptances: SignalProtocolRelayPostAcceptance[] = [];

  // The privacy policy of the pre-messages is checked before any post. A
  // required send posts no pre-message that names the sender, and a send
  // that cannot seal one posts nothing.
  const preMessages = intent.preMessages ?? [];
  const required =
    context.deliveryMode === 'required' ||
    intent.transportMode === 'sealed_sender_required' ||
    preMessages.some((message) => message.sealedSenderDeliveryMode === 'required');
  // The recipient phase ends here when it fails at or after the posting
  // deadline with an open destination, or when every open destination got
  // OPERATION_EXPIRED. Before that, the error is thrown with the deadline.
  try {
    if (preMessages.length > 0) {
      // One refresh covers the pre-messages and the group message.
      await context.refreshPreMessageEndorsements(intent.recipientId, [
        ...new Set([
          ...preMessages.map((message) => message.recipientUserId),
          ...(intent.groupSharedMessage?.recipientUserIds ?? []),
        ]),
      ]);
    }
    // Every pre-message is accepted or dropped before the group message.
    const dispatched = await dispatchPreMessages(context, intent, preMessages, required);
    intent = dispatched.intent;
    // A device that a pre-message repair refreshed, or whose session no longer
    // has the registration that the shared body names, leaves the shared body
    // of this attempt. It gets the key of the send when it has no handoff row,
    // and its own post under its current registration.
    const leaving = await leaveStaleSharedBody(
      context,
      intent,
      dispatched.refreshed,
      groupCiphertext,
      required
    );
    intent = leaving.intent;

    if (
      (intent.groupSharedMessage?.deliveryMode === 'required' || (required && Boolean(intent.groupSharedMessage))) &&
      !signalProtocolRelay.sendMultiRecipientUnidentified
    ) {
      throw sealedSenderRequiredError('Required group sealed-sender transport is unavailable', { groupId: intent.recipientId });
    }

    if (intent.groupSharedMessage && signalProtocolRelay.sendMultiRecipientUnidentified) {
      const auth = await context.resolveGroupAuthorization(
        intent.groupSharedMessage.groupId,
        intent.groupSharedMessage.recipientUserIds
      );
      if (!auth) {
        if (intent.groupSharedMessage.deliveryMode === 'required' || required) {
          throw sealedSenderRequiredError('Required group sealed-sender authorization is unavailable', { groupId: intent.recipientId });
        }
      } else {
        const shared = intent.groupSharedMessage;
        try {
          const result = await postSharedBody(context, intent, shared, auth, (sentMessageBase64, credential) =>
            context.postToSignalProtocolRelay(
              () =>
                signalProtocolRelay.sendMultiRecipientUnidentified!(
                  sentMessageBase64,
                  credential,
                  intent.clientTimestamp,
                  'user-visible',
                  shared.recipientUserIds,
                  intent.clientMessageId
                ),
              true,
              sharedBodyDestinations(intent.clientMessageId, sharedBodyDevices(shared))
            )
          );
          skippedUsers = result.uuids404;
          refusedDestinationCount = result.refusedDestinationCount;
          sharedRefusals = result.refusals ?? [];
          sharedSucceeded = true;
          acceptances.push(result);
        } catch (error) {
          if (!(error instanceof SealedSenderAuthError)) throw error;
          if (intent.groupSharedMessage.deliveryMode === 'required' || required) throw error;
          await context.prepareEach(intent.groupSharedMessage.recipientUserIds, (recipientUserId) =>
            context.reportIdentifiedFallback(recipientUserId)
          );
        }
      }
    }

    // A device that the shared body does not name gets its own post. A replay
    // keeps the stored body, so a device that the replay added is one. A
    // device that left the shared body of this attempt is one too.
    const sharedDevices = sharedSucceeded
      ? sharedBodyDevices(intent.groupSharedMessage!)
      : new Map<string, number>();
    for (const device of leaving.left) sharedDevices.delete(device);
    // The group-token receipt names each refused destination with its code. A
    // destination that the Relay refused as STALE_DEVICE leaves the shared set
    // and gets the device repair once. The refused count alone names no
    // device, so the send infers nothing from it.
    const refusedDevices = new Set(
      sharedRefusals
        .filter((refusal) => refusal.code === 'STALE_DEVICE')
        .map(groupDeviceKey)
        .filter((key) => sharedDevices.has(key))
    );
    for (const key of refusedDevices) sharedDevices.delete(key);
    const usersToRepair = new Set(skippedUsers);
    const forceIdentified = Boolean(intent.groupSharedMessage && !sharedSucceeded);
    const devicePosts = intent.deviceMessages.filter(
      (message) =>
        !sharedDevices.has(
          groupDeviceKey({ userId: message.recipientUserId, deviceId: message.recipientDeviceId })
        ) || usersToRepair.has(message.recipientUserId)
    );
    const posting = intent;
    const results = await context.sendPhase(
      devicePosts,
      (message) =>
        sendGroupDeviceMessage(
          context,
          posting,
          message,
          forceIdentified,
          required,
          refusedDevices.has(
            groupDeviceKey({ userId: message.recipientUserId, deviceId: message.recipientDeviceId })
          )
        ),
      'device'
    );
    const posted = results.filter((result) => result !== undefined);
    acceptances.push(...posted);
    // The shared body gives the message ID and time, else the first device
    // post. An acceptance that a RETRY_CONFLICT or a version 2
    // DELIVERY_ALREADY_ACCEPTED gave has no Relay receipt, so a post with a
    // receipt comes first.
    const first = sendResultAcceptance(acceptances);
    if (first) {
      messageId = first.messageId;
      timestamp = first.serverTimestamp;
    }

    if (skippedUsers.length > 0) {
      const refreshed = await context.resolveMemberDevices(intent.recipientId, {
        clientMessageId: intent.clientMessageId,
        groupMemberUserIds: skippedUsers,
      });
      const { added } = listedGroupDeviceChange(intent, refreshed, context.senderUserId);
      if (added.length > 0) {
        // The pre-messages come first. They give each added device a session
        // and the key of the send, so its device message names the
        // registration of that session, and the device can decrypt it.
        const handoffs = await context.prepareSenderKeyHandoffs(intent, refreshed);
        const additions = await context.prepareEach(added, (member) =>
          context.prepareDeviceMessage(
            member,
            intent.recipientId,
            groupCiphertext,
            intent.clientTimestamp,
            intent.contentHint
          )
        );
        // A device that the repair adds gets a send log row before its post.
        if (isLoggedSend(intent)) {
          await context.storage.appendSendLogRecipients(
            intent.clientMessageId,
            sendLogDevices(additions)
          );
        }
        intent = await reconcileOutgoingGroupDeviceSet(context.storage, intent.clientMessageId, {
          removed: [],
          preMessages: handoffs,
          deviceMessages: additions,
          syncMessages: [],
        });
        const dispatchedHandoffs = await dispatchPreMessages(context, intent, handoffs, required);
        // A device that a repair of its pre-message refreshed gets a device
        // message under its new session before its post.
        const renewal = await renewRefreshedDeviceMessages(
          context,
          dispatchedHandoffs.intent,
          dispatchedHandoffs.refreshed,
          additions,
          groupCiphertext
        );
        intent = renewal.intent;
        // The confirmation of the pre-messages removed the device message of
        // each device that the device list no longer shows. Only the additions
        // that the intent still holds get a post.
        const removedKeys = new Set(dispatchedHandoffs.removed.map(groupDeviceKey));
        const renewedOf = new Map(
          renewal.renewed.map((message) => [groupDeviceKey(messageDevice(message)), message])
        );
        const extended = intent;
        const additionResults = await context.sendPhase(
          additions.flatMap((message) => {
            const key = groupDeviceKey({
              userId: message.recipientUserId,
              deviceId: message.recipientDeviceId,
            });
            return removedKeys.has(key) ? [] : [renewedOf.get(key) ?? message];
          }),
          (message) => sendGroupDeviceMessage(context, extended, message, false, required),
          'device'
        );
        acceptances.push(...additionResults.filter((result) => result !== undefined));
      }
    }
  } catch (error) {
    return context.endRecipientPhase(intent, error);
  }

  // The sync copies start after every device post settles. They go to the
  // sender's own devices, so they are identified in every privacy mode: the
  // relay already knows the account that owns the destination mailbox.
  const syncing = intent;
  const rebuildSyncMessage = async (deviceId: number): Promise<SyncCopyRebuild> => {
    const content = await transcript();
    if (!content) return 'no-transcript';
    const [message] = await context.prepareSyncMessages(
      syncing.recipientId,
      content,
      syncing.clientTimestamp,
      syncing.clientMessageId,
      [{ userId: context.senderUserId, deviceId }]
    );
    return message;
  };
  // A sync copy that the posting deadline stopped keeps the sync phase
  // pending.
  const stopped = await context.sendPhase(
    intent.syncMessages,
    (message) => context.postSyncMessage(syncing, message, rebuildSyncMessage),
    'sync'
  );
  const syncPending = stopped.some(Boolean);

  const result = {
    clientMessageId: intent.clientMessageId,
    messageId,
    timestamp,
    recipientDeviceCount: intent.groupRecipientDeviceCount ?? intent.deviceMessages.length,
    ...aggregateSignalProtocolRelayAcceptance(acceptances),
    ...(refusedDestinationCount !== undefined && { refusedDestinationCount }),
    groupId: intent.recipientId,
  };
  await completeOutgoingMessageIntent(context.storage, intent.clientMessageId, result, {
    syncPending,
  });
  await completeSendLog(context, intent);
  const returned = { ...result, clientTimestamp: intent.clientTimestamp };
  return syncPending ? { ...returned, syncPending: true as const } : returned;
}


export async function sendGroupWithExactOutbox(
  context: GroupOutboxContext,
  groupId: string,
  plaintextBytes: Uint8Array,
  options: SendOptions & SendTimestampOrigin & SendEndReportMark & { clientMessageId: string }
): Promise<SendResult> {
  const report = options[SEND_END_REPORT];
  return withOutgoingMessageIntentLock(context.storage, options.clientMessageId, async () => {
    const plaintextDigest = CryptoUtils.bytesToBase64(await CryptoUtils.sha256(plaintextBytes));
    const groupMemberUserIds = [...new Set(options.groupMemberUserIds ?? [])].sort();
    const existing = await getOutgoingMessageIntent(context.storage, options.clientMessageId);

    if (existing) {
      if (
        existing.kind !== 'group' ||
        existing.recipientId !== groupId ||
        existing.plaintextDigest !== plaintextDigest ||
        (options.timestamp !== undefined && existing.clientTimestamp !== options.timestamp) ||
        JSON.stringify(existing.groupMemberUserIds) !== JSON.stringify(groupMemberUserIds)
      ) {
        throw new Error('A clientMessageId cannot identify two different logical sends');
      }
      // A send that ended at its posting deadline posts nothing again.
      if (!existing.result && existing.outcome) throw storedSendEndError(existing);
      context.bindEvidence(existing);
      // One transcript read serves every site of the replay.
      const transcript = sentTranscript(context, existing, plaintextBytes);
      if (context.deviceSets && context.signalProtocolRelay) {
        return replayDeclaredGroupIntent(context, context.deviceSets, existing, transcript);
      }
      // An undeclared intent completes with syncPending only when the posting
      // deadline stopped its sync posts, so a replay posts nothing.
      if (existing.result) {
        await completeSendLog(context, existing);
        return outgoingMessageIntentResult(existing)!;
      }
      return sendStoredGroupIntent(
        context,
        await rereadStoredGroupDevices(context, existing, transcript),
        transcript
      );
    }

    // A new send checks and reserves the timestamp before it prepares or
    // posts anything. The replays above keep the stored timestamp. A failure
    // before the intent write removes the reservation.
    const reservation = await reserveNewSendTimestamp(context.storage, options);
    let intent: StoredOutgoingMessageIntent;
    try {
      intent = await storeNewGroupIntent(
        context,
        groupId,
        plaintextBytes,
        plaintextDigest,
        groupMemberUserIds,
        reservation.timestamp,
        options
      );
    } catch (error) {
      // A failed release does not replace the error of the send.
      try {
        await releaseNewSendTimestamp(context.storage, reservation);
      } catch (releaseError) {
        context.warn('Failed to release the send timestamp reservation', {
          clientMessageId: reservation.clientMessageId,
          error: (releaseError as Error).message,
        });
      }
      throw error;
    }
    context.bindEvidence(intent);
    const transcript = sentTranscript(context, intent, plaintextBytes);
    if (context.deviceSets && context.signalProtocolRelay) {
      return sendDeclaredGroupIntent(context, context.deviceSets, intent, transcript);
    }
    return sendStoredGroupIntent(context, intent, transcript);
  }, report);
}


/**
 * Prepare and store a new group intent with its reserved client timestamp.
 * The send log entry comes before the intent.
 */
export async function storeNewGroupIntent(
  context: GroupOutboxContext,
  groupId: string,
  plaintextBytes: Uint8Array,
  plaintextDigest: string,
  groupMemberUserIds: string[],
  clientTimestamp: number,
  options: SendOptions & SendTimestampOrigin & SendEndReportMark & { clientMessageId: string }
): Promise<StoredOutgoingMessageIntent> {
  // The plaintext digest covers the caller's content, so a replay compares
  // like with like. The group gets the content with its context.
  const contentBytes = await context.prepareContent(groupId, plaintextBytes);
  // One device-list read for each member in this send.
  let memberRead: Promise<GroupMemberDevice[]> | undefined;
  const readMembers = () => (memberRead ??= context.resolveMemberDevices(groupId, options));
  const preparedPayload = await context.preparePayload(
    groupId,
    contentBytes,
    { ...options, timestamp: clientTimestamp },
    readMembers
  );
  const encryptedMessageBase64 = preparedPayload.ciphertext;
  const members = context.signalProtocolRelay ? await readMembers() : [];
  const otherMembers = members.filter((member) => member.userId !== context.senderUserId);
  const groupSharedMessage = await context.prepareSharedMessage(
    groupId,
    otherMembers,
    encryptedMessageBase64,
    options.contentHint
  );
  const deviceMessages = await context.prepareEach(otherMembers, (member) =>
    context.prepareDeviceMessage(
      member,
      groupId,
      encryptedMessageBase64,
      clientTimestamp,
      options.contentHint
    )
  );
  const syncMessages = context.signalProtocolRelay
    ? await context.prepareSyncMessages(
        groupId,
        contentBytes,
        clientTimestamp,
        options.clientMessageId,
        await context.resolveOwnDevices()
      )
    : [];

  const createdAt = Date.now();
  const intent: StoredOutgoingMessageIntent = {
    kind: 'group',
    clientMessageId: options.clientMessageId,
    recipientId: groupId,
    plaintextDigest,
    clientTimestamp,
    createdAt,
    deadlineAt: outgoingMessageDeadlineAt({ createdAt, clientTimestamp }),
    progressFromStart: true,
    transportMode: groupSharedMessage
      ? context.deliveryMode === 'required'
        ? 'sealed_sender_required'
        : 'sealed_sender_preferred'
      : 'identified',
    ...(preparedPayload.preMessages.length > 0 && {
      preMessages: preparedPayload.preMessages,
    }),
    deviceMessages,
    syncMessages,
    groupMemberUserIds,
    groupRecipientDeviceCount: otherMembers.length,
    groupCiphertext: encryptedMessageBase64,
    ...(preparedPayload.senderKeyDistributionId && {
      groupSenderKeyDistributionId: preparedPayload.senderKeyDistributionId,
    }),
    ...(groupSharedMessage && { groupSharedMessage }),
    ...(options.contentHint !== undefined && { contentHint: options.contentHint }),
    ...intentBinaryAttachment(options),
  };
  await storeSendLog(context, intent, contentBytes);
  await storeOutgoingMessageIntent(context.storage, intent);
  return intent;
}
