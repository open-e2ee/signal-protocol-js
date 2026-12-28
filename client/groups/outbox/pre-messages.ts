import type { GroupMemberDevice, SealedSenderAuth } from '../../../remote/signal-relay/types';
import {
  confirmOutgoingPreMessages,
  outgoingDestinationProgressKey,
  reconcileOutgoingGroupDeviceSet,
  replaceOutgoingGroupPreMessages,
  type StoredOutgoingDeviceMessage,
  type StoredOutgoingMessageIntent,
} from '../../../local/store/reliability';
import { groupDeviceKey, sharedBodyDevices } from '../group-device-set';
import type { SignalProtocolRelayPostAcceptance } from '../../signal-relay-wire/signal-relay-acceptance';
import { sendDestinations } from '../../send/send-deadline';
import {
  sealedSenderRequiredError,
  requiresSealedSender,
  type GroupOutboxContext,
  type DevicePostDeclaration,
} from './shared-body';

export async function sendStoredDeviceMessage(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent,
  message: StoredOutgoingDeviceMessage,
  forceIdentified = false,
  declaration?: DevicePostDeclaration
): Promise<SignalProtocolRelayPostAcceptance> {
  const signalProtocolRelay = context.signalProtocolRelay;
  if (!signalProtocolRelay) throw new Error('Relay is required for a stored group transmission');
  const required = message.sealedSenderDeliveryMode === 'required' || requiresSealedSender(context, intent);
  if (message.sealedSenderMessage && !signalProtocolRelay.sendMultiRecipientUnidentified) {
    if (required) {
      throw sealedSenderRequiredError('Required group sealed-sender transport is unavailable', { recipientUserId: message.recipientUserId });
    }
    return sendStoredDeviceMessage(context, intent, message, true, declaration);
  }
  if (forceIdentified || !message.sealedSenderMessage) {
    if (required) {
      throw sealedSenderRequiredError('Required group sealed-sender delivery cannot fall back to identified transport', {
        recipientUserId: message.recipientUserId,
        groupId: intent.recipientId,
      });
    }
    const acceptance = await context.postToSignalProtocolRelay(
      () =>
        signalProtocolRelay.send({
          targetUserId: message.recipientUserId,
          targetDeviceId: message.recipientDeviceId,
          senderUserId: context.senderUserId,
          senderDeviceId: context.senderDeviceId,
          ciphertext: message.ciphertext,
          messageType: message.messageType,
          deliveryClass: 'user-visible',
          timestamp: message.timestamp,
          clientMessageId: intent.clientMessageId,
          ...(message.recipientRegistrationId !== undefined && {
            recipientRegistrationId: message.recipientRegistrationId,
          }),
          ...(intent.contentHint !== undefined && { contentHint: intent.contentHint }),
          ...(declaration && { declaredDeviceIds: declaration.deviceIds }),
        }),
      false,
      sendDestinations(intent.clientMessageId, [message])[0]!
    );
    declaration?.routes.set(acceptance, 'identified-direct');
    return acceptance;
  }

  const auth: SealedSenderAuth | null =
    message.sealedSenderAuthorization === 'access_key' && message.sealedSenderAccessKey
      ? {
          type: 'accessKey',
          unidentifiedAccessKey: message.sealedSenderAccessKey,
        }
      : message.sealedSenderAuthorization === 'group_send_token'
        ? await context.resolveGroupAuthorization(intent.recipientId, [message.recipientUserId])
        : null;
  if (!auth) {
    if (required) {
      throw sealedSenderRequiredError('Required group sealed-sender authorization is unavailable', { recipientUserId: message.recipientUserId });
    }
    return sendStoredDeviceMessage(context, intent, message, true, declaration);
  }
  if (!declaration || auth.type !== 'accessKey') {
    return context.sendPreparedSealedDevice(intent, message, auth);
  }
  const acceptance = await context.sendPreparedSealedDevice(
    intent,
    message,
    auth,
    declaration.deviceIds
  );
  declaration.routes.set(acceptance, 'anonymous-direct');
  return acceptance;
}


/**
 * Post one `sender_key` device message of a group send. When the Relay
 * refuses the device conclusively, the device is repaired once in this
 * attempt: its session is refreshed, it gets the key of the send, and the
 * new device message goes out after the pre-message. One intent write
 * replaces the messages of the device before the posts. When a repair of
 * the pre-message refreshes the session again, the device message is
 * prepared again under the new session before its post. A second refusal of
 * the device message fails the item. When `refused` is true, the Relay has
 * already refused the device as stale in the shared post, so the repair
 * starts with no first post. When the device list no longer shows the device
 * at the repair of its pre-message, the intent has dropped the device
 * message. The destination then settles as refused with no post, and the
 * function resolves to undefined.
 */
export async function sendGroupDeviceMessage(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent,
  message: StoredOutgoingDeviceMessage,
  forceIdentified: boolean,
  required: boolean,
  refused = false
): Promise<SignalProtocolRelayPostAcceptance | undefined> {
  if (!refused || message.messageType !== 'sender_key') {
    try {
      return await sendStoredDeviceMessage(context, intent, message, forceIdentified);
    } catch (error) {
      if (message.messageType !== 'sender_key' || !context.isConclusiveDeviceRejection(error)) {
        throw error;
      }
    }
  }
  const repair = await context.repairStaleDevice(intent, message);
  // The write marks the repaired device, so a RETRY_CONFLICT of its repost
  // is not an acceptance.
  const repaired = await reconcileOutgoingGroupDeviceSet(
    context.storage,
    intent.clientMessageId,
    {
      removed: [{ userId: message.recipientUserId, deviceId: message.recipientDeviceId }],
      preMessages: repair.preMessages,
      deviceMessages: [repair.deviceMessage],
      syncMessages: [],
    }
  );
  refreshAppendedEntries(context, repaired, repair.preMessages);
  const dispatched = await dispatchPreMessages(context, repaired, repair.preMessages, required);
  const device = { userId: message.recipientUserId, deviceId: message.recipientDeviceId };
  if (dispatched.removed.some((removed) => groupDeviceKey(removed) === groupDeviceKey(device))) {
    return undefined;
  }
  const renewal = await renewRefreshedDeviceMessages(
    context,
    dispatched.intent,
    dispatched.refreshed,
    [repair.deviceMessage]
  );
  const repost = renewal.renewed[0] ?? repair.deviceMessage;
  refreshAppendedEntries(context, renewal.intent, [repost]);
  return sendStoredDeviceMessage(context, repaired, repost, forceIdentified);
}


/**
 * Give the evidence of the call the stored entry of each message that a
 * write of this call appended, before the message posts. A reconcile or a
 * repair writes the repair mark of the device, and a replay reads the same
 * entry from the intent. So a RETRY_CONFLICT of the post gets the same
 * class in the call and in a replay. A message with no stored entry keeps
 * the entry that the call has.
 */
export function refreshAppendedEntries(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent,
  messages: readonly StoredOutgoingDeviceMessage[]
): void {
  for (const destination of sendDestinations(intent.clientMessageId, messages)) {
    const entry =
      intent.destinationProgress?.[
        outgoingDestinationProgressKey(destination.postMessageId, destination.device)
      ];
    if (entry) context.refreshEntry(destination.device, entry);
  }
}


/**
 * Post stored pre-messages. Each one is authorized before any post, and a
 * pre-message sealed at this dispatch is stored before its post, so a replay
 * posts the same sealed bytes. Each pre-message is then accepted or dropped.
 * The handoff row of an accepted pre-message is written after the acceptance
 * and before the intent confirms the pre-message, so a crash between them
 * sends at most one extra distribution. A dropped pre-message writes no row.
 * The intent then keeps only the pre-messages that the relay did not accept,
 * so a replay posts only those. The same write removes the device message of
 * each device that the device list no longer shows. Resolves to the intent
 * after the confirmation, to each device whose session a repair refreshed,
 * and to each device that the device list no longer shows.
 */
export async function dispatchPreMessages(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent,
  preMessages: readonly StoredOutgoingDeviceMessage[],
  required: boolean
): Promise<{
  intent: StoredOutgoingMessageIntent;
  refreshed: GroupMemberDevice[];
  removed: GroupMemberDevice[];
}> {
  let current = intent;
  const transports = await context.prepareEach(preMessages, (message) =>
    context.authorizePreMessage(intent.recipientId, message, required)
  );
  const sealedNow = transports.flatMap((transport, index) =>
    transport.message === preMessages[index]
      ? []
      : [{ expected: preMessages[index]!, replacement: transport.message }]
  );
  if (sealedNow.length > 0) {
    current = await replaceOutgoingGroupPreMessages(
      context.storage,
      intent.clientMessageId,
      sealedNow
    );
  }

  const transportOf = new Map(transports.map((transport) => [transport.message, transport]));
  const dispatched = current;
  const settled: string[] = [];
  const refreshed: GroupMemberDevice[] = [];
  const removed: GroupMemberDevice[] = [];
  try {
    await context.sendPhase(
      transports.map((transport) => transport.message),
      async (message) => {
        const posted = await context.postPreMessage(
          dispatched,
          transportOf.get(message)!,
          required
        );
        if (posted.outcome === 'accepted') {
          await context.recordSenderKeyHandoff(intent.recipientId, posted.message);
        }
        const device = {
          userId: posted.message.recipientUserId,
          deviceId: posted.message.recipientDeviceId,
        };
        if (posted.outcome === 'removed') removed.push(device);
        if (posted.refreshed) refreshed.push(device);
        if (posted.message.clientMessageId !== undefined) {
          settled.push(posted.message.clientMessageId);
        }
      },
      'pre-message'
    );
  } finally {
    if (settled.length > 0 || removed.length > 0) {
      current = await confirmOutgoingPreMessages(
        context.storage,
        intent.clientMessageId,
        settled,
        removed
      );
    }
  }
  return { intent: current, refreshed, removed };
}


/**
 * The devices that leave the shared body of this attempt, and the intent
 * after their device messages are renewed. A device leaves when a
 * pre-message repair in this attempt refreshed its session, or when its
 * current session has a registration other than the one that the stored
 * shared body names. The second check reads the sessions on each attempt, so
 * a replay finds the device after an attempt that failed or stopped before
 * the device got its own post. The Relay refuses the copy of such a device in
 * the shared body, so the device gets its own post. A refreshed device gets a
 * new device message. Another leaving device gets one only when its stored
 * device message names a registration other than that of the session.
 *
 * A leaving device whose session has no handoff row gets the key of the send
 * in a pre-message, as the repair of a refused device does. The renewal and
 * the pre-messages go in one intent write, and the pre-messages are accepted
 * or dropped before the device posts. On the attempt that prepared the send,
 * the distribution is at the chain index of the group message, so the device
 * decrypts it. A replay gives the current distribution, and the device
 * recovers the stored message through its retry request and the resend of a
 * logged send. A device that a repair of its pre-message refreshes gets a
 * device message under its new session, and the confirmation removes the
 * device message of a device that the device list no longer shows.
 */
export async function leaveStaleSharedBody(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent,
  refreshed: readonly GroupMemberDevice[],
  groupCiphertext: string,
  required: boolean
): Promise<{ intent: StoredOutgoingMessageIntent; left: Set<string> }> {
  const left = new Set(refreshed.map(groupDeviceKey));
  const leaving = [...refreshed];
  const body = intent.groupSharedMessage
    ? sharedBodyDevices(intent.groupSharedMessage)
    : new Map<string, number>();
  const checks = await context.prepareEach(intent.deviceMessages, async (message) => {
    const device = { userId: message.recipientUserId, deviceId: message.recipientDeviceId };
    const named = body.get(groupDeviceKey(device));
    if (named === undefined || left.has(groupDeviceKey(device))) return undefined;
    const current = await context.remoteRegistrationId(device);
    if (current === undefined || current === named) return undefined;
    return { device, renew: message.recipientRegistrationId !== current };
  });
  const renew = [...refreshed];
  for (const check of checks) {
    if (!check) continue;
    left.add(groupDeviceKey(check.device));
    leaving.push(check.device);
    if (check.renew) renew.push(check.device);
  }
  const preMessages =
    leaving.length > 0 ? await context.prepareSenderKeyHandoffs(intent, leaving) : [];
  const renewal = await renewRefreshedDeviceMessages(
    context,
    intent,
    renew,
    intent.deviceMessages,
    groupCiphertext,
    preMessages
  );
  if (preMessages.length === 0) return { intent: renewal.intent, left };
  const dispatched = await dispatchPreMessages(context, renewal.intent, preMessages, required);
  const again = await renewRefreshedDeviceMessages(
    context,
    dispatched.intent,
    dispatched.refreshed,
    dispatched.intent.deviceMessages,
    groupCiphertext
  );
  return { intent: again.intent, left };
}


/**
 * Give each device in `refreshed` that has a message in `messages` a new
 * device message with the registration of its current session, in one intent
 * write. The earlier message names the earlier registration, so the Relay
 * refuses it, and the shared body of the send names the earlier registration
 * too. The new device message goes in its own post. The same write stores
 * `preMessages`. Resolves to the intent after the write, and to the new
 * device messages.
 */
export async function renewRefreshedDeviceMessages(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent,
  refreshed: readonly GroupMemberDevice[],
  messages: readonly StoredOutgoingDeviceMessage[],
  groupCiphertext = intent.groupCiphertext,
  preMessages: readonly StoredOutgoingDeviceMessage[] = []
): Promise<{ intent: StoredOutgoingMessageIntent; renewed: StoredOutgoingDeviceMessage[] }> {
  const keys = new Set(refreshed.map(groupDeviceKey));
  const stale = messages.filter((message) =>
    keys.has(
      groupDeviceKey({ userId: message.recipientUserId, deviceId: message.recipientDeviceId })
    )
  );
  if (stale.length === 0 && preMessages.length === 0) return { intent, renewed: [] };
  if (!groupCiphertext) throw new Error('Corrupt group outbox intent');
  const renewed = await context.prepareEach(stale, (message) =>
    context.prepareDeviceMessage(
      { userId: message.recipientUserId, deviceId: message.recipientDeviceId },
      intent.recipientId,
      groupCiphertext,
      intent.clientTimestamp,
      intent.contentHint
    )
  );
  const written = await reconcileOutgoingGroupDeviceSet(context.storage, intent.clientMessageId, {
    removed: stale.map((message) => ({
      userId: message.recipientUserId,
      deviceId: message.recipientDeviceId,
    })),
    preMessages,
    deviceMessages: renewed,
    syncMessages: [],
  });
  refreshAppendedEntries(context, written, [...preMessages, ...renewed]);
  return { intent: written, renewed };
}
