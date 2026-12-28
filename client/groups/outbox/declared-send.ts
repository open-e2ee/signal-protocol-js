import { SealedSenderAuthError } from '../../../types/errors';
import type { SignalProtocolRelayServer } from '../../../remote/signal-relay/types';
import {
  completeOutgoingMessageIntent,
  completeOutgoingSyncPhase,
  getOutgoingMessageIntent,
  outgoingMessageIntentResult,
  reconcileOutgoingGroupDeviceSet,
  reconcileOutgoingSyncMessages,
  repairOutgoingDeviceSet,
  type OutgoingGroupDeviceSetChange,
  type StoredGroupSharedMessage,
  type StoredOutgoingMessageIntent,
} from '../../../local/store/reliability';
import { markDeviceSetRefusal } from '../../../remote/signal-relay/device-set';
import {
  runDeviceSetPhase,
  type DeviceSetAccountRepair,
  type DeviceSetDevice,
  type DeviceSetPost,
  type SignalProtocolRelayProtocolRoute,
  syncPostReceipts,
  type DeclaredPostReceipt,
  type DeclaredSyncOutcome,
} from '../../send/device-set-reconciliation';
import { rethrowSignalProtocolRelayWorkStopped } from '../../signal-relay-wire/signal-relay-work';
import type { SendResult } from '../../contracts/types';
import {
  groupDeviceKey,
  listedGroupDeviceChange,
  listedOwnDeviceChange,
  sharedBodyDevices,
} from '../group-device-set';
import {
  aggregateSignalProtocolRelayAcceptance,
  isConflictAcceptance,
  sendResultAcceptance,
  type SignalProtocolRelayPostAcceptance,
} from '../../signal-relay-wire/signal-relay-acceptance';
import {
  sealedSenderRequiredError,
  sharedBodyDestinations,
  messageDevice,
  requiresSealedSender,
  postSharedBody,
  resealSharedBody,
  asDeviceSetFailure,
  isLoggedSend,
  sendLogDevices,
  completeSendLog,
  type GroupOutboxContext,
  type GroupDeviceSetContext,
  type SyncCopyRebuild,
  type SentTranscript,
} from './shared-body';
import {
  sendStoredDeviceMessage,
  refreshAppendedEntries,
  dispatchPreMessages,
} from './pre-messages';

/**
 * Post a stored group intent on a relay that compares device sets (§5.5 of
 * the device-set contract).
 *
 * Each pass posts the pending pre-messages, then the shared body, then a
 * device post for each device that the body does not name. The shared post
 * declares the devices of the body for each account. Each device post
 * declares the devices of its account that the device posts address. After
 * a refusal, the repair archives and removes each extra device, refreshes
 * each stale device, starts a session with each missing device, gives each
 * refreshed or added device the key of the send and a device message of the
 * stored group ciphertext, and seals the body again while the Relay has not
 * accepted it. The repair and the new restart count commit in one write.
 *
 * An account is wholly in the body or wholly in the device posts. A repair
 * of an account of the body seals the body again with all devices of the
 * account, and never moves one device of it to a device post. After the
 * Relay accepts the body, no pass posts it again, and no refusal names an
 * account of it, because the Relay refuses a whole post.
 *
 * The recipient result is stored before the sync phase. A failed sync phase
 * gives `syncPending` and does not fail the send.
 */
export async function sendDeclaredGroupIntent(
  context: GroupOutboxContext,
  deviceSets: GroupDeviceSetContext,
  initialIntent: StoredOutgoingMessageIntent,
  transcript: SentTranscript
): Promise<SendResult> {
  let intent = initialIntent;
  if (intent.kind !== 'group') throw new Error('Expected a group outbox intent');
  const groupCiphertext = intent.groupCiphertext;
  if (!groupCiphertext) throw new Error('Corrupt group outbox intent');
  const signalProtocolRelay = context.signalProtocolRelay;
  if (!signalProtocolRelay) throw new Error('Relay is required for a declared group send');
  const clientMessageId = intent.clientMessageId;
  const groupId = intent.recipientId;

  // The body receipt, once the Relay accepted the body in a pass.
  let sharedReceipt: Awaited<
    ReturnType<NonNullable<SignalProtocolRelayServer['sendMultiRecipientUnidentified']>>
  > | undefined;
  // True when the body cannot go out sealed, so every device gets its own
  // identified post, as in an 11.x send.
  let forceIdentified = false;
  // The route of each declared acceptance of the last pass. A pass that
  // reuses the body receipt records its route again.
  const routes = new Map<SignalProtocolRelayPostAcceptance, SignalProtocolRelayProtocolRoute>();
  // The registration that each post of the last pass named, for the repair.
  let posted = new Map<string, number | undefined>();
  // The listed devices with no prekey bundle at the last repair. The intent
  // stores them, so a replay starts a session with each before its first post.
  let unposted: DeviceSetDevice[] = [...(intent.deviceSetBundleMissing?.recipient ?? [])];
  // The accounts that the last pass refused here, because they had no post.
  let unpostedAccounts = new Set<string>();
  const bodyOpen = () => Boolean(intent.groupSharedMessage && !sharedReceipt && !forceIdentified);

  const pass = async (): Promise<DeviceSetPost<SignalProtocolRelayPostAcceptance>[]> => {
    routes.clear();
    posted = new Map();
    const required = requiresSealedSender(context, intent);
    const pending = intent.preMessages ?? [];
    if (pending.length > 0) {
      // One refresh covers the pre-messages and the group message.
      await context.refreshPreMessageEndorsements(groupId, [
        ...new Set([
          ...pending.map((message) => message.recipientUserId),
          ...(bodyOpen() ? intent.groupSharedMessage!.recipientUserIds : []),
        ]),
      ]);
      // Every pre-message is accepted or dropped before the group message.
      const dispatched = await dispatchPreMessages(context, intent, pending, required);
      intent = dispatched.intent;
      const touched = [...dispatched.refreshed, ...dispatched.removed];
      if (touched.length > 0) {
        // A device that a pre-message repair refreshed gets a device message
        // under its new session. A body that names a touched device is
        // sealed again in the same write.
        const refreshedKeys = new Set(dispatched.refreshed.map(groupDeviceKey));
        const stale = intent.deviceMessages.filter((message) =>
          refreshedKeys.has(groupDeviceKey(messageDevice(message)))
        );
        const renewed = await context.prepareEach(stale, (message) =>
          context.prepareDeviceMessage(
            messageDevice(message),
            groupId,
            groupCiphertext,
            intent.clientTimestamp,
            intent.contentHint
          )
        );
        const touchedAccounts = new Set(touched.map((device) => device.userId));
        let groupSharedMessage: StoredGroupSharedMessage | null | undefined;
        if (
          bodyOpen() &&
          intent.groupSharedMessage!.recipientUserIds.some((userId) => touchedAccounts.has(userId))
        ) {
          groupSharedMessage = await resealSharedBody(context, intent, [
            ...intent.deviceMessages.filter(
              (message) => !refreshedKeys.has(groupDeviceKey(messageDevice(message)))
            ),
            ...renewed,
          ]);
        }
        if (stale.length > 0 || groupSharedMessage !== undefined) {
          intent = await reconcileOutgoingGroupDeviceSet(context.storage, clientMessageId, {
            removed: stale.map(messageDevice),
            preMessages: [],
            deviceMessages: renewed,
            syncMessages: [],
            ...(groupSharedMessage !== undefined && { groupSharedMessage }),
          });
          refreshAppendedEntries(context, intent, renewed);
        }
      }
    }

    const posts: DeviceSetPost<SignalProtocolRelayPostAcceptance>[] = [];
    let bodyDevices = new Map<string, number>();
    const body = intent.groupSharedMessage;
    if ((body?.deliveryMode === 'required' || (required && Boolean(body))) && !signalProtocolRelay.sendMultiRecipientUnidentified) {
      throw sealedSenderRequiredError('Required group sealed-sender transport is unavailable', { groupId });
    }
    if (body && !signalProtocolRelay.sendMultiRecipientUnidentified) forceIdentified = true;
    if (body && !forceIdentified) {
      bodyDevices = sharedBodyDevices(body);
      const bodyPosts = (outcome: DeviceSetPost<SignalProtocolRelayPostAcceptance>['outcome']) => {
        for (const key of bodyDevices.keys()) {
          const [userId, deviceId] = key.split('\u0000') as [string, string];
          posts.push({ device: { userId, deviceId: Number(deviceId) }, outcome });
        }
      };
      if (sharedReceipt) {
        routes.set(sharedReceipt, 'anonymous-group');
        bodyPosts({ ok: true, value: sharedReceipt });
      } else {
        const auth = await context.resolveGroupAuthorization(body.groupId, body.recipientUserIds);
        if (!auth) {
          if (body.deliveryMode === 'required' || required) {
            throw sealedSenderRequiredError('Required group sealed-sender authorization is unavailable', { groupId });
          }
          forceIdentified = true;
          bodyDevices = new Map();
        } else {
          const declared = new Map<string, number[]>();
          for (const [key, registrationId] of bodyDevices) {
            const [userId, deviceId] = key.split('\u0000') as [string, string];
            declared.set(userId, [...(declared.get(userId) ?? []), Number(deviceId)]);
            posted.set(key, registrationId);
          }
          const deviceSetsOfBody = [...declared].map(([userId, deviceIds]) => ({
            userId,
            deviceIds: deviceIds.sort((a, b) => a - b),
          }));
          try {
            const receipt = await postSharedBody(context, intent, body, auth, (sentMessageBase64, credential) =>
              context.postToSignalProtocolRelay(
                () =>
                  signalProtocolRelay.sendMultiRecipientUnidentified!(
                    sentMessageBase64,
                    credential,
                    intent.clientTimestamp,
                    'user-visible',
                    body.recipientUserIds,
                    clientMessageId,
                    undefined,
                    undefined,
                    deviceSetsOfBody
                  ),
                true,
                sharedBodyDestinations(clientMessageId, bodyDevices)
              )
            );
            sharedReceipt = receipt;
            routes.set(receipt, 'anonymous-group');
            bodyPosts({ ok: true, value: receipt });
          } catch (error) {
            if (!(error instanceof SealedSenderAuthError)) {
              bodyPosts({ ok: false, error });
            } else {
              if (body.deliveryMode === 'required' || required) throw error;
              await context.prepareEach(body.recipientUserIds, (recipientUserId) =>
                context.reportIdentifiedFallback(recipientUserId)
              );
              forceIdentified = true;
              bodyDevices = new Map();
            }
          }
        }
      }
    }

    // A device that the body does not name gets its own post. Each post
    // declares the devices of its account that the device posts address.
    const devicePosts = intent.deviceMessages.filter(
      (message) => !bodyDevices.has(groupDeviceKey(messageDevice(message)))
    );
    const declared = new Map<string, number[]>();
    for (const message of devicePosts) {
      declared.set(message.recipientUserId, [
        ...(declared.get(message.recipientUserId) ?? []),
        message.recipientDeviceId,
      ]);
      posted.set(groupDeviceKey(messageDevice(message)), message.recipientRegistrationId);
    }
    for (const deviceIds of declared.values()) deviceIds.sort((a, b) => a - b);
    const posting = intent;
    posts.push(
      ...(await context.sendPhase(
        devicePosts,
        async (message): Promise<DeviceSetPost<SignalProtocolRelayPostAcceptance>> => {
          const device = messageDevice(message);
          try {
            const value = await sendStoredDeviceMessage(context, posting, message, forceIdentified, {
              deviceIds: declared.get(message.recipientUserId)!,
              routes,
            });
            return { device, outcome: { ok: true, value } };
          } catch (error) {
            return { device, outcome: { ok: false, error: asDeviceSetFailure(error, device) } };
          }
        },
        'device'
      ))
    );

    // An account whose devices all lack a bundle has no post to refuse. It
    // is refused here as missing those devices, so the pass counts.
    const addressed = new Set([
      ...declared.keys(),
      ...[...bodyDevices.keys()].map((key) => key.split('\u0000')[0]!),
    ]);
    const refusedHere = new Map<string, number[]>();
    for (const device of unposted) {
      if (addressed.has(device.userId)) continue;
      refusedHere.set(device.userId, [...(refusedHere.get(device.userId) ?? []), device.deviceId]);
    }
    unpostedAccounts = new Set(refusedHere.keys());
    for (const [userId, missingDeviceIds] of refusedHere) {
      posts.push({
        device: { userId, deviceId: missingDeviceIds[0]! },
        outcome: {
          ok: false,
          error: markDeviceSetRefusal(new Error('No device of the account has a session'), {
            kind: 'mismatch',
            accounts: [{ userId, missingDeviceIds, extraDeviceIds: [] }],
          }),
        },
      });
    }
    return posts;
  };

  const repair = async (repairs: readonly DeviceSetAccountRepair[], restarts: number) => {
    const removed: DeviceSetDevice[] = [];
    const ready: DeviceSetDevice[] = [];
    const bundleMissing: DeviceSetDevice[] = [];
    for (const account of repairs) {
      const repaired = await deviceSets.repairDevices(
        account,
        (device) => posted.get(groupDeviceKey(device)),
        unpostedAccounts.has(account.userId)
      );
      removed.push(...repaired.removed);
      ready.push(...repaired.ready);
      bundleMissing.push(...repaired.bundleMissing);
    }
    const removedKeys = new Set(removed.map(groupDeviceKey));
    // A removed device loses its pending pre-message in the repair write, so
    // the handoff of a refreshed device is prepared without it.
    const remaining: StoredOutgoingMessageIntent = {
      ...intent,
      preMessages: (intent.preMessages ?? []).filter(
        (message) => !removedKeys.has(groupDeviceKey(messageDevice(message)))
      ),
    };
    const preMessages =
      ready.length > 0 ? await context.prepareSenderKeyHandoffs(remaining, ready) : [];
    const deviceMessages = await context.prepareEach(ready, (device) =>
      context.prepareDeviceMessage(
        device,
        groupId,
        groupCiphertext,
        intent.clientTimestamp,
        intent.contentHint
      )
    );
    // A device that the repair adds gets a send log row before its post.
    if (isLoggedSend(intent) && deviceMessages.length > 0) {
      await context.storage.appendSendLogRecipients(clientMessageId, sendLogDevices(deviceMessages));
    }
    let groupSharedMessage: StoredGroupSharedMessage | null | undefined;
    const bodyAccounts = new Set(intent.groupSharedMessage?.recipientUserIds ?? []);
    if (bodyOpen() && repairs.some((account) => bodyAccounts.has(account.userId))) {
      groupSharedMessage = await resealSharedBody(context, intent, [
        ...intent.deviceMessages.filter(
          (message) => !removedKeys.has(groupDeviceKey(messageDevice(message)))
        ),
        ...deviceMessages,
      ]);
    }
    intent = await repairOutgoingDeviceSet(context.storage, clientMessageId, {
      phase: 'recipient',
      restarts,
      removed,
      bundleMissing,
      preMessages,
      deviceMessages,
      ...(groupSharedMessage !== undefined && { groupSharedMessage }),
    });
    // The store wrote `repairedFor` on each appended device, and `repaired`
    // on a device that the repair removed and appended again, as for a stale
    // device: the Relay can hold its replaced message. The evidence of the
    // call takes the entry of each appended device before the next pass
    // posts it, so the call and a replay give a RETRY_CONFLICT of that post
    // the same class.
    refreshAppendedEntries(context, intent, [...preMessages, ...deviceMessages]);
    unposted = bundleMissing;
    return { bundleMissing };
  };

  // The recipient phase ends here when it fails at or after the posting
  // deadline with an open destination, or when every open destination got
  // OPERATION_EXPIRED. Before that, the error is thrown with the deadline.
  let posts: readonly DeviceSetPost<SignalProtocolRelayPostAcceptance>[];
  try {
    posts = await runDeviceSetPhase<SignalProtocolRelayPostAcceptance>({
      phase: 'recipient',
      clientMessageId,
      restarts: intent.deviceSetRestarts?.recipient ?? 0,
      pass,
      repair,
      unresolve: (unresolved) => deviceSets.unresolve(clientMessageId, unresolved),
      wait: (milliseconds) => deviceSets.wait(milliseconds),
      logFailure: (device, error) => deviceSets.logFailure(device, error),
    });
  } catch (error) {
    return context.endRecipientPhase(intent, error);
  }

  // The body receipt answers each device of the body, so it counts once.
  const accepted = [
    ...new Set(posts.flatMap((post) => (post.outcome.ok ? [post.outcome.value] : []))),
  ];
  // An acceptance that a RETRY_CONFLICT or a version 2
  // DELIVERY_ALREADY_ACCEPTED gave has no Relay receipt, so a post with a
  // receipt gives the message ID and time.
  const first = sendResultAcceptance(sharedReceipt ? [sharedReceipt, ...accepted] : accepted);
  const result = {
    clientMessageId,
    messageId: first?.messageId ?? `group-${groupId}-${String(intent.clientTimestamp)}`,
    timestamp: first?.serverTimestamp ?? intent.clientTimestamp,
    recipientDeviceCount: intent.groupRecipientDeviceCount ?? intent.deviceMessages.length,
    ...aggregateSignalProtocolRelayAcceptance(accepted),
    ...(sharedReceipt?.refusedDestinationCount !== undefined && {
      refusedDestinationCount: sharedReceipt.refusedDestinationCount,
    }),
    groupId,
  };

  // The sync phase runs when the intent holds a sync copy, or when a
  // receipt sets needsSync. An acceptance that a RETRY_CONFLICT, a version 2
  // DELIVERY_ALREADY_ACCEPTED or the stored progress gave has no receipt,
  // and the lost receipt can have set needsSync, so it counts as needsSync
  // too. With needsSync and no own record, the send reads the own list
  // once. When that read fails, the sync phase stays pending with no sync
  // messages, and a replay reads it.
  let current = (await getOutgoingMessageIntent(context.storage, clientMessageId)) ?? intent;
  // Another process can complete the send while this one posts. The Relay
  // then answers the body of this process with RETRY_CONFLICT, which counts
  // as acceptance, and the stored result holds the Relay receipt.
  if (current.result) {
    await completeSendLog(context, current);
    return outgoingMessageIntentResult(current)!;
  }
  let syncUnread = false;
  if (
    current.syncMessages.length === 0 &&
    accepted.some(
      (acceptance) => acceptance.needsSync === true || isConflictAcceptance(acceptance)
    )
  ) {
    const added = await addDeclaredGroupSync(context, deviceSets, current, transcript);
    current = added.intent;
    syncUnread = added.unread;
  }
  const syncPhase = current.syncMessages.length > 0;
  await completeOutgoingMessageIntent(context.storage, clientMessageId, result, {
    syncPending: syncPhase || syncUnread,
  });
  const sync: DeclaredSyncOutcome = syncPhase
    ? await runDeclaredGroupSync(context, deviceSets, current, transcript)
    : { synced: true, accepted: [] };
  await completeSendLog(context, current);
  const completed = {
    ...result,
    clientTimestamp: current.clientTimestamp,
    ...((!sync.synced || syncUnread) && { syncPending: true as const }),
  };
  return deviceSets.markUnchecked(
    completed,
    [
      ...accepted.flatMap((acceptance): DeclaredPostReceipt[] => {
        const route = routes.get(acceptance);
        return route ? [[acceptance, route]] : [];
      }),
      ...syncPostReceipts(sync.accepted),
    ],
    clientMessageId
  );
}


/**
 * Add the sync copies of a group intent from one read of the own device
 * list. A logged send gets a send log row for each copy. A failed read is
 * logged and does not fail the send.
 *
 * @returns The intent, and true when the read failed
 */
export async function addDeclaredGroupSync(
  context: GroupOutboxContext,
  deviceSets: GroupDeviceSetContext,
  intent: StoredOutgoingMessageIntent,
  transcript: SentTranscript
): Promise<{ intent: StoredOutgoingMessageIntent; unread: boolean }> {
  try {
    const ownDevices = await deviceSets.readOwnDevices();
    const content = ownDevices.length > 0 ? await transcript() : undefined;
    const syncMessages = content
      ? await context.prepareSyncMessages(
          intent.recipientId,
          content,
          intent.clientTimestamp,
          intent.clientMessageId,
          ownDevices
        )
      : [];
    if (syncMessages.length === 0) return { intent, unread: false };
    if (isLoggedSend(intent)) {
      await context.storage.appendSendLogRecipients(
        intent.clientMessageId,
        sendLogDevices(syncMessages)
      );
    }
    return {
      intent: await reconcileOutgoingSyncMessages(
        context.storage,
        intent.clientMessageId,
        [],
        syncMessages
      ),
      unread: false,
    };
  } catch (error) {
    rethrowSignalProtocolRelayWorkStopped(error);
    deviceSets.warn('Could not read the own device list for the sync phase of a send', error);
    return { intent, unread: true };
  }
}

/**
 * Run the declared sync phase of a completed group intent. A device that a
 * repair refreshes or adds gets a transcript of the logged content when the
 * send is logged, and a send log row. Only such a device reads the
 * transcript. When the send has no transcript, the device gets no copy, and
 * each stored copy that needs no rebuild posts unchanged.
 */
export function runDeclaredGroupSync(
  context: GroupOutboxContext,
  deviceSets: GroupDeviceSetContext,
  intent: StoredOutgoingMessageIntent,
  transcript: SentTranscript
): Promise<DeclaredSyncOutcome> {
  return deviceSets.runSyncPhase(intent, async (device): Promise<SyncCopyRebuild> => {
    const content = await transcript();
    if (!content) return 'no-transcript';
    const [message] = await context.prepareSyncMessages(
      intent.recipientId,
      content,
      intent.clientTimestamp,
      intent.clientMessageId,
      [{ userId: context.senderUserId, deviceId: device.deviceId }]
    );
    if (message && isLoggedSend(intent)) {
      await context.storage.appendSendLogRecipients(
        intent.clientMessageId,
        sendLogDevices([message])
      );
    }
    return message;
  });
}


/**
 * Replay a stored group send on a relay that compares device sets. A later
 * `send()` after a recipient-phase end throws the stored-end class of its
 * outcome and posts nothing. A completed send with a
 * pending sync phase posts only its sync messages. A send that is not
 * terminal resumes with its stored restart count. The replay reads no device
 * list: the Relay comparison finds each change. The one exception is a
 * pending sync phase with no sync message and no stored own device with no
 * bundle: the send could not read the own device list, and the replay reads
 * it. A stored device with no bundle goes through the sync phase, which
 * refuses it as missing and retries it as the live run does.
 */
export async function replayDeclaredGroupIntent(
  context: GroupOutboxContext,
  deviceSets: GroupDeviceSetContext,
  existing: StoredOutgoingMessageIntent,
  transcript: SentTranscript
): Promise<SendResult> {
  const intent = existing;
  const stored = outgoingMessageIntentResult(intent);
  if (!stored) return sendDeclaredGroupIntent(context, deviceSets, intent, transcript);
  if (!intent.syncPending) {
    await completeSendLog(context, intent);
    return stored;
  }
  const { syncPending: _pending, ...result } = stored;
  let current = intent;
  if (
    current.syncMessages.length === 0 &&
    (current.deviceSetBundleMissing?.sync ?? []).length === 0
  ) {
    const added = await addDeclaredGroupSync(context, deviceSets, current, transcript);
    if (added.unread) return stored;
    current = added.intent;
    if (current.syncMessages.length === 0) {
      await completeOutgoingSyncPhase(context.storage, current.clientMessageId);
      await completeSendLog(context, current);
      return result;
    }
  }
  const sync = await runDeclaredGroupSync(context, deviceSets, current, transcript);
  await completeSendLog(context, current);
  return deviceSets.markUnchecked(
    sync.synced ? result : { ...result, syncPending: true as const },
    syncPostReceipts(sync.accepted),
    current.clientMessageId
  );
}


/**
 * Read the device lists of the members and of the sender's own account again
 * before the replay of a stored group send, and apply them to the intent in
 * one write. Each message of a device that the reads no longer list leaves
 * the intent. The stored shared body does not change.
 */
export async function rereadStoredGroupDevices(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent,
  transcript: SentTranscript
): Promise<StoredOutgoingMessageIntent> {
  if (!context.signalProtocolRelay) return intent;
  const members = await rereadMemberDevices(context, intent);
  const own = await rereadOwnDevices(context, intent, transcript);
  if (!members && !own) return intent;
  return reconcileOutgoingGroupDeviceSet(context.storage, intent.clientMessageId, {
    removed: [...(members?.removed ?? []), ...(own?.removed ?? [])],
    preMessages: members?.preMessages ?? [],
    deviceMessages: members?.deviceMessages ?? [],
    syncMessages: own?.syncMessages ?? [],
  });
}


/**
 * The change that a new read of the member device lists makes to a stored
 * group send, or undefined when the read changes nothing. Each listed device
 * of another member that the send does not reach gets the key of the send
 * from the current distribution, and a device message of the stored group
 * ciphertext. A device that the replay adds cannot decrypt the stored
 * message, because the current distribution is past its chain index. It
 * recovers through its retry request and the resend of a logged send, so it
 * gets a send log row here.
 *
 * Signal encrypts the message again for the devices of each attempt. The
 * replay here keeps the stored ciphertext. The Relay keys each delivery
 * operation by message ID, class, destination device, generation and epoch.
 * It refuses a changed request under the same operation with RETRY_CONFLICT.
 * It also refuses a new operation whose message ID a row or journal entry of
 * that mailbox holds. The message ID alone is not the ring key or the
 * operation key. So a new group ciphertext under the clientMessageId of the
 * send would conflict with the posts that the Relay already holds. A device
 * that the replay adds therefore gets the content only when the send is
 * `Resendable`.
 */
export async function rereadMemberDevices(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent
): Promise<OutgoingGroupDeviceSetChange | undefined> {
  const groupCiphertext = intent.groupCiphertext;
  if (!groupCiphertext || !intent.groupMemberUserIds?.length) return undefined;
  const listed = await context.resolveMemberDevices(intent.recipientId, {
    clientMessageId: intent.clientMessageId,
    groupMemberUserIds: intent.groupMemberUserIds,
  });
  const { unlisted, added } = listedGroupDeviceChange(intent, listed, context.senderUserId);
  if (unlisted.length === 0 && added.length === 0) return undefined;

  // The complete device list of each member with an added device.
  const addedUsers = new Set(added.map((member) => member.userId));
  const handoffs = await context.prepareSenderKeyHandoffs(
    intent,
    listed.filter((member) => addedUsers.has(member.userId))
  );
  const deviceMessages = await context.prepareEach(added, (member) =>
    context.prepareDeviceMessage(
      member,
      intent.recipientId,
      groupCiphertext,
      intent.clientTimestamp,
      intent.contentHint
    )
  );
  if (isLoggedSend(intent) && deviceMessages.length > 0) {
    await context.storage.appendSendLogRecipients(
      intent.clientMessageId,
      sendLogDevices(deviceMessages)
    );
  }
  return { removed: unlisted, preMessages: handoffs, deviceMessages, syncMessages: [] };
}


/**
 * The change that a new read of the sender's own device list makes to the
 * sync copies of a stored group send, or undefined when the read changes
 * nothing. Each sync copy of an own device that the read no longer lists
 * leaves the intent. Each listed own device with no sync copy gets a
 * transcript. The transcript of a logged send carries the logged content, so
 * it is equal to the content that the other devices got. With no logged
 * content, the transcript carries the content as the group gets it now.
 */
export async function rereadOwnDevices(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent,
  transcript: SentTranscript
): Promise<OutgoingGroupDeviceSetChange | undefined> {
  const ownDevices = await context.resolveOwnDevices();
  const { unlisted, added } = listedOwnDeviceChange(
    intent.syncMessages,
    ownDevices.map((device) => device.deviceId)
  );
  if (unlisted.length === 0 && added.length === 0) return undefined;

  const addedDevices = ownDevices.filter((device) => added.includes(device.deviceId));
  const content = addedDevices.length > 0 ? await transcript() : undefined;
  const syncMessages = content
    ? await context.prepareSyncMessages(
        intent.recipientId,
        content,
        intent.clientTimestamp,
        intent.clientMessageId,
        addedDevices
      )
    : [];
  if (unlisted.length === 0 && syncMessages.length === 0) return undefined;
  if (isLoggedSend(intent) && syncMessages.length > 0) {
    await context.storage.appendSendLogRecipients(
      intent.clientMessageId,
      sendLogDevices(syncMessages)
    );
  }
  return {
    removed: unlisted.map((deviceId) => ({ userId: context.senderUserId, deviceId })),
    preMessages: [],
    deviceMessages: [],
    syncMessages,
  };
}
