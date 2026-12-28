/**
 * SignalProtocolServiceCipher collaborator: direct-outbox.
 *
 * Extracted from client/signal-service-cipher.ts.
 */

import type { ServiceCipherHost } from './cipher-host';
import {
  EncryptionError,
  EncryptionErrorCode,
} from '../../types';
import {
  type SesameMessage,
  type OutgoingMessageBatch,
} from '../../internal/sesame/types';
import type {
  SendOptions,
  SendResult,
} from '../contracts/types';
import {
  releaseNewSendTimestamp,
  reserveNewSendTimestamp,
  type SendTimestampOrigin,
} from '../send/send-timestamp';
import {
  intentBinaryAttachment,
} from '../send/binary-send';
import {
  ContentHint,
} from '../../types/messages';
import * as CryptoUtils from '../../internal/crypto';
import {
  completeOutgoingMessageIntent,
  endOutgoingMessageIntent,
  getOutgoingMessageIntent,
  outgoingDestinationProgressKey,
  outgoingMessageDeadlineAt,
  outgoingMessageIntentResult,
  reconcileOutgoingDirectDeviceMessages,
  reconcileOutgoingSyncMessages,
  replaceOutgoingDirectDeviceMessage,
  storeOutgoingMessageIntent,
  withOutgoingMessageIntentLock,
  type OutgoingIntentEndReport,
  type StoredDestinationProgress,
  type StoredOutgoingDeviceMessage,
  type StoredOutgoingMessageIntent,
} from '../../local/store/reliability';
import {
  firstItemError,
} from '../../internal/concurrency/bounded-fan-out';
import {
  aggregateSignalProtocolRelayAcceptance,
  sendResultAcceptance,
  type SignalProtocolRelayPostAcceptance,
} from '../signal-relay-wire/signal-relay-acceptance';
import { attachSendDeadline, recordDeadlineStop, SEND_END_REPORT, SendCallEvidence, sendDestinations, storedAcceptance, storedSendEndError, type SendEndReportMark } from '../send/send-deadline';

import {
  DeviceSetReconciliationError,
} from '../send/device-set-reconciliation';
import {
  listedOwnDeviceChange,
} from '../groups/group-device-set';
import {
  senderCertificateExpiresAt,
  type ResolvedSealedSenderContext,
} from './sealed-sender';
import {
  syncMessageId,
  recipientSendEnd,
  recipientDestinations,
  storedRefusal,
  syncDestination,
  DeferredPost,
  getEnvelopeMessageType,
  isConclusiveDeviceRejection,
  isRefusalOfDevice,
  type DevicePostControl,
  type SyncCopyRepair,
  type DirectIntentPosts,
  type RecipientDeviceList,
  type SendSessionCallbacks,
} from './cipher-contracts';

/**
 * Encrypt to a single user (all their devices) via SESAME
 */
export async function encryptToUser(
host: ServiceCipherHost,
recipientUserId: string,
  plaintextBytes: Uint8Array,
  options: SendOptions & SendTimestampOrigin & { clientMessageId: string },
  sessions: SendSessionCallbacks | undefined,
  stopSignal?: AbortSignal
): Promise<SendResult> {
  return encryptToUserWithOutbox(host, 
    recipientUserId,
    plaintextBytes,
    options,
    sessions,
    stopSignal
  );
}

async function encryptToUserWithOutbox(
host: ServiceCipherHost,
recipientUserId: string,
  plaintextBytes: Uint8Array,
  options: SendOptions & SendTimestampOrigin & SendEndReportMark & { clientMessageId: string },
  sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined
): Promise<SendResult> {
  return withOutgoingMessageIntentLock(
    host.storage,
    options.clientMessageId,
    () =>
      encryptToUserWithOutboxLocked(host, 
        recipientUserId,
        plaintextBytes,
        options,
        sessions,
        stopSignal
      ),
    options[SEND_END_REPORT]
  );
}

async function encryptToUserWithOutboxLocked(
host: ServiceCipherHost,
recipientUserId: string,
  plaintextBytes: Uint8Array,
  options: SendOptions & SendTimestampOrigin & SendEndReportMark & { clientMessageId: string },
  sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined
): Promise<SendResult> {
  const plaintextDigest = CryptoUtils.bytesToBase64(await CryptoUtils.sha256(plaintextBytes));
  const existing = await getOutgoingMessageIntent(host.storage, options.clientMessageId);

  if (existing) {
    if (
      existing.recipientId !== recipientUserId ||
      existing.plaintextDigest !== plaintextDigest ||
      (options.timestamp !== undefined && existing.clientTimestamp !== options.timestamp) ||
      existing.contentHint !== options.contentHint
    ) {
      throw new Error('A clientMessageId cannot identify two different logical sends');
    }
    // A send that ended at its posting deadline posts nothing again.
    if (!existing.result && existing.outcome) throw storedSendEndError(existing);
    const replay = host.sendCallEvidence(existing);
    if (host.declaresDeviceSets() && existing.kind === 'direct') {
      return host.replayDeclaredDirectIntent(
        existing,
        plaintextBytes,
        sessions,
        stopSignal,
        replay
      );
    }
    // An undeclared intent completes with syncPending only when the posting
    // deadline stopped its sync posts, so a replay posts nothing.
    if (existing.result) return outgoingMessageIntentResult(existing)!;
    const reconciled = await reconcilePendingDirectIntent(host, 
      existing,
      plaintextBytes,
      sessions
    );
    return sendStoredDirectIntent(host, 
      await reconcileDirectSyncDevices(host, reconciled, plaintextBytes, sessions, stopSignal),
      plaintextBytes,
      sessions,
      stopSignal,
      replay
    );
  }

  // A new send checks and reserves the timestamp before the session setup,
  // which can post to the Relay. The replays above keep the stored
  // timestamp. A failure before the intent write removes the reservation.
  const reservation = await reserveNewSendTimestamp(host.storage, options);
  let stored: { intent: StoredOutgoingMessageIntent; declared: boolean; sendFirst: boolean };
  try {
    stored = await storeNewDirectIntent(host, 
      recipientUserId,
      plaintextBytes,
      plaintextDigest,
      reservation.timestamp,
      options,
      sessions,
      stopSignal
    );
  } catch (error) {
    // A failed release does not replace the error of the send.
    try {
      await releaseNewSendTimestamp(host.storage, reservation);
    } catch (releaseError) {
      host.warnReleaseFailure(reservation, releaseError);
    }
    throw error;
  }
  const { intent, declared, sendFirst } = stored;
  const evidence = host.sendCallEvidence(intent);
  if (declared) {
    return host.sendDeclaredDirectIntent(intent, plaintextBytes, sessions, stopSignal, evidence);
  }
  if (sendFirst && sessions) {
    return sendDirectIntentBeforeDeviceListRead(host, 
      intent,
      plaintextBytes,
      sessions,
      stopSignal,
      evidence
    );
  }
  return sendStoredDirectIntent(host, intent, plaintextBytes, sessions, stopSignal, evidence);
}

/**
 * Prepare and store a new direct intent with its reserved client
 * timestamp. The session setup can post to the Relay.
 */
async function storeNewDirectIntent(
host: ServiceCipherHost,
recipientUserId: string,
  plaintextBytes: Uint8Array,
  plaintextDigest: string,
  clientTimestamp: number,
  options: SendOptions & SendTimestampOrigin & SendEndReportMark & { clientMessageId: string },
  sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined
): Promise<{ intent: StoredOutgoingMessageIntent; declared: boolean; sendFirst: boolean }> {
  // A note to self has no recipient post to send before the list read,
  // and the read of a later pass would address the own devices again.
  const ownAccount = recipientUserId === host.userId;
  const sendFirst = await host.ensureSessionsForUser(recipientUserId, sessions, !ownAccount);
  if (!ownAccount) await host.replaceExpiredSessions(recipientUserId, sessions);
  const sealedSender = host.signalProtocolRelay ? await host.resolveSealedSenderContext(recipientUserId) : null;
  const directSealedSender =
    sealedSender && host.signalProtocolRelay?.sendMultiRecipientUnidentified ? sealedSender : null;
  const transportMode = directSealedSender
    ? directSealedSender.config.deliveryMode === 'required'
      ? 'sealed_sender_required'
      : 'sealed_sender_preferred'
    : 'identified';
  if (directSealedSender && directSealedSender.auth.type !== 'accessKey') {
    throw new Error('Direct sealed-sender delivery requires access-key authorization');
  }
  const sealedSenderAuth =
    directSealedSender?.auth.type === 'accessKey' ? { ...directSealedSender.auth } : undefined;

  const syncPlaintext = host.buildSentSyncTranscript(
    host.getDirectConversationId(recipientUserId),
    plaintextBytes,
    clientTimestamp,
    recipientUserId
  );
  const declared = host.declaresDeviceSets();
  const ownDevices = declared
    ? await host.localOwnDevices()
    : await host.readOwnDeviceList(sessions, stopSignal);
  let batch: OutgoingMessageBatch;
  try {
    // A note to self posts only the sent transcript to the other own
    // devices. This matches the Signal sync transcript contract. With no
    // other own device, the batch is empty and the send posts nothing.
    batch = ownAccount
      ? {
          deviceMessages: [],
          syncMessages: [],
          recipientUserId,
          timestamp: clientTimestamp,
          attemptedDevices: 0,
          failedDevices: 0,
        }
      : await host.sesameManager.send(recipientUserId, plaintextBytes, {
          clientTimestamp,
          includeSyncMessages: false,
        });
    batch.syncMessages.push(
      ...(await host.sesameManager.sendToLocalOtherDevices(syncPlaintext, {
        clientTimestamp,
        includeSyncMessages: false,
        listedDeviceIds: ownDevices.map((device) => device.deviceId),
      }))
    );
  } catch (error) {
    if (error instanceof EncryptionError) throw error;
    throw new EncryptionError(
      'Failed to encrypt message for user',
      EncryptionErrorCode.ENCRYPTION_FAILED,
      { originalError: error as Error, recipientUserId }
    );
  }

  host.logger.debug('Message encrypted for user devices', {
    category: 'E2EE',
    data: {
      recipientUserId,
      deviceCount: batch.deviceMessages.length,
      syncCount: batch.syncMessages.length,
    },
  });

  // Local work: a stop does not end it, so the intent keeps the ciphertext.
  const deviceMessages = await host.fanOut
    .all(batch.deviceMessages, (message) =>
      prepareStoredDirectDeviceMessage(host, message, directSealedSender, options.contentHint)
    )
    .catch((error: unknown) => {
      throw firstItemError(error);
    });

  const syncMessages = await Promise.all(
    batch.syncMessages.map((message) =>
      host.prepareStoredSyncMessage(message, syncMessageId(options.clientMessageId, message))
    )
  );

  // One clock read gives the first durable write and its posting deadline.
  const createdAt = Date.now();
  const intent: StoredOutgoingMessageIntent = {
    kind: 'direct',
    clientMessageId: options.clientMessageId,
    recipientId: recipientUserId,
    plaintextDigest,
    clientTimestamp,
    createdAt,
    deadlineAt: outgoingMessageDeadlineAt({ createdAt, clientTimestamp }),
    transportMode,
    ...(sealedSenderAuth && { sealedSenderAuth }),
    ...(options.contentHint !== undefined && {
      contentHint: options.contentHint,
    }),
    ...intentBinaryAttachment(options),
    ...(sendFirst && { reconcilePending: true as const }),
    deviceMessages,
    syncMessages,
    progressFromStart: true,
    ...(options[SEND_END_REPORT]?.internal && { internal: true as const }),
  };
  await storeOutgoingMessageIntent(host.storage, intent);
  return { intent, declared, sendFirst };
}

/**
 * Decide the recipient phase of a direct or group send that failed. At or
 * after the posting deadline with an open destination, or when every open
 * destination got OPERATION_EXPIRED, the send ends: the outbox stores its outcome, and
 * the error is the class of the end. Before that, the error is thrown with
 * the deadline, and the intent stays open. A device-set reconciliation
 * error keeps its own rule.
 */
export async function endOrRethrow(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  evidence: SendCallEvidence,
  error: unknown
): Promise<never> {
  if (error instanceof DeviceSetReconciliationError) throw error;
  const current =
    (await getOutgoingMessageIntent(host.storage, intent.clientMessageId)) ?? intent;
  const end = recipientSendEnd(current, evidence, host.userId, host.deviceId);
  if (!end) throw attachSendDeadline(error, evidence.deadlineAt);
  await endOutgoingMessageIntent(host.storage, intent.clientMessageId, {
    outcome: end.outcome,
    destinationProgress: end.destinationProgress,
  });
  throw end.error;
}

/**
 * End an open intent whose posting deadline has passed, with the class that
 * its stored progress gives, and post nothing. The SDK send driver calls it.
 * Under the intent lock, the call reads the intent again. An intent that is
 * gone, ended, completed or not yet due stays as it is. Past the deadline,
 * the stored progress gives no end only when the Relay accepted each
 * recipient destination: the call then completes the intent from its
 * stored progress, with `syncPending` when a sync copy is not accepted. With
 * `report`, the end write or the completion write records the end in it.
 */
export async function endPastDeadlineIntent(
host: ServiceCipherHost,
clientMessageId: string,
  report?: OutgoingIntentEndReport
): Promise<void> {
  await withOutgoingMessageIntentLock(
    host.storage,
    clientMessageId,
    async () => {
      const current = await getOutgoingMessageIntent(host.storage, clientMessageId);
      if (!current || current.result || current.outcome !== undefined) return;
      if (Date.now() < outgoingMessageDeadlineAt(current)) return;
      const end = recipientSendEnd(
        current,
        host.sendCallEvidence(current),
        host.userId,
        host.deviceId
      );
      if (!end) {
        await completeAcceptedIntent(host, current);
        return;
      }
      await endOutgoingMessageIntent(host.storage, clientMessageId, {
        outcome: end.outcome,
        destinationProgress: end.destinationProgress,
      });
    },
    report
  );
}

/**
 * Complete an open intent whose stored progress records each recipient
 * destination as accepted, with no post. A process can stop after the last
 * acceptance and before the completion write, or a sync failure can leave
 * the intent open after its recipient phase. The result takes its message
 * ID and time from the stored acceptances, as a send call that found each
 * destination accepted does. A sync copy with no stored acceptance keeps
 * the sync phase pending. The caller holds the intent lock.
 */
async function completeAcceptedIntent(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent
): Promise<void> {
  const progress = intent.destinationProgress ?? {};
  const clock = () => Date.now();
  const acceptances = recipientDestinations(intent, host.userId, host.deviceId).map(
    ({ device, postMessageId }) =>
      storedAcceptance(progress[outgoingDestinationProgressKey(postMessageId, device)]!, clock)
  );
  const first = sendResultAcceptance(acceptances);
  const group = intent.kind === 'group';
  const result = {
    clientMessageId: intent.clientMessageId,
    messageId:
      first?.messageId ??
      (group
        ? `group-${intent.recipientId}-${String(intent.clientTimestamp)}`
        : `local-${intent.clientTimestamp}`),
    timestamp: first?.serverTimestamp ?? intent.clientTimestamp,
    recipientDeviceCount: group
      ? (intent.groupRecipientDeviceCount ?? intent.deviceMessages.length)
      : intent.deviceMessages.length,
    ...aggregateSignalProtocolRelayAcceptance(acceptances),
    ...(group && { groupId: intent.recipientId }),
  };
  const syncPending = intent.syncMessages.some((message) => {
    const { device, postMessageId } = syncDestination(intent.clientMessageId, message);
    return progress[outgoingDestinationProgressKey(postMessageId, device)]?.state !== 'accepted';
  });
  await completeOutgoingMessageIntent(host.storage, intent.clientMessageId, result, {
    syncPending,
  });
  if (group && intent.contentHint === ContentHint.Resendable) {
    await host.storage.markSendLogComplete(intent.clientMessageId);
  }
}

/**
 * Post a direct intent to its known devices while the recipient's device
 * list is read, then reconcile the intent with the list and post the rest.
 *
 * The known devices are posted at the same time. A post that the relay
 * refuses because of its device waits for the read, and the read decides it:
 * an unlisted device leaves the intent without a repair, a listed device
 * with STALE_DEVICE is repaired, and a listed device with NOT_FOUND fails
 * the send. A post that has not started when the list arrives waits for the
 * reconcile pass, which starts after the read removes the unlisted device
 * records, so no message goes to a device after the read that shows its
 * removal.
 */
async function sendDirectIntentBeforeDeviceListRead(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  plaintextBytes: Uint8Array,
  sessions: SendSessionCallbacks,
  stopSignal: AbortSignal | undefined,
  evidence: SendCallEvidence
): Promise<SendResult> {
  const arrived: { listed?: ReadonlySet<number> } = {};
  const read = host.readRecipientDeviceList(intent.recipientId, sessions, true, (listed) => {
    arrived.listed = listed;
  });
  // Every path below awaits the read. This handler only covers the posts.
  read.catch(() => undefined);

  const posts: DirectIntentPosts = { accepted: new Map(), refused: new Map() };
  const control = host.postingControl(evidence, {
    ...(stopSignal && { stopSignal }),
    admit: () => {
      if (arrived.listed) throw new DeferredPost();
    },
  });
  try {
    await host.sendPhase(
      intent.deviceMessages,
      async (message) => {
        // A stored refusal for good is not posted again.
        if (storedRefusal(intent, message)) return;
        try {
          posts.accepted.set(
            message.recipientDeviceId,
            await host.postDirectDeviceMessage(intent, message, control, evidence)
          );
        } catch (error) {
          if (error instanceof DeferredPost) return;
          if (!isRefusalOfDevice(error, message)) throw error;
          posts.refused.set(message.recipientDeviceId, { error });
        }
      },
      'device',
      stopSignal
    );
  } catch (error) {
    // The read commits sessions. It ends before the send fails.
    await read.catch(() => undefined);
    return endOrRethrow(host, intent, evidence, error);
  }

  const list = await read;
  const reconciled = list
    ? await reconcileDirectIntent(host, intent, list, plaintextBytes)
    : intent;
  return sendStoredDirectIntent(host, 
    reconciled,
    plaintextBytes,
    sessions,
    stopSignal,
    evidence,
    posts
  );
}

/** A replay whose first attempt posted before its read reads and reconciles first. */
async function reconcilePendingDirectIntent(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  plaintextBytes: Uint8Array,
  sessions: SendSessionCallbacks | undefined
): Promise<StoredOutgoingMessageIntent> {
  if (!intent.reconcilePending || !sessions || !host.signalProtocolRelay) return intent;
  const list = await host.readRecipientDeviceList(
    intent.recipientId,
    sessions,
    await host.hasActiveSession(intent.recipientId)
  );
  return list ? reconcileDirectIntent(host, intent, list, plaintextBytes) : intent;
}

/**
 * Apply a device-list read to a direct intent: remove each device that the
 * list does not show, and encrypt the message for each established device
 * that the intent does not address. A new transmission keeps the intent's
 * timestamp, so each device receives the same message.
 */
async function reconcileDirectIntent(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  list: RecipientDeviceList,
  plaintextBytes: Uint8Array
): Promise<StoredOutgoingMessageIntent> {
  const removed = intent.deviceMessages
    .map((message) => message.recipientDeviceId)
    .filter((deviceId) => !list.listed.has(deviceId));
  const addressed = new Set(intent.deviceMessages.map((message) => message.recipientDeviceId));
  const added: StoredOutgoingDeviceMessage[] = [];
  let sealedSender: ResolvedSealedSenderContext | null | undefined;
  for (const deviceId of list.established) {
    if (addressed.has(deviceId)) continue;
    let message: SesameMessage;
    try {
      message = await host.sesameManager.sendMessage(intent.recipientId, deviceId, plaintextBytes, {
        clientTimestamp: intent.clientTimestamp,
        includeSyncMessages: false,
      });
    } catch (error) {
      host.logger.warn('Could not encrypt a direct message for a newly listed device', {
        category: 'E2EE',
        error: error as Error,
        data: { recipientUserId: intent.recipientId, deviceId },
      });
      continue;
    }
    if (sealedSender === undefined) {
      sealedSender = await resolveStoredDirectSealedSender(host, intent);
    }
    added.push(
      await prepareStoredDirectDeviceMessage(host, message, sealedSender, intent.contentHint)
    );
  }
  if (removed.length === 0 && added.length === 0) return intent;
  return reconcileOutgoingDirectDeviceMessages(
    host.storage,
    intent.clientMessageId,
    removed,
    added
  );
}

/**
 * Apply a read of the sender's own device list to a direct intent on
 * replay: drop the sync copy of each own device that the list does not
 * show, and add a sent transcript of the caller's content for each listed
 * own device that the intent does not address.
 */
async function reconcileDirectSyncDevices(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  plaintextBytes: Uint8Array,
  sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined
): Promise<StoredOutgoingMessageIntent> {
  if (!host.signalProtocolRelay) return intent;
  const listed = await host.readOwnDeviceList(sessions, stopSignal);
  const { unlisted, added } = listedOwnDeviceChange(
    intent.syncMessages,
    listed.map((device) => device.deviceId)
  );
  if (unlisted.length === 0 && added.length === 0) return intent;
  const additions = await host.prepareDirectSyncMessages(intent, plaintextBytes, added);
  return reconcileOutgoingSyncMessages(host.storage, intent.clientMessageId, unlisted, additions);
}

/**
 * A sent transcript of a stored direct send for each own device in
 * `deviceIds` that has a session.
 */
export async function prepareDirectSyncMessages(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  plaintextBytes: Uint8Array,
  deviceIds: readonly number[]
): Promise<StoredOutgoingDeviceMessage[]> {
  const transcript = host.buildSentSyncTranscript(
    host.getDirectConversationId(intent.recipientId),
    plaintextBytes,
    intent.clientTimestamp,
    intent.recipientId
  );
  const copies = await host.sesameManager.sendToLocalOtherDevices(transcript, {
    clientTimestamp: intent.clientTimestamp,
    includeSyncMessages: false,
    listedDeviceIds: deviceIds,
  });
  return Promise.all(
    copies.map((message) =>
      host.prepareStoredSyncMessage(message, syncMessageId(intent.clientMessageId, message))
    )
  );
}

/** The sealed-sender context of a new transmission for a stored direct intent. */
export async function resolveStoredDirectSealedSender(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent
): Promise<ResolvedSealedSenderContext | null> {
  if (intent.transportMode === 'identified') return null;
  const sealedSender = await host.resolveSealedSenderContext(intent.recipientId);
  if (!sealedSender || sealedSender.auth.type !== 'accessKey') {
    throw new Error('Cannot build a sealed-sender transmission for a stored direct intent');
  }
  return sealedSender;
}

export async function prepareStoredDirectDeviceMessage(
host: ServiceCipherHost,
message: import('../../internal/sesame/types').SesameMessage,
  sealedSender: ResolvedSealedSenderContext | null,
  contentHint: ContentHint | undefined
): Promise<StoredOutgoingDeviceMessage> {
  const messageType = getEnvelopeMessageType(message.ciphertext);
  // Each post names the registration of the current session, so the Relay
  // refuses it when the device was reinstalled.
  const registrationId = await host.sesameManager.getRemoteRegistrationId(
    message.recipientUserId,
    message.recipientDeviceId
  );
  const storedMessage: StoredOutgoingDeviceMessage = {
    recipientUserId: message.recipientUserId,
    recipientDeviceId: message.recipientDeviceId,
    timestamp: message.timestamp,
    ciphertext:
      typeof message.ciphertext === 'string'
        ? message.ciphertext
        : CryptoUtils.bytesToBase64(message.ciphertext),
    messageType,
    ...(registrationId !== undefined && { recipientRegistrationId: registrationId }),
  };
  if (sealedSender) {
    storedMessage.sealedSenderMessage = await host.serializeDirectSealedSenderMessage(
      storedMessage,
      storedMessage.ciphertext,
      storedMessage.messageType,
      storedMessage.recipientRegistrationId,
      sealedSender,
      contentHint
    );
    storedMessage.sealedSenderCertificateExpiresAt = senderCertificateExpiresAt(
      sealedSender.senderCertificateBase64
    );
  }
  return storedMessage;
}

/**
 * Refresh the session of a rejected device and replace its transmission.
 *
 * @returns The new transmission, and the stored progress entry of the
 *   device, which carries the repair mark
 */
async function repairRejectedDirectDeviceMessage(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  rejected: StoredOutgoingDeviceMessage,
  plaintextBytes: Uint8Array,
  sessions: SendSessionCallbacks | undefined
): Promise<{ replacement: StoredOutgoingDeviceMessage; entry: StoredDestinationProgress }> {
  if (!sessions) throw new Error('Stale-session refresh is not configured');
  return host.inRepairTurn(rejected.recipientUserId, () =>
    host.repairRejectedDirectDeviceMessageInTurn(intent, rejected, plaintextBytes, sessions)
  );
}

export async function repairRejectedDirectDeviceMessageInTurn(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  rejected: StoredOutgoingDeviceMessage,
  plaintextBytes: Uint8Array,
  sessions: SendSessionCallbacks
): Promise<{ replacement: StoredOutgoingDeviceMessage; entry: StoredDestinationProgress }> {
  const refreshed = await sessions.refreshStaleSession(
    rejected.recipientUserId,
    rejected.recipientDeviceId
  );
  if (!refreshed) {
    throw new EncryptionError(
      'Failed to refresh a rejected recipient device',
      EncryptionErrorCode.SESSION_ESTABLISHMENT_FAILED,
      { recipientUserId: rejected.recipientUserId }
    );
  }

  const freshMessage = await host.sesameManager.sendMessage(
    rejected.recipientUserId,
    rejected.recipientDeviceId,
    plaintextBytes,
    { clientTimestamp: intent.clientTimestamp, includeSyncMessages: false }
  );
  const replacement = await prepareStoredDirectDeviceMessage(host, 
    freshMessage,
    await resolveStoredDirectSealedSender(host, intent),
    intent.contentHint
  );
  const stored = await replaceOutgoingDirectDeviceMessage(
    host.storage,
    intent.clientMessageId,
    rejected,
    replacement
  );
  const [destination] = sendDestinations(intent.clientMessageId, [replacement]);
  const entry =
    stored.destinationProgress?.[
      outgoingDestinationProgressKey(destination!.postMessageId, destination!.device)
    ];
  // The store writes the entry of the replaced device with its repair mark.
  if (!entry) throw new Error('A direct outbox repair stored no progress for its device');
  return { replacement, entry };
}

export async function sendStoredDirectDeviceMessage(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  message: StoredOutgoingDeviceMessage,
  control: DevicePostControl
): Promise<SignalProtocolRelayPostAcceptance> {
  if (
    intent.transportMode !== 'identified' &&
    (!message.sealedSenderMessage || !intent.sealedSenderAuth)
  ) {
    throw new Error('Corrupt sealed-sender outbox intent');
  }
  return intent.transportMode === 'identified'
    ? host.sendToDevice(
        message,
        message.ciphertext,
        message.messageType,
        message.recipientRegistrationId,
        null,
        intent.contentHint,
        intent.clientMessageId,
        undefined,
        control
      )
    : host.sendToDevice(
        message,
        message.ciphertext,
        message.messageType,
        message.recipientRegistrationId,
        null,
        intent.contentHint,
        intent.clientMessageId,
        {
          sentMessageBase64: message.sealedSenderMessage!,
          auth: intent.sealedSenderAuth!,
          deliveryMode:
            intent.transportMode === 'sealed_sender_required' ? 'required' : 'preferred',
          certificateExpiresAt: message.sealedSenderCertificateExpiresAt,
          sealHint: intent.contentHint,
        },
        control
      );
}

/** Post one device message, and repair its session once if the device rejects it. */
async function postStoredDirectDeviceMessage(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  message: StoredOutgoingDeviceMessage,
  plaintextBytes: Uint8Array,
  sessions: SendSessionCallbacks | undefined,
  control: DevicePostControl,
  evidence: SendCallEvidence,
  refusal?: { error: unknown }
): Promise<SignalProtocolRelayPostAcceptance> {
  let rejection: unknown;
  if (refusal) {
    rejection = refusal.error;
  } else {
    try {
      return await host.postDirectDeviceMessage(intent, message, control, evidence);
    } catch (error) {
      rejection = error;
    }
  }
  if (!isConclusiveDeviceRejection(rejection)) throw rejection;
  const { replacement, entry } = await repairRejectedDirectDeviceMessage(host, 
    intent,
    message,
    plaintextBytes,
    sessions
  );
  // A RETRY_CONFLICT or DELIVERY_ALREADY_ACCEPTED of the repost then reads
  // the repair mark.
  evidence.refreshEntry(
    { userId: replacement.recipientUserId, deviceId: replacement.recipientDeviceId },
    entry
  );
  return host.postDirectDeviceMessage(intent, replacement, control, evidence);
}

/**
 * Post each device message of a direct intent, then the sync messages, and
 * complete the intent. A device that a send-first pass already posted keeps
 * its result or its refusal. A replay does not post a device that the
 * stored progress records as accepted or as refused for good
 * (`provenRefused`), and it does not post an accepted sync copy. When it
 * skipped a refused device, the send can end before the sync copies.
 */
async function sendStoredDirectIntent(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  plaintextBytes: Uint8Array,
  sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined,
  evidence: SendCallEvidence,
  posts?: DirectIntentPosts
): Promise<SendResult> {
  if (intent.kind !== 'direct') throw new Error('Expected a direct outbox intent');
  if (!host.signalProtocolRelay) {
    const result = {
      clientMessageId: intent.clientMessageId,
      messageId: `local-${intent.clientTimestamp}`,
      timestamp: intent.clientTimestamp,
      recipientDeviceCount: intent.deviceMessages.length,
    };
    await completeOutgoingMessageIntent(host.storage, intent.clientMessageId, result);
    return { ...result, clientTimestamp: intent.clientTimestamp };
  }

  const signalProtocolRelay = host.signalProtocolRelay;
  const control = host.postingControl(evidence, { ...(stopSignal && { stopSignal }) });

  let results: SignalProtocolRelayPostAcceptance[];
  let skippedRefusal = false;
  try {
    const posted = await host.sendPhase(
      intent.deviceMessages,
      async (msg): Promise<SignalProtocolRelayPostAcceptance | undefined> => {
        const accepted = posts?.accepted.get(msg.recipientDeviceId);
        if (accepted) return accepted;
        const refusal = posts?.refused.get(msg.recipientDeviceId);
        if (!refusal && storedRefusal(intent, msg)) {
          skippedRefusal = true;
          return undefined;
        }
        return postStoredDirectDeviceMessage(host, 
          intent,
          msg,
          plaintextBytes,
          sessions,
          control,
          evidence,
          refusal
        );
      },
      'device',
      stopSignal
    );
    results = posted.filter((acceptance) => acceptance !== undefined);
  } catch (error) {
    return endOrRethrow(host, intent, evidence, error);
  }
  if (skippedRefusal) await host.endRefusedReplay(intent, evidence);
  const first = sendResultAcceptance(results);

  // The sync copies start only after every device post settled. A copy
  // that the posting deadline stopped stays pending, and the send
  // completes with syncPending. Every other sync failure fails the send.
  const syncRepair: SyncCopyRepair = {
    sessions,
    intentId: intent.clientMessageId,
    rebuild: async (deviceId) =>
      (await host.prepareDirectSyncMessages(intent, plaintextBytes, [deviceId]))[0],
  };
  let syncPending = false;
  await host.sendPhase(
    intent.syncMessages,
    async (message) => {
      const stop = recordDeadlineStop(control.beforeRequest);
      const destination = syncDestination(intent.clientMessageId, message);
      try {
        await evidence.postSync(destination, stop.check, (gate) =>
          host.postSyncMessage(signalProtocolRelay, message, control, syncRepair, gate)
        );
      } catch (error) {
        if (!stop.stopped()) throw error;
        syncPending = true;
      }
    },
    'sync',
    stopSignal
  );

  const result = {
    clientMessageId: intent.clientMessageId,
    messageId: first?.messageId ?? `local-${intent.clientTimestamp}`,
    timestamp: first?.serverTimestamp ?? intent.clientTimestamp,
    recipientDeviceCount: intent.deviceMessages.length,
    ...aggregateSignalProtocolRelayAcceptance(results),
  };
  await completeOutgoingMessageIntent(host.storage, intent.clientMessageId, result, {
    syncPending,
  });
  const returned = { ...result, clientTimestamp: intent.clientTimestamp };
  return syncPending ? { ...returned, syncPending: true as const } : returned;
}
