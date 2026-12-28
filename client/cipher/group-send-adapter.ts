/**
 * SignalProtocolServiceCipher collaborator: group-send-adapter.
 *
 * Extracted from client/signal-service-cipher.ts.
 */

import type { ServiceCipherHost } from './cipher-host';
import type {
  SealedSenderAuth,
  GroupMemberDevice,
} from '../../remote/signal-relay/types';
import {
  EncryptionError,
  EncryptionErrorCode,
} from '../../types';
import {
  SealedSenderAuthError,
} from '../../types/errors';
import type {
  EndorsementManager,
} from '../groups/endorsement-manager';
import {
  isManagedGroupId,
} from '../groups/group-receive-authorization';
import type {
  SendOptions,
  SendResult,
} from '../contracts/types';
import {
  type SendTimestampOrigin,
} from '../send/send-timestamp';
import {
  ContentHint,
} from '../../types/messages';
import {
  type GroupContentContext,
} from '../contracts/content-adapter';
import * as CryptoUtils from '../../internal/crypto';
import {
  markOutgoingDeviceSetUnresolved,
  outgoingDestinationProgressKey,
  replaceOutgoingGroupPreMessages,
  type StoredDestinationProgress,
  type StoredOutgoingDeviceMessage,
  type StoredOutgoingMessageIntent,
} from '../../local/store/reliability';
import {
  firstItemError,
} from '../../internal/concurrency/bounded-fan-out';
import {
  signalRelayDeviceRefusal,
} from '../signal-relay-wire/signal-relay-device-refusal';
import {
  signalRelayHoldsMessageId,
  type SignalProtocolRelayPostAcceptance,
} from '../signal-relay-wire/signal-relay-acceptance';
import {
  isPostingDeadlineReached,
  recordDeadlineStop,
  SendCallEvidence,
  sendDestinations,
  type SendDestination,
} from '../send/send-deadline';
import {
  waitUnlessStopped,
} from '../send/device-set-reconciliation';
import {
  prepareGroupSharedMessage,
} from '../groups/group-sealed-sender';
import {
  sendGroupWithExactOutbox,
  type GroupDeviceSetContext,
  type PreMessagePostResult,
  type PreMessageTransport,
} from '../groups/outbox';
import {
  senderCertificateExpiresAt,
  type ResolvedSealedSenderContext,
} from './sealed-sender';
import {
  syncMessageId,
  syncDestination,
  storedDeviceSetUnresolved,
  unremovedDeviceIds,
  isConclusiveDeviceRejection,
  isRefusalOfDevice,
  repairMessageId,
  type DevicePostControl,
  type PreMessageRepair,
  type SendSessionCallbacks,
} from './cipher-contracts';

/**
 * The content of a new group send, with the context of a managed group in it.
 *
 * @throws EncryptionError `GROUP_MASTER_KEY_MISSING` when the group is a
 *   managed group and the provider has no master key for it. Receivers
 *   deny managed group content with no context, so the send posts nothing.
 */
export async function contentWithGroupContext(
host: ServiceCipherHost,
groupId: string,
  plaintextBytes: Uint8Array
): Promise<Uint8Array> {
  const context = await groupSendContext(host, groupId);
  return context
    ? host.getResolvedContentAdapter().serializeContentWithGroupContext(plaintextBytes, context)
    : plaintextBytes;
}

/**
 * The group context that a new send to a group carries. Undefined when the
 * client has no group context provider, or when the group is an ad hoc
 * group with no master key.
 *
 * @throws EncryptionError `GROUP_MASTER_KEY_MISSING` when the group is a
 *   managed group and the provider has no master key for it
 */
export async function groupSendContext(
host: ServiceCipherHost,
groupId: string
): Promise<GroupContentContext | undefined> {
  if (!host.groupContextProvider) return undefined;
  const context = await host.groupContextProvider(groupId);
  if (context) return context;
  if (isManagedGroupId(groupId)) {
    throw new EncryptionError(
      'No group master key is stored for this managed group',
      EncryptionErrorCode.GROUP_MASTER_KEY_MISSING,
      { groupId }
    );
  }
  return undefined;
}

/**
 * Encrypt to a group via Sender Keys (O(1) encryption)
 *
 * Uses the multi-recipient sealed-sender transport when anonymous delivery
 * is available, with exact per-device identified delivery otherwise.
 */
export async function encryptToGroup(
host: ServiceCipherHost,
groupId: string,
  plaintextBytes: Uint8Array,
  options: SendOptions & SendTimestampOrigin & { clientMessageId: string },
  sessions: SendSessionCallbacks | undefined,
  stopSignal?: AbortSignal
): Promise<SendResult> {
  // The group operation owns preparation, persistence, posting, and key confirmation.
  return host.groupSenderKeys.run(
    groupId,
    async (actualGroupId) => {
      await host.groupSendBarrierChecker?.(actualGroupId);
      return encryptToGroupWithOutbox(host, 
        actualGroupId,
        plaintextBytes,
        options,
        sessions,
        stopSignal
      );
    },
    stopSignal
  );
}

async function encryptToGroupWithOutbox(
host: ServiceCipherHost,
actualGroupId: string,
  plaintextBytes: Uint8Array,
  options: SendOptions & SendTimestampOrigin & { clientMessageId: string },
  sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined
): Promise<SendResult> {
  // The outbox binds the evidence of the call once it holds the stored
  // intent, before any post. Each request of the call meets its deadline.
  let groupEvidence: SendCallEvidence | undefined;
  const boundGroupEvidence = (): SendCallEvidence => {
    if (!groupEvidence) throw new Error('group send evidence read before bindEvidence');
    return groupEvidence;
  };
  const control: DevicePostControl = {
    ...(stopSignal && { stopSignal }),
    beforeRequest: () => boundGroupEvidence().check(),
  };
  // A send prepared in this attempt keeps its distribution for a repair.
  const repair: PreMessageRepair = { ...(sessions && { sessions }) };
  const declared = host.declaresDeviceSets();
  return sendGroupWithExactOutbox(
    {
      bindEvidence: (intent) => {
        groupEvidence = host.sendCallEvidence(intent);
      },
      refreshEntry: (device, entry) => boundGroupEvidence().refreshEntry(device, entry),
      warn: (message, data) => {
        host.logger.warn(message, { category: 'E2EE', data });
      },
      endRecipientPhase: (intent, error) =>
        host.endOrRethrow(intent, boundGroupEvidence(), error),
      storage: host.storage,
      ...(host.signalProtocolRelay && { signalProtocolRelay: host.signalProtocolRelay }),
      senderUserId: host.userId,
      senderDeviceId: host.deviceId,
      deliveryMode: host.sealedSenderDeliveryMode,
      preparePayload: async (groupId, bytes, sendOptions, readMembers) => {
        const prepared = await host.prepareGroupSenderKeyPayload(
          groupId,
          bytes,
          sendOptions,
          sessions,
          readMembers,
          stopSignal
        );
        if (prepared.distribution) repair.distribution = prepared.distribution;
        return {
          ciphertext: CryptoUtils.bytesToBase64(prepared.ciphertext),
          preMessages: prepared.preMessages,
          ...(prepared.senderKeyDistributionId && {
            senderKeyDistributionId: prepared.senderKeyDistributionId,
          }),
        };
      },
      prepareContent: (groupId, bytes) => host.contentWithGroupContext(groupId, bytes),
      recordSenderKeyHandoff: (groupId, message) =>
        host.recordSenderKeyHandoff(groupId, message),
      resolveMemberDevices: (groupId, sendOptions) =>
        declared
          ? localGroupMemberDevices(host, groupId, sendOptions, stopSignal)
          : host.resolveGroupMemberDevices(groupId, sendOptions, stopSignal),
      prepareSharedMessage: async (groupId, members, ciphertext, contentHint) => {
        if (
          members.length === 0 ||
          host.sealedSenderDeliveryMode === 'disabled' ||
          !host.sealedSenderProvider ||
          !host.endorsementManager ||
          !host.signalProtocolRelay?.sendMultiRecipientUnidentified
        ) {
          return undefined;
        }
        const senderKeys = await host.sealedSenderProvider();
        const prepared = await prepareGroupSharedMessage({
          storage: host.storage,
          senderKeys,
          members,
          encryptedMessageBase64: ciphertext,
          contentHint,
        });
        return prepared
          ? {
              groupId,
              sentMessageBase64: prepared.sentMessageBase64,
              recipientUserIds: prepared.recipientUserIds,
              deliveryMode:
                host.sealedSenderDeliveryMode === 'required' ? 'required' : 'preferred',
              sealedSenderCertificateExpiresAt: senderCertificateExpiresAt(
                senderKeys.senderCertificateBase64
              ),
            }
          : undefined;
      },
      prepareDeviceMessage: (member, groupId, ciphertext, timestamp, contentHint) =>
        host.prepareStoredGroupDeviceMessage(member, groupId, ciphertext, timestamp, contentHint),
      resolveOwnDevices: () =>
        declared ? host.localOwnDevices() : host.readOwnDeviceList(sessions, stopSignal),
      prepareSyncMessages: async (groupId, bytes, timestamp, clientMessageId, ownDevices) => {
        if (!host.signalProtocolRelay || ownDevices.length === 0) return [];
        const syncPayload = host.buildSentSyncTranscript(groupId, bytes, timestamp);
        const prepared = await host.sesameManager.sendToLocalOtherDevices(syncPayload, {
          clientTimestamp: timestamp,
          includeSyncMessages: false,
          listedDeviceIds: ownDevices.map((device) => device.deviceId),
        });
        return Promise.all(
          prepared.map((message) =>
            host.prepareStoredSyncMessage(message, syncMessageId(clientMessageId, message))
          )
        );
      },
      postSyncMessage: async (intent, message, rebuild) => {
        // A copy that the posting deadline stopped stays pending.
        const stop = recordDeadlineStop(control.beforeRequest);
        try {
          await boundGroupEvidence().postSync(
            syncDestination(intent.clientMessageId, message),
            stop.check,
            (gate) =>
              host.postSyncMessage(
                host.signalProtocolRelay!,
                message,
                control,
                { sessions: repair.sessions, intentId: intent.clientMessageId, rebuild },
                gate
              )
          );
        } catch (error) {
          if (!stop.stopped()) throw error;
          return true;
        }
        return false;
      },
      resolveGroupAuthorization: (groupId, recipients) =>
        host.resolveGroupSendAuthorization(groupId, recipients),
      renewGroupAuthorization: (groupId, recipients) =>
        host.resolveGroupSendAuthorization(groupId, recipients, true),
      resealSharedMessage: (intent, body) => host.resealStoredGroupBody(intent, body),
      reportIdentifiedFallback: (recipientUserId) =>
        host.reportIdentifiedFallback(recipientUserId),
      refreshPreMessageEndorsements: (groupId, recipientUserIds) =>
        refreshPreMessageEndorsements(host, groupId, recipientUserIds),
      authorizePreMessage: (groupId, message, required) =>
        authorizePreMessage(host, groupId, message, required),
      postPreMessage: (intent, transport, required) =>
        postPreMessage(host, intent, transport, required, repair, control, boundGroupEvidence()),
      prepareSenderKeyHandoffs: (intent, listed) =>
        host.prepareIntentSenderKeyHandoffs(intent, listed, repair, repair.sessions, stopSignal),
      remoteRegistrationId: (device) =>
        host.sesameManager.getRemoteRegistrationId(device.userId, device.deviceId),
      isConclusiveDeviceRejection: (error) => isConclusiveDeviceRejection(error),
      repairStaleDevice: (intent, message) =>
        repairStaleGroupDevice(host, intent, message, repair, stopSignal),
      sendPreparedSealedDevice: (intent, message, auth, declaredDeviceIds) =>
        host.postGroupDestination(
          intent.clientMessageId,
          sendDestinations(intent.clientMessageId, [message])[0]!,
          boundGroupEvidence(),
          { ...control, ...(declaredDeviceIds && { declaredDeviceIds }) },
          (posting) =>
            host.sendToDevice(
              message,
              message.ciphertext,
              message.messageType,
              message.recipientRegistrationId,
              null,
              undefined,
              intent.clientMessageId,
              {
                sentMessageBase64: message.sealedSenderMessage!,
                auth,
                deliveryMode: message.sealedSenderDeliveryMode ?? 'preferred',
                certificateExpiresAt: message.sealedSenderCertificateExpiresAt,
                sealHint: intent.contentHint,
              },
              posting
            )
        ),
      prepareEach: (items, task) =>
        host.fanOut.all(items, task).catch((error: unknown) => {
          throw firstItemError(error);
        }),
      sendPhase: (messages, task, phase) => host.sendPhase(messages, task, phase, stopSignal),
      postToSignalProtocolRelay: <T>(
        send: () => Promise<T>,
        sealed: boolean,
        destination?: SendDestination | readonly SendDestination[]
      ) =>
        destination === undefined
          ? host.postToSignalProtocolRelay(send, sealed, control)
          : host.postGroupSignalProtocolRelay(
              send,
              sealed,
              control,
              boundGroupEvidence(),
              options.clientMessageId,
              destination
            ),
      ...(declared && {
        deviceSets: groupDeviceSetContext(host, sessions, stopSignal, boundGroupEvidence),
      }),
    },
    actualGroupId,
    plaintextBytes,
    options
  );
}

/**
 * The declared work of a group send on a relay that compares device sets
 * (§5.5 of the device-set contract). `readEvidence` gives the evidence of
 * the call, so each sync copy meets the posting deadline and stores its
 * progress.
 */
function groupDeviceSetContext(
host: ServiceCipherHost,
sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined,
  readEvidence: () => SendCallEvidence
): GroupDeviceSetContext {
  return {
    repairDevices: (account, postedRegistration, unposted) => {
      if (!sessions) {
        throw new EncryptionError(
          'Session establishment is not configured',
          EncryptionErrorCode.SESSION_ESTABLISHMENT_FAILED,
          { recipientUserId: account.userId }
        );
      }
      return host.inRepairTurn(account.userId, () =>
        host.repairRefusedDevices(sessions, account, {
          phase: 'recipient',
          stopSignal,
          postedRegistration,
          unposted,
        })
      );
    },
    readOwnDevices: () => host.readOwnDeviceList(sessions, stopSignal),
    runSyncPhase: (intent, rebuild) => {
      const evidence = readEvidence();
      return host.finishDeclaredSync(
        intent,
        rebuild,
        sessions,
        stopSignal,
        evidence.check,
        evidence
      );
    },
    unresolve: async (clientMessageId, unresolved) => {
      const end = await host.unresolvedRecipientEnd(clientMessageId, readEvidence(), unresolved);
      const stored = await markOutgoingDeviceSetUnresolved(
        host.storage,
        clientMessageId,
        storedDeviceSetUnresolved(unresolved),
        end
      );
      return stored.result ? undefined : stored.outcome;
    },
    wait: (milliseconds) => waitUnlessStopped(milliseconds, stopSignal),
    logFailure: (device, error) => {
      host.logger.warn('A device post of a send failed', {
        category: 'E2EE',
        error: error as Error,
        data: { phase: 'recipient', recipientUserId: device.userId, deviceId: device.deviceId },
      });
    },
    warn: (message, error) => {
      host.logger.warn(message, { category: 'E2EE', error: error as Error });
    },
    markUnchecked: (result, receipts, clientMessageId) =>
      host.markUncheckedDeclaredPosts(result, receipts, clientMessageId),
  };
}

/**
 * The devices of the group members on a relay that compares device sets.
 * Each member with a local device record gives the devices of that record,
 * and the sender device is left out. Only another member with no record
 * has its device list read (§5.2 of the device-set contract).
 */
async function localGroupMemberDevices(
host: ServiceCipherHost,
groupId: string,
  options: SendOptions | undefined,
  stopSignal: AbortSignal | undefined
): Promise<GroupMemberDevice[]> {
  const memberUserIds = options?.groupMemberUserIds ?? [];
  if (memberUserIds.length === 0) {
    return host.resolveGroupMemberDevices(groupId, options, stopSignal);
  }
  const local = await Promise.all(
    memberUserIds.map(async (userId) => {
      const record = await host.sesameManager.getUserRecord(userId);
      const held = unremovedDeviceIds(record);
      const deviceIds = held
        .filter((deviceId) => userId !== host.userId || deviceId !== host.deviceId)
        .sort((a, b) => a - b);
      // The own account is never read here. The send leaves it out of the
      // members, and the sync phase reads the own list only on needsSync.
      const own = userId === host.userId;
      return { userId, deviceIds, known: own || held.length > 0 };
    })
  );
  const unknown = local.filter((member) => !member.known).map((member) => member.userId);
  const listed =
    unknown.length > 0
      ? await host.resolveGroupMemberDevices(
          groupId,
          { ...options, groupMemberUserIds: unknown },
          stopSignal
        )
      : [];
  return [
    ...local.flatMap((member) =>
      member.deviceIds.map((deviceId) => ({ userId: member.userId, deviceId }))
    ),
    ...listed,
  ];
}

export async function prepareStoredGroupDeviceMessage(
host: ServiceCipherHost,
member: GroupMemberDevice,
  groupId: string,
  ciphertext: string,
  timestamp: number,
  contentHint: ContentHint | undefined
): Promise<StoredOutgoingDeviceMessage> {
  const stored: StoredOutgoingDeviceMessage = {
    recipientUserId: member.userId,
    recipientDeviceId: member.deviceId,
    timestamp,
    ciphertext,
    messageType: 'sender_key',
  };
  // The post names the registration of the current session, so the Relay
  // refuses it when the device was reinstalled.
  const registrationId = await host.sesameManager.getRemoteRegistrationId(
    member.userId,
    member.deviceId
  );
  if (registrationId !== undefined) stored.recipientRegistrationId = registrationId;
  const sealedSender = await host.resolveSealedSenderContext(member.userId, groupId);
  if (!sealedSender || !host.signalProtocolRelay?.sendMultiRecipientUnidentified) return stored;
  return sealStoredDeviceMessage(host, 
    stored,
    sealedSender,
    sealedSender.config.deliveryMode === 'required' ? 'required' : 'preferred',
    contentHint
  );
}

/** A copy of a stored device message with the sealed transport of its ciphertext. */
export async function sealStoredDeviceMessage(
host: ServiceCipherHost,
message: StoredOutgoingDeviceMessage,
  sealedSender: ResolvedSealedSenderContext,
  deliveryMode: 'preferred' | 'required',
  contentHint?: ContentHint
): Promise<StoredOutgoingDeviceMessage> {
  const sealed: StoredOutgoingDeviceMessage = { ...message };
  sealed.sealedSenderMessage = await host.serializeDirectSealedSenderMessage(
    message,
    message.ciphertext,
    message.messageType,
    message.recipientRegistrationId,
    sealedSender,
    contentHint
  );
  sealed.sealedSenderCertificateExpiresAt = senderCertificateExpiresAt(
    sealedSender.senderCertificateBase64
  );
  sealed.sealedSenderDeliveryMode = deliveryMode;
  if (sealedSender.auth.type === 'accessKey') {
    sealed.sealedSenderAuthorization = 'access_key';
    sealed.sealedSenderAccessKey = sealedSender.auth.unidentifiedAccessKey;
  } else {
    sealed.sealedSenderAuthorization = 'group_send_token';
  }
  return sealed;
}

/**
 * The sealed-sender context of a sender-key pre-message. A pre-message goes
 * to one recipient, so the recipient's access key comes first, and the
 * group endorsement serves a member with no access key. Resolves to null
 * when the pre-message goes identified, and throws SEALED_SENDER_REQUIRED
 * in required mode when neither authorization resolves.
 */
export async function resolveDistributionSealedSender(
host: ServiceCipherHost,
recipientUserId: string,
  groupId: string
): Promise<ResolvedSealedSenderContext | null> {
  try {
    const accessKey = await host.resolveSealedSenderContext(recipientUserId);
    if (accessKey) return accessKey;
  } catch (error) {
    if (
      !(error instanceof EncryptionError) ||
      error.code !== EncryptionErrorCode.SEALED_SENDER_REQUIRED
    ) {
      throw error;
    }
  }
  return host.resolveSealedSenderContext(recipientUserId, groupId);
}

/**
 * The transport of one stored pre-message for this dispatch. The
 * authorization resolves again at each dispatch, so a required send checks
 * its privacy before any post. A pre-message that has no sealed transport
 * is sealed from its stored ciphertext, with no new ratchet effect.
 */
async function authorizePreMessage(
host: ServiceCipherHost,
groupId: string,
  message: StoredOutgoingDeviceMessage,
  required: boolean
): Promise<PreMessageTransport> {
  const sealedSender = await resolveDistributionSealedSender(host, 
    message.recipientUserId,
    groupId
  );
  if (!sealedSender || !host.signalProtocolRelay?.sendMultiRecipientUnidentified) {
    if (required) {
      throw new EncryptionError(
        'Required group sealed-sender authorization is unavailable',
        EncryptionErrorCode.SEALED_SENDER_REQUIRED,
        { recipientUserId: message.recipientUserId, groupId }
      );
    }
    return { message };
  }
  return {
    message: message.sealedSenderMessage
      ? message
      : await sealStoredDeviceMessage(host, 
          message,
          sealedSender,
          required ? 'required' : 'preferred'
        ),
    auth: sealedSender.auth,
  };
}

/**
 * Post one pre-message once, sealed when its transport has an
 * authorization. The relay can reject an access key that the client
 * guessed, for a recipient whose access mode it never learned. The
 * rejection restricts the cached mode, and the post goes again with the
 * group endorsement. A preferred post goes identified only when no sealed
 * authorization is accepted. A required post fails then.
 */
async function sendPreMessage(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  { message, auth }: PreMessageTransport,
  required: boolean,
  control: DevicePostControl
): Promise<SignalProtocolRelayPostAcceptance> {
  if (auth?.type !== 'accessKey' || !message.sealedSenderMessage) {
    return postStoredPreMessage(host, intent, message, auth, required, control);
  }
  let rejection: SealedSenderAuthError;
  try {
    return await postStoredPreMessage(host, intent, message, auth, true, control);
  } catch (error) {
    if (!(error instanceof SealedSenderAuthError)) throw error;
    rejection = error;
  }
  await host.restrictUnidentifiedAccessMode(message.recipientUserId);
  // The rejected post started, so the next post continues it.
  // Each request of it still meets the posting deadline and counts for
  // the device.
  const continued: DevicePostControl = {
    ...(control.stopSignal && { stopSignal: control.stopSignal }),
    ...(control.operationEpochMilliseconds !== undefined && {
      operationEpochMilliseconds: control.operationEpochMilliseconds,
    }),
    ...(control.beforeRequest && { beforeRequest: control.beforeRequest }),
    ...(control.onRequest && { onRequest: control.onRequest }),
  };
  const endorsement = await resolveDistributionEndorsement(host, 
    message.recipientUserId,
    intent.recipientId
  );
  // When the posting deadline refuses a continued request, the sealed
  // answer stays the answer of the post.
  if (endorsement) {
    try {
      return await postStoredPreMessage(host, intent, message, endorsement, true, continued);
    } catch (error) {
      if (isPostingDeadlineReached(error)) throw rejection;
      if (!(error instanceof SealedSenderAuthError)) throw error;
      rejection = error;
    }
  }
  if (required) throw rejection;
  await host.reportIdentifiedFallback(message.recipientUserId);
  try {
    return await postStoredPreMessage(host, intent, message, undefined, false, continued);
  } catch (error) {
    if (isPostingDeadlineReached(error)) throw rejection;
    throw error;
  }
}

/**
 * The group endorsement of one pre-message recipient, or null when the
 * group has none for the recipient.
 */
async function resolveDistributionEndorsement(
host: ServiceCipherHost,
recipientUserId: string,
  groupId: string
): Promise<Extract<SealedSenderAuth, { type: 'groupSendToken' }> | null> {
  let context: ResolvedSealedSenderContext | null;
  try {
    context = await host.resolveSealedSenderContext(recipientUserId, groupId);
  } catch (error) {
    if (
      error instanceof EncryptionError &&
      error.code === EncryptionErrorCode.SEALED_SENDER_REQUIRED
    ) {
      return null;
    }
    throw error;
  }
  return context?.auth.type === 'groupSendToken' ? context.auth : null;
}

/** One relay post of a stored pre-message, sealed when `auth` is given. */
function postStoredPreMessage(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  message: StoredOutgoingDeviceMessage,
  auth: SealedSenderAuth | undefined,
  required: boolean,
  control: DevicePostControl
): Promise<SignalProtocolRelayPostAcceptance> {
  return host.sendToDevice(
    message,
    message.ciphertext,
    message.messageType,
    message.recipientRegistrationId,
    null,
    undefined,
    intent.clientMessageId,
    auth && message.sealedSenderMessage
      ? {
          sentMessageBase64: message.sealedSenderMessage,
          auth,
          deliveryMode: required ? 'required' : 'preferred',
          certificateExpiresAt: message.sealedSenderCertificateExpiresAt,
          sealHint: undefined,
        }
      : undefined,
    { ...control, deliveryClass: 'background-sync' }
  );
}

/**
 * Post one pre-message, and repair its session once if the device refuses
 * it conclusively. A NOT_FOUND refusal of a device that the recipient's
 * device list no longer shows drops the pre-message, as a direct send
 * drops a removed device. A replay whose sender key rotated since the send
 * refreshes the session and drops the pre-message, because it has no
 * distribution of the key of the send. Resolves to the pre-message that the
 * relay accepted or that the send dropped, with the outcome.
 *
 * A RETRY_CONFLICT answer, or a DELIVERY_ALREADY_ACCEPTED answer under
 * protocol version 2, means that the Relay holds a message under the ID of
 * the post. The evidence of the call accepts it only when the stored
 * entry of the destination has no blocking repair mark: then the Relay
 * holds the same ciphertext, also when this post sealed it again with a
 * new sender certificate, and the pre-message counts as accepted. Each other
 * such answer leaves the destination unknown, and the pre-message counts
 * as held: it writes no handoff row, so the next send gives the key again.
 * A repair refreshes the evidence entry of its repaired post before the
 * post, so the answer to that post reads the repair mark.
 */
async function postPreMessage(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  transport: PreMessageTransport,
  required: boolean,
  repair: PreMessageRepair,
  control: DevicePostControl,
  evidence: SendCallEvidence
): Promise<PreMessagePostResult> {
  const post = (sent: PreMessageTransport) =>
    host.postGroupDestination(
      intent.clientMessageId,
      sendDestinations(intent.clientMessageId, [sent.message])[0]!,
      evidence,
      control,
      (posting) => sendPreMessage(host, intent, sent, required, posting)
    );
  try {
    await post(transport);
    return { message: transport.message, outcome: 'accepted' };
  } catch (error) {
    // The evidence did not accept this answer, so the post rejected.
    if (signalRelayHoldsMessageId(error)) {
      return { message: transport.message, outcome: 'held' };
    }
    if (await isRemovedDeviceRefusal(host, error, transport.message, control)) {
      return { message: transport.message, outcome: 'removed' };
    }
    if (!isConclusiveDeviceRejection(error)) throw error;
  }
  if (!repair.sessions) throw new Error('Stale-session refresh is not configured');
  const sessions = repair.sessions;
  const repaired = await host.inRepairTurn(transport.message.recipientUserId, () =>
    repairRejectedPreMessageInTurn(host, intent, transport.message, required, repair, sessions)
  );
  if (!repaired) return { message: transport.message, outcome: 'dropped', refreshed: true };
  if (repaired.entry) {
    evidence.refreshEntry(
      { userId: repaired.entry.userId, deviceId: repaired.entry.deviceId },
      repaired.entry
    );
  }
  try {
    await post(repaired.transport);
  } catch (error) {
    if (signalRelayHoldsMessageId(error)) {
      return { message: repaired.transport.message, outcome: 'held', refreshed: true };
    }
    if (!(await isRemovedDeviceRefusal(host, error, repaired.transport.message, control))) {
      throw error;
    }
    return { message: repaired.transport.message, outcome: 'removed' };
  }
  return { message: repaired.transport.message, outcome: 'accepted', refreshed: true };
}

/**
 * True when the relay refused this pre-message with NOT_FOUND and the
 * recipient's device list no longer shows the device. A device that the
 * list still shows keeps the refusal as a failure.
 */
async function isRemovedDeviceRefusal(
host: ServiceCipherHost,
error: unknown,
  message: StoredOutgoingDeviceMessage,
  control: DevicePostControl
): Promise<boolean> {
  if (signalRelayDeviceRefusal(error)?.code !== 'NOT_FOUND' || !isRefusalOfDevice(error, message)) {
    return false;
  }
  const listed = await host.fanOut.request(
    () => host.signalProtocolRelay!.getActiveDevices(message.recipientUserId),
    control.stopSignal
  );
  if (listed.some(({ deviceId }) => deviceId === message.recipientDeviceId)) return false;
  host.logger.info('Dropped the sender-key pre-message of a removed device', {
    category: 'E2EE',
    data: {
      recipientUserId: message.recipientUserId,
      recipientDeviceId: message.recipientDeviceId,
    },
  });
  return true;
}

/**
 * Refresh the session of a device that refused a pre-message, encrypt the
 * distribution again, and replace the stored pre-message before its post.
 * The saved refused ciphertext is never posted again. Resolves to the
 * repaired transport and the stored entry of its post, which carries the
 * repair mark, or to undefined when a replay has no distribution of the
 * key of the send.
 */
async function repairRejectedPreMessageInTurn(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  rejected: StoredOutgoingDeviceMessage,
  required: boolean,
  repair: PreMessageRepair,
  sessions: SendSessionCallbacks
): Promise<
  { transport: PreMessageTransport; entry: StoredDestinationProgress | undefined } | undefined
> {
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

  const distribution = repair.distribution ?? (await host.currentDistribution(intent));
  if (!distribution) return undefined;
  const freshMessage = await host.sesameManager.sendMessage(
    rejected.recipientUserId,
    rejected.recipientDeviceId,
    distribution.bytes(),
    { clientTimestamp: intent.clientTimestamp, includeSyncMessages: false }
  );
  const fresh = await host.prepareStoredDirectDeviceMessage(freshMessage, null, undefined);
  fresh.clientMessageId = repairMessageId(rejected.clientMessageId ?? intent.clientMessageId);
  const registrationId = await host.sesameManager.getRemoteRegistrationId(
    rejected.recipientUserId,
    rejected.recipientDeviceId
  );
  if (registrationId !== undefined) fresh.recipientRegistrationId = registrationId;
  if (rejected.senderKeyHandoff) fresh.senderKeyHandoff = rejected.senderKeyHandoff;
  const transport = await authorizePreMessage(host, intent.recipientId, fresh, required);
  const stored = await replaceOutgoingGroupPreMessages(host.storage, intent.clientMessageId, [
    { expected: rejected, replacement: transport.message },
  ]);
  const entry =
    stored.destinationProgress?.[
      outgoingDestinationProgressKey(fresh.clientMessageId, {
        userId: fresh.recipientUserId,
        deviceId: fresh.recipientDeviceId,
      })
    ];
  return { transport, entry };
}

/**
 * Repair a group device post that the Relay refused as a stale device. When
 * the session still has the refused registration, the repair refreshes the
 * session, and the archive deletes the handoff rows of the device. When an
 * earlier repair of this attempt already refreshed it, the session stays.
 * Then the device gets the key of the send when it has no row, and a new
 * device message with the registration of the current session.
 */
async function repairStaleGroupDevice(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  refused: StoredOutgoingDeviceMessage,
  repair: PreMessageRepair,
  stopSignal: AbortSignal | undefined
): Promise<{
  preMessages: StoredOutgoingDeviceMessage[];
  deviceMessage: StoredOutgoingDeviceMessage;
}> {
  const groupCiphertext = intent.groupCiphertext;
  if (!groupCiphertext) throw new Error('Corrupt group outbox intent');
  const sessions = repair.sessions;
  if (!sessions) throw new Error('Stale-session refresh is not configured');
  const device = { userId: refused.recipientUserId, deviceId: refused.recipientDeviceId };
  return host.inRepairTurn(device.userId, async () => {
    const current = await host.sesameManager.getRemoteRegistrationId(
      device.userId,
      device.deviceId
    );
    if (current === undefined || current === refused.recipientRegistrationId) {
      const refreshed = await sessions.refreshStaleSession(device.userId, device.deviceId);
      if (!refreshed) {
        throw new EncryptionError(
          'Failed to refresh a rejected recipient device',
          EncryptionErrorCode.SESSION_ESTABLISHMENT_FAILED,
          { recipientUserId: device.userId }
        );
      }
    }
    // The device has a session now, so the preparation reads no device
    // list and needs no session callbacks.
    const preMessages = await host.prepareIntentSenderKeyHandoffs(
      intent,
      [device],
      repair,
      undefined,
      stopSignal
    );
    const deviceMessage = await host.prepareStoredGroupDeviceMessage(device,
      intent.recipientId,
      groupCiphertext,
      intent.clientTimestamp,
      intent.contentHint
    );
    return { preMessages, deviceMessage };
  });
}

/**
 * Refresh the group's endorsements when the cache lacks one of the
 * recipients or expires soon. With `renew`, clear the cache first, so the
 * refresh always runs. A renewal needs the refresher, because a cleared
 * cache with no refresher leaves the group with no endorsement. Resolves
 * to the endorsement manager, or to null when the client has none or
 * cannot renew.
 */
export async function refreshGroupSendEndorsements(
host: ServiceCipherHost,
groupId: string,
  recipientUserIds: string[],
  renew = false
): Promise<EndorsementManager | null> {
  const manager = host.endorsementManagerResolver ? await host.endorsementManagerResolver() : host.endorsementManager;
  if (!manager || recipientUserIds.length === 0) return null;
  if (renew && !host.endorsementRefresher) return null;
  // The device posts of a send run at the same time. The lock makes them
  // check and refresh the group's endorsements one at a time, so one
  // refresh serves them all. The lock is taken before a slot.
  await host.lock.acquire(`group-send-endorsements:${groupId}`, async () => {
    // The Relay refused a credential from the cache, so the cache cannot
    // serve the next post.
    if (renew) await manager.clearGroupEndorsements(groupId);
    const { needsRefresh, reason } = await manager.shouldRefreshEndorsements(
      groupId,
      recipientUserIds
    );
    if (needsRefresh && host.endorsementRefresher) {
      await host.endorsementRefresher(groupId, recipientUserIds);
      host.logger.debug('Refreshed endorsements before durable group send', {
        category: 'E2EE',
        data: { groupId, reason },
      });
    }
  });
  return manager;
}

/**
 * Refresh the endorsements of a send's pre-messages before their
 * authorization resolves. A membership change clears the endorsements, and
 * a pre-message to a member with no access key needs one to stay sealed.
 * The refresh takes every recipient at once, so the group message reuses
 * it. It runs only when the send can seal a post with an endorsement.
 */
export async function refreshPreMessageEndorsements(
host: ServiceCipherHost,
groupId: string,
  recipientUserIds: string[]
): Promise<void> {
  if (
    host.sealedSenderDeliveryMode === 'disabled' ||
    !host.sealedSenderProvider ||
    !host.signalProtocolRelay?.sendMultiRecipientUnidentified
  ) {
    return;
  }
  await host.refreshGroupSendEndorsements(groupId, recipientUserIds);
}

/**
 * The group-send authorization of the recipients, from the group's
 * endorsements. With `renew`, the endorsements are cleared and refreshed
 * first. Resolves to null when no authorization resolves.
 */
export async function resolveGroupSendAuthorization(
host: ServiceCipherHost,
groupId: string,
  recipientUserIds: string[],
  renew = false
): Promise<Extract<SealedSenderAuth, { type: 'groupSendToken' }> | null> {
  const manager = await host.refreshGroupSendEndorsements(groupId, recipientUserIds, renew);
  if (!manager) return null;
  const groupSecretParams = host.groupSecretParamsProvider
    ? await host.groupSecretParamsProvider(groupId)
    : null;
  const combined = await manager.getCombinedToken(
    groupId,
    recipientUserIds,
    groupSecretParams ?? undefined
  );
  return combined
    ? {
        type: 'groupSendToken',
        groupSendToken: combined.token,
        recipientAciBytes: combined.aciBytesByUserId,
      }
    : null;
}
