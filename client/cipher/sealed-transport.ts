/**
 * SignalProtocolServiceCipher collaborator: sealed-transport.
 *
 * Extracted from client/signal-service-cipher.ts.
 */

import type { ServiceCipherHost } from './cipher-host';
import {
  EncryptionError,
  EncryptionErrorCode,
} from '../../types';
import {
  SealedSenderAuthError,
} from '../../types/errors';
import {
  estimateServerTimestamp,
} from '../../internal/server-clock';
import {
  isGroupId,
  extractGroupId,
} from '../../internal/groups';
import type {
  PreparedAttachmentUpload,
  SealedReceipt,
  SendOptions,
  SendResult,
} from '../contracts/types';
import {
  releaseNewSendTimestampWithLock,
  type ReservedSendTimestamp,
  reserveNewSendTimestamp,
  SEND_TIMESTAMP_ORIGIN,
  type SendTimestampOrigin,
} from '../send/send-timestamp';
import {
  SEND_BINARY_ATTACHMENT,
  type SendBinaryAttachment,
} from '../send/binary-send';
import {
  ContentHint,
} from '../../types/messages';
import * as CryptoUtils from '../../internal/crypto';
import {
  getOutgoingMessageIntent,
  outgoingDestinationProgressKey,
  outgoingMessageDeadlineAt,
  recordOutgoingDestinationProgress,
  type StoredGroupSharedMessage,
  type StoredOutgoingDeviceMessage,
  type StoredOutgoingMessageIntent,
} from '../../local/store/reliability';
import {
  FanOutError,
} from '../../internal/concurrency/bounded-fan-out';
import {
  SignalProtocolRelayWorkStopped,
  signalRelaySendsSealedUnderItsBound,
  rethrowSignalProtocolRelayWorkStopped,
} from '../signal-relay-wire/signal-relay-work';
import {
  markSignalProtocolRelayDeviceRefusal,
} from '../signal-relay-wire/signal-relay-device-refusal';
import {
  type SignalProtocolRelayPostAcceptance,
} from '../signal-relay-wire/signal-relay-acceptance';
import {
  isPostingDeadlineReached,
  SendCallEvidence,
  sendDestinations,
  type SendDestination,
} from '../send/send-deadline';
import {
  admitRequestsFor,
  followedRepeatedRequest,
  markAfterRepeatedRequest,
  type RepeatRequest,
} from '../../remote/signal-relay/request-admission';
import {
  forDirectSealedRoute,
  usedGroupRouteFallback,
} from '../signal-relay-wire/signal-relay-sealed-route';
import {
  resealGroupSharedMessage,
} from '../groups/group-sealed-sender';
import {
  isPeriodClosed,
} from '../signal-relay-wire/signal-relay-period-close';
import {
  resealDirectSealedSenderMessage,
  resolveSealedSenderContext as resolveSealedSenderSendContext,
  sealedBodyNeedsReseal,
  senderCertificateExpiresAt,
  serializeDirectSealedSenderMessage as serializeDirectSealedSenderTransport,
  type ResolvedSealedSenderContext,
} from './sealed-sender';
import { type MediaAttachmentPointer } from '../../attachments/types';
import { prepareMediaAttachmentUpload } from '../../attachments/lifecycle';
import { serializeMediaAttachmentMessage } from '../../attachments/pointer';
import {
  UnidentifiedAccessMode,
  type UnidentifiedAccessModeType,
} from '../../profile/contact-state';
import {
  isDestinationList,
  SealedSenderRecipientRejectedError,
  isConclusiveDeviceRejection,
  attachmentMetadataFromOptions,
  pointerHasAttachmentMetadata,
  attachmentPointerOf,
  type DevicePostControl,
  type PreparedSealedBody,
  type SendSessionCallbacks,
} from './cipher-contracts';

/**
 * Run one relay phase of a send: a task for each device message, at the same
 * time, under the client's relay request bound. Every device is attempted.
 * When devices fail, the phase rejects after every device settles, with the
 * error of the first failed device in input order, so a caller sees the
 * error type that a send in device order threw. Each other failure is logged.
 */
export async function sendPhase<T extends { recipientUserId: string; recipientDeviceId: number }, R>(
host: ServiceCipherHost,
messages: readonly T[],
  task: (message: T) => Promise<R>,
  phase: 'pre-message' | 'device' | 'sync',
  stopSignal?: AbortSignal
): Promise<R[]> {
  try {
    return await host.fanOut.all(messages, task, stopSignal);
  } catch (error) {
    if (!(error instanceof FanOutError)) throw error;
    const failed = error.outcomes.flatMap((outcome, index) =>
      outcome.ok ? [] : [{ message: messages[index]!, error: outcome.error }]
    );
    for (const { message, error: other } of failed.slice(1)) {
      host.logger.warn('A device post of a send failed', {
        category: 'E2EE',
        error: other as Error,
        data: {
          phase,
          recipientUserId: message.recipientUserId,
          deviceId: message.recipientDeviceId,
          failedDevices: failed.length,
        },
      });
    }
    throw failed[0]!.error;
  }
}

/**
 * Send one relay request of a device post under a slot of the client's
 * bound. An adapter that bounds its own sealed-sender posts takes a slot of
 * the same bound, so its sealed post runs without one here.
 */
export function postToSignalProtocolRelay<T>(
host: ServiceCipherHost,
send: () => Promise<T>,
  sealed: boolean,
  control: DevicePostControl
): Promise<T> {
  const post = async () => {
    control.admit?.();
    await control.beforeRequest?.();
    control.onRequest?.();
    return send();
  };
  if (sealed && signalRelaySendsSealedUnderItsBound(host.signalProtocolRelay!)) {
    if (control.stopSignal?.aborted) return Promise.reject(new SignalProtocolRelayWorkStopped());
    return new Promise<T>((resolve) => resolve(post()));
  }
  return host.fanOut.request(post, control.stopSignal);
}

export async function reportIdentifiedFallback(
host: ServiceCipherHost,
recipientUserId: string
): Promise<void> {
  try {
    await host.sealedSenderIdentifiedFallback?.({
      recipientUserId,
      reason: 'authorization-rejected',
    });
  } catch (fallbackHookError) {
    host.logger.warn('Sealed sender identified-fallback hook failed', {
      category: 'E2EE',
      data: {
        recipientUserId,
        error: (fallbackHookError as Error).message,
      },
    });
  }
}

/**
 * Restrict the cached unidentified access mode of a recipient after the
 * relay rejects a sealed-sender authorization. A failure to update the mode
 * does not block delivery.
 */
export async function restrictUnidentifiedAccessMode(
host: ServiceCipherHost,
recipientUserId: string
): Promise<void> {
  try {
    const contactProfileStateStore = host.contactProfileStateStore;
    if (!contactProfileStateStore) {
      host.logger.debug('No contact profile state store configured after sealed sender failure', {
        category: 'E2EE',
        data: { recipientUserId },
      });
      return;
    }
    // The device posts of a send run at the same time. The lock orders
    // their steps, so two failures step down twice, as posts in device
    // order do.
    await host.lock.acquire(`unidentified-access-mode:${recipientUserId}`, async () => {
      const currentMode = await contactProfileStateStore.getUnidentifiedAccessMode(
        recipientUserId
      );
      let newMode: UnidentifiedAccessModeType;
      switch (currentMode) {
        case UnidentifiedAccessMode.UNRESTRICTED:
          newMode = UnidentifiedAccessMode.UNKNOWN;
          break;
        case UnidentifiedAccessMode.ENABLED:
        case UnidentifiedAccessMode.UNKNOWN:
        default:
          newMode = UnidentifiedAccessMode.DISABLED;
          break;
      }
      await contactProfileStateStore.updateUnidentifiedAccessMode(recipientUserId, newMode);

      host.logger.info('Sealed sender auth failed, transitioned unidentified access mode', {
        category: 'E2EE',
        data: { recipientUserId, previousMode: currentMode, newMode },
      });
    });
  } catch (modeError) {
    // Non-fatal: mode transition failure should not block message delivery
    host.logger.warn('Failed to update unidentified access mode after auth failure', {
      category: 'E2EE',
      data: {
        recipientUserId,
        error: (modeError as Error).message,
      },
    });
  }
}

export function useIdentifiedDeliveryOrThrow(
host: ServiceCipherHost,
recipientUserId: string, reason: string
): null {
  if (host.sealedSenderDeliveryMode === 'required') {
    throw new EncryptionError(
      `Sealed sender is required but unavailable: ${reason}`,
      EncryptionErrorCode.SEALED_SENDER_REQUIRED,
      { recipientUserId, operation: 'resolveSealedSenderContext', reason }
    );
  }
  return null;
}

/**
 * The evidence of one `send()` call of a direct or group intent. It starts
 * from the stored progress of the intent and stores each answer of the
 * call.
 */
export function sendCallEvidence(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent
): SendCallEvidence {
  return new SendCallEvidence({
    clientMessageId: intent.clientMessageId,
    deadlineAt: outgoingMessageDeadlineAt(intent),
    ...(intent.destinationProgress && { progress: intent.destinationProgress }),
    ...(intent.progressFromStart && { progressFromStart: true }),
    ...(intent.transportMode === 'sealed_sender_required' && { sealedSenderRequired: true }),
    clock: () => Date.now(),
    refusesDevice: isConclusiveDeviceRejection,
    recordProgress: (key, update) =>
      recordOutgoingDestinationProgress(host.storage, intent.clientMessageId, key, update),
  });
}

/** A post control whose requests meet the posting deadline of the call. */
export function postingControl(
host: ServiceCipherHost,
evidence: SendCallEvidence,
  base: DevicePostControl
): DevicePostControl {
  return { ...base, beforeRequest: evidence.check };
}

/**
 * Post one device message of a direct intent and record its answer in the
 * evidence of the call. Before each request of the post, the outbox stores
 * the request of the device, after the checks of `control`. So the stored
 * progress counts every request that starts.
 */
export function postDirectDeviceMessage(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  message: StoredOutgoingDeviceMessage,
  control: DevicePostControl,
  evidence: SendCallEvidence
): Promise<SignalProtocolRelayPostAcceptance> {
  const [destination] = sendDestinations(intent.clientMessageId, [message]);
  const { device, postMessageId } = destination!;
  const key = outgoingDestinationProgressKey(postMessageId, device);
  const beforeRequest = async () => {
    await control.beforeRequest?.();
    await recordOutgoingDestinationProgress(host.storage, intent.clientMessageId, key, {
      phase: 'recipient',
      userId: device.userId,
      deviceId: device.deviceId,
      postMessageId,
      request: true,
    });
  };
  return evidence.post(destination!, (onRequest) =>
    host.sendStoredDirectDeviceMessage(intent, message, { ...control, beforeRequest, onRequest })
  );
}

/**
 * Post one destination of a group send and record its answer in the
 * evidence of the call. Before each request of the post, the outbox stores
 * the request of the destination, after the checks of `control`.
 */
export function postGroupDestination(
host: ServiceCipherHost,
clientMessageId: string,
  destination: SendDestination,
  evidence: SendCallEvidence,
  control: DevicePostControl,
  post: (control: DevicePostControl) => Promise<SignalProtocolRelayPostAcceptance>
): Promise<SignalProtocolRelayPostAcceptance> {
  const beforeRequest = recordingRequests(host, clientMessageId, [destination], control);
  return evidence.post(destination, (onRequest) =>
    post({ ...control, beforeRequest, onRequest })
  );
}

/**
 * The `beforeRequest` of a group post: it runs the checks of `control`,
 * then stores the request of each destination of the post.
 */
function recordingRequests(
host: ServiceCipherHost,
clientMessageId: string,
  destinations: readonly SendDestination[],
  control: DevicePostControl
): () => Promise<void> {
  return async () => {
    await control.beforeRequest?.();
    for (const { device, postMessageId } of destinations) {
      await recordOutgoingDestinationProgress(
        host.storage,
        clientMessageId,
        outgoingDestinationProgressKey(postMessageId, device),
        {
          phase: 'recipient',
          userId: device.userId,
          deviceId: device.deviceId,
          postMessageId,
          request: true,
        }
      );
    }
  };
}

/**
 * Send one relay request of a group post under a slot of the bound. With
 * one destination, the evidence of the call records the requests and the
 * answer of the device, and a repeat request that the transport starts for
 * the device meets the deadline and stores its request first. With a list,
 * the post is a shared body: each request counts for each destination, and
 * the one answer is recorded on each destination. A repeat request that the
 * transport starts for one destination of the body stores the request of
 * that destination.
 */
export function postGroupSignalProtocolRelay<T>(
host: ServiceCipherHost,
send: () => Promise<T>,
  sealed: boolean,
  control: DevicePostControl,
  evidence: SendCallEvidence,
  clientMessageId: string,
  destination: SendDestination | readonly SendDestination[]
): Promise<T> {
  const ownRepeat = (repeat: RepeatRequest, { device }: SendDestination) =>
    repeat.userId === device.userId && repeat.deviceId === device.deviceId;
  if (!isDestinationList(destination)) {
    const post = send as unknown as () => Promise<SignalProtocolRelayPostAcceptance>;
    return postGroupDestination(host, 
      clientMessageId,
      destination,
      evidence,
      control,
      async (posting) => {
        // The transport gates a repeat by the ID that the posted envelope
        // carries. Other posts of the send carry the same ID, so the gate
        // takes only a repeat of this device.
        const release = admitRequestsFor(
          host.signalProtocolRelay!,
          clientMessageId,
          async (repeat) => {
            if (ownRepeat(repeat, destination)) await posting.beforeRequest?.();
          },
          (repeat) => {
            if (ownRepeat(repeat, destination)) posting.onRequest?.(repeat.after);
          }
        );
        try {
          return await postToSignalProtocolRelay(host, post, sealed, posting);
        } finally {
          release();
        }
      }
    ) as unknown as Promise<T>;
  }
  const destinations = destination;
  const shared = send as unknown as () => Promise<SignalProtocolRelayPostAcceptance & { uuids404: string[] }>;
  const beforeRequest = recordingRequests(host, clientMessageId, destinations, control);
  return evidence.postShared(destinations, async (onRequest) => {
    // The transport gates a repeat of the body once for each destination
    // device. Each gate stores the request of its device, and the repeat
    // counts once, at the first destination.
    const release = admitRequestsFor(
      host.signalProtocolRelay!,
      clientMessageId,
      async (repeat) => {
        const target = destinations.filter((candidate) => ownRepeat(repeat, candidate));
        await recordingRequests(host, clientMessageId, target, control)();
      },
      (repeat) => {
        if (destinations[0] && ownRepeat(repeat, destinations[0])) onRequest(repeat.after);
      }
    );
    try {
      return await postToSignalProtocolRelay(host, shared, sealed, { ...control, beforeRequest, onRequest });
    } finally {
      release();
    }
  }) as unknown as Promise<T>;
}

export async function serializeDirectSealedSenderMessage(
host: ServiceCipherHost,
msg: {
    recipientUserId: string;
    recipientDeviceId: number;
  },
  ciphertextBase64: string,
  messageType: 'prekey_bundle' | 'ciphertext' | 'sender_key' | 'retry_request',
  recipientRegistrationId: number | undefined,
  sealedSender: ResolvedSealedSenderContext,
  contentHint: ContentHint | undefined
): Promise<string> {
  return serializeDirectSealedSenderTransport(
    msg,
    ciphertextBase64,
    messageType,
    recipientRegistrationId,
    sealedSender,
    contentHint
  );
}

/**
 * Resolve sealed sender context for a recipient.
 *
 * Authorization priority:
 * 1. GroupSend endorsement token (for group messages when endorsementManager is set)
 * 2. Per-contact mode-based UAK (existing path)
 *
 * Mode-aware selection for priority 2:
 *
 * | Mode         | Behavior                                                       |
 * |--------------|----------------------------------------------------------------|
 * | DISABLED     | Return null immediately (skip sealed sender)                   |
 * | UNRESTRICTED | Use zeroed 16-byte key (no profile key needed)                 |
 * | ENABLED      | Derive UAK from profile key; return null if no profile key     |
 * | UNKNOWN      | Use derived UAK if profile key available, else use zeroed key  |
 *
 * Returns null if sealed sender is not enabled or recipient identity is not known.
 * Pre-fetches the sender certificate and identity keys so they can be reused
 * across all device messages in a send batch.
 *
 * @param recipientUserId - User ID of the message recipient
 * @param groupId - Optional group ID. When provided, endorsement-based auth is attempted first
 *
 */
export async function resolveSealedSenderContext(
host: ServiceCipherHost,
recipientUserId: string,
  groupId?: string
): Promise<ResolvedSealedSenderContext | null> {
  const manager = groupId && host.endorsementManagerResolver ? await host.endorsementManagerResolver() : host.endorsementManager;
  return resolveSealedSenderSendContext(
    {
      storage: host.storage,
      deliveryMode: host.sealedSenderDeliveryMode,
      signalProtocolRelaySupportsUnidentified: Boolean(host.signalProtocolRelay?.sendMultiRecipientUnidentified),
      ...(host.sealedSenderProvider && {
        provider: host.sealedSenderProvider,
      }),
      ...(host.contactProfileStateStore && {
        contactProfileStateStore: host.contactProfileStateStore,
      }),
      ...(manager && {
        endorsementManager: manager,
      }),
      ...(host.groupSecretParamsProvider && {
        groupSecretParamsProvider: host.groupSecretParamsProvider,
      }),
      logger: host.logger,
      useIdentifiedDeliveryOrThrow: (userId, reason) =>
        useIdentifiedDeliveryOrThrow(host, userId, reason),
    },
    recipientUserId,
    groupId
  );
}

/**
 * Seal an encrypted delivery receipt for anonymous delivery. A receipt
 * follows the sealed sender delivery mode of a message. Resolves to
 * undefined when the receipt goes identified: sealed sender is disabled,
 * or it is preferred and the relay has no anonymous delivery or this
 * client knows no access key of the recipient. In `'required'` mode a
 * receipt that cannot be sealed throws `SEALED_SENDER_REQUIRED`, and the
 * sealed receipt permits no identified fallback. A receipt never uses a
 * group send endorsement.
 */
export async function sealReceipt(
host: ServiceCipherHost,
recipientUserId: string,
  recipientDeviceId: number,
  ciphertextBase64: string
): Promise<SealedReceipt | undefined> {
  return sealWithAccessKey(host, recipientUserId, recipientDeviceId, ciphertextBase64, 'ciphertext');
}

/**
 * Seal a retry request for anonymous delivery. The seal holds the payload
 * of the identified envelope as `PLAINTEXT_CONTENT`, and the certificate in
 * the seal names the requester. A retry request follows the sealed sender
 * delivery mode, as a receipt does. Resolves to undefined when the request
 * goes identified: sealed sender is disabled, or it is preferred and the
 * relay has no anonymous delivery or this client knows no access key of
 * the recipient. In `'required'` mode a request that cannot be sealed
 * throws `SEALED_SENDER_REQUIRED`, and the sealed request permits no
 * identified fallback. A retry request never uses a group send
 * endorsement.
 */
export async function sealRetryRequest(
host: ServiceCipherHost,
recipientUserId: string,
  recipientDeviceId: number,
  payloadBase64: string
): Promise<SealedReceipt | undefined> {
  return sealWithAccessKey(host, recipientUserId, recipientDeviceId, payloadBase64, 'retry_request');
}

/**
 * The registration ID of the current session with one device. A receipt
 * and a retry request name it, in the sealed body and on the identified
 * envelope, so the Relay refuses the post to a reinstalled device.
 * Undefined when this client has no session with the device.
 */
export function recipientRegistrationId(
host: ServiceCipherHost,
userId: string, deviceId: number
): Promise<number | undefined> {
  return host.sesameManager.getRemoteRegistrationId(userId, deviceId);
}

/**
 * Seal one direct control envelope under the access key of its recipient.
 * The body names the registration of the current session with the device.
 */
async function sealWithAccessKey(
host: ServiceCipherHost,
recipientUserId: string,
  recipientDeviceId: number,
  contentBase64: string,
  messageType: 'ciphertext' | 'retry_request'
): Promise<SealedReceipt | undefined> {
  // The resolver returns null, or throws in required mode, when the relay
  // has no anonymous delivery. Without a group ID it never uses an
  // endorsement.
  const sealedSender = await resolveSealedSenderContext(host, recipientUserId);
  if (!sealedSender) return undefined;
  if (sealedSender.auth.type !== 'accessKey') {
    // A direct context carries an access key. This guards the type.
    const what = messageType === 'retry_request' ? 'retry request' : 'receipt';
    useIdentifiedDeliveryOrThrow(host, recipientUserId, `${what} needs an access key`);
    return undefined;
  }
  return {
    sentMessageBase64: await serializeDirectSealedSenderMessage(host, 
      { recipientUserId, recipientDeviceId },
      contentBase64,
      messageType,
      await recipientRegistrationId(host, recipientUserId, recipientDeviceId),
      sealedSender,
      ContentHint.Implicit
    ),
    auth: sealedSender.auth,
    identifiedFallback: sealedSender.config.deliveryMode !== 'required',
  };
}

/**
 * Seal a stored group body again from the stored group ciphertext of its
 * intent, with the current sender certificate. Resolves to undefined when
 * no sealed-sender provider is configured or the intent has no group
 * ciphertext.
 */
export async function resealStoredGroupBody(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  body: StoredGroupSharedMessage
): Promise<string | undefined> {
  if (!host.sealedSenderProvider || intent.groupCiphertext === undefined) {
    host.logger.warn('No sealed-sender provider can seal a stored group body again', {
      category: 'E2EE',
      data: { groupId: body.groupId, clientMessageId: intent.clientMessageId },
    });
    return undefined;
  }
  return resealGroupSharedMessage({
    storage: host.storage,
    senderKeys: await host.sealedSenderProvider(),
    sentMessageBase64: body.sentMessageBase64,
    recipientUserIds: body.recipientUserIds,
    encryptedMessageBase64: intent.groupCiphertext,
    ...(intent.contentHint !== undefined && { contentHint: intent.contentHint }),
  });
}

/**
 * Seal the ciphertext of a stored sealed body again with the current
 * sender certificate. The body keeps its authorization, its delivery mode,
 * and the hint in its seal. The certificate fetch waits when the current
 * certificate expires within `SEALED_SENDER_RESEAL_SKEW_MS`. Resolves to
 * undefined when no sealed-sender provider is configured.
 */
async function resealPreparedBody(
host: ServiceCipherHost,
msg: { recipientUserId: string; recipientDeviceId: number },
  ciphertextBase64: string,
  messageType: 'prekey_bundle' | 'ciphertext' | 'sender_key',
  recipientRegistrationId: number | undefined,
  body: PreparedSealedBody
): Promise<PreparedSealedBody | undefined> {
  if (!host.sealedSenderProvider) {
    host.logger.warn('No sealed-sender provider can seal a stored body again', {
      category: 'E2EE',
      data: { recipientUserId: msg.recipientUserId, recipientDeviceId: msg.recipientDeviceId },
    });
    return undefined;
  }
  return {
    ...body,
    ...(await resealDirectSealedSenderMessage(
      host.storage,
      host.sealedSenderProvider,
      msg,
      ciphertextBase64,
      messageType,
      recipientRegistrationId,
      body.auth,
      body.sealHint
    )),
  };
}

/**
 * The one repeat of a sealed post after PERIOD_CLOSED, as a new seal of
 * its ciphertext. When no new seal can be made, no repeat starts, and the
 * PERIOD_CLOSED answer stays the answer of the post, so the send keeps the
 * device pending.
 */
async function repeatResealedAfterPeriodClosed<T>(
host: ServiceCipherHost,
periodClosed: unknown,
  reseal: () => Promise<PreparedSealedBody | undefined>,
  post: (resealed: PreparedSealedBody) => Promise<T>
): Promise<T> {
  let resealed: PreparedSealedBody | undefined;
  try {
    resealed = await reseal();
  } catch (error) {
    rethrowSignalProtocolRelayWorkStopped(error);
    host.logger.warn('A sealed body could not be sealed again after PERIOD_CLOSED', { category: 'E2EE', data: { error: error instanceof Error ? error.message : String(error) } });
    throw periodClosed;
  }
  if (!resealed) throw periodClosed;
  return post(resealed);
}

/**
 * Send a single ciphertext to a device, optionally wrapping with sealed sender.
 *
 * When sealed sender context is available:
 * 1. Wraps the ciphertext with the multi-recipient format for one recipient
 * 2. Uses relay.sendMultiRecipientUnidentified() for anonymous delivery
 *
 * On sealed sender auth failure, transitions the recipient's
 * UnidentifiedAccessMode before falling back to identified delivery:
 *
 * | Current Mode   | -> New Mode | Rationale                        |
 * |----------------|-------------|----------------------------------|
 * | UNRESTRICTED   | UNKNOWN     | Might have wrong info, re-verify |
 * | ENABLED        | DISABLED    | Key definitely wrong             |
 * | UNKNOWN        | DISABLED    | Confirmed doesn't work           |
 *
 */
export async function sendToDevice(
host: ServiceCipherHost,
msg: {
    recipientUserId: string;
    recipientDeviceId: number;
    timestamp: number;
    clientMessageId?: string;
  },
  ciphertextBase64: string,
  messageType: 'prekey_bundle' | 'ciphertext' | 'sender_key',
  recipientRegistrationId: number | undefined,
  sealedSender: ResolvedSealedSenderContext | null,
  contentHint?: ContentHint,
  clientMessageId?: string,
  preparedSealedSender?: PreparedSealedBody,
  control: DevicePostControl = {}
): Promise<SignalProtocolRelayPostAcceptance> {
  const effectiveClientMessageId = msg.clientMessageId ?? clientMessageId;
  // The transport gates a repeat by the ID that the posted envelope carries.
  // The devices of one intent share that ID, so only a repeat to this
  // device counts as a request of this post, and only that repeat runs
  // the gate of this post.
  const { beforeRequest, onRequest } = control;
  const ownRepeat = (repeat: RepeatRequest) =>
    repeat.userId === msg.recipientUserId && repeat.deviceId === msg.recipientDeviceId;
  // The certificate expiration of the sealed body that this post sends
  // now. Undefined while no sealed request runs, or when it is unknown.
  let sealedExpiry: number | undefined;
  // The gate refused the transport repeat after PERIOD_CLOSED, because the
  // certificate of its body expires before the repeat can reach the Relay.
  let expiringRepeatRefused = false;
  // This post sent its one sealed repeat after PERIOD_CLOSED.
  let periodClosedSpent = false;
  const release =
    effectiveClientMessageId !== undefined
      ? admitRequestsFor(
          host.signalProtocolRelay!,
          effectiveClientMessageId,
          async (repeat) => {
            if (!ownRepeat(repeat)) return;
            if (repeat.after === 'period-closed' && sealedExpiry !== undefined) {
              // The post repeats once after PERIOD_CLOSED, also when that
              // repeat is a new seal of the body.
              if (periodClosedSpent) {
                throw new Error('The post already repeated after PERIOD_CLOSED');
              }
              if (sealedBodyNeedsReseal(sealedExpiry, estimateServerTimestamp())) {
                expiringRepeatRefused = true;
                throw new Error('The sender certificate of the repeat expires before it can reach the Relay');
              }
            }
            await beforeRequest?.();
          },
          onRequest &&
            ((repeat) => {
              if (ownRepeat(repeat)) onRequest(repeat.after);
            })
        )
      : undefined;
  // A fallback continues a post that started, so only the first request is
  // admitted. Each request still meets the posting deadline.
  let identifiedControl = control;
  let fallbackFrom: SealedSenderAuthError | undefined;
  try {
    if (preparedSealedSender && !host.signalProtocolRelay!.sendMultiRecipientUnidentified) {
      if (preparedSealedSender.deliveryMode === 'required') {
        throw new EncryptionError('Required sealed-sender relay capability is unavailable', EncryptionErrorCode.SEALED_SENDER_REQUIRED, { recipientUserId: msg.recipientUserId });
      }
    }

    // Sealed sender path: use the V2 upload format for one recipient. V2 has
    // no two-recipient minimum; its recipient-count field permits this exact
    // direct-delivery shape.
    if ((sealedSender || preparedSealedSender) && host.signalProtocolRelay!.sendMultiRecipientUnidentified) {
      // The sealed body names the registration of its device, as the
      // identified post does.
      let prepared: PreparedSealedBody | undefined =
        preparedSealedSender ??
        (sealedSender
          ? {
              sentMessageBase64: await serializeDirectSealedSenderMessage(host, 
                msg,
                ciphertextBase64,
                messageType,
                recipientRegistrationId,
                sealedSender,
                contentHint
              ),
              auth: sealedSender.auth,
              deliveryMode:
                sealedSender.config.deliveryMode === 'required' ? 'required' : 'preferred',
              certificateExpiresAt: senderCertificateExpiresAt(
                sealedSender.senderCertificateBase64
              ),
              sealHint: contentHint,
            }
          : undefined);
      if (!prepared) throw new Error('Missing sealed-sender delivery state');
      // A replay can post a body that was sealed long ago. The receiver
      // checks the certificate against the time at which the Relay stores
      // the post, so a body whose certificate expires before the post
      // arrives is sealed again first. The new seal keeps the message ID and
      // the operation epoch of the post.
      if (sealedBodyNeedsReseal(prepared.certificateExpiresAt, estimateServerTimestamp())) {
        prepared =
          (await resealPreparedBody(host, 
            msg,
            ciphertextBase64,
            messageType,
            recipientRegistrationId,
            prepared
          )) ?? prepared;
      }
      // This post has one destination device, so a group endorsement takes
      // the direct sealed route.
      const sealedAuth =
        prepared.auth.type === 'groupSendToken'
          ? forDirectSealedRoute(prepared.auth)
          : prepared.auth;

      // The identified fallback declares the same device set as the sealed
      // post, because both name the same account.
      identifiedControl = {
        ...(control.stopSignal && { stopSignal: control.stopSignal }),
        ...(control.operationEpochMilliseconds !== undefined && {
          operationEpochMilliseconds: control.operationEpochMilliseconds,
        }),
        ...(control.deliveryClass && { deliveryClass: control.deliveryClass }),
        ...(control.declaredDeviceIds && { declaredDeviceIds: control.declaredDeviceIds }),
        ...(control.beforeRequest && { beforeRequest: control.beforeRequest }),
        ...(control.onRequest && { onRequest: control.onRequest }),
      };
      const declaredDeviceIds = control.declaredDeviceIds;
      const postSealed = (sentMessageBase64: string, posting: DevicePostControl) =>
        postToSignalProtocolRelay(host, 
          () =>
            declaredDeviceIds
              ? host.signalProtocolRelay!.sendMultiRecipientUnidentified!(
                  sentMessageBase64,
                  sealedAuth,
                  msg.timestamp,
                  control.deliveryClass ?? 'user-visible',
                  [msg.recipientUserId],
                  effectiveClientMessageId,
                  control.operationEpochMilliseconds,
                  undefined,
                  [{ userId: msg.recipientUserId, deviceIds: declaredDeviceIds }]
                )
              : host.signalProtocolRelay!.sendMultiRecipientUnidentified!(
                  sentMessageBase64,
                  sealedAuth,
                  msg.timestamp,
                  control.deliveryClass ?? 'user-visible',
                  [msg.recipientUserId],
                  effectiveClientMessageId,
                  ...(control.operationEpochMilliseconds !== undefined
                    ? ([control.operationEpochMilliseconds] as const)
                    : ([] as const))
                ),
          true,
          posting
        );
      const sealedBody = prepared;
      try {
        let result: Awaited<ReturnType<typeof postSealed>>;
        sealedExpiry = sealedBody.certificateExpiresAt;
        try {
          result = await postSealed(sealedBody.sentMessageBase64, control);
        } catch (error) {
          if (!expiringRepeatRefused || !isPeriodClosed(error)) throw error;
          // The Relay stored nothing, and the certificate of the body
          // expires before a repeat can reach the Relay in the next period.
          // So the one repeat is a new seal of the same ciphertext.
          result = await repeatResealedAfterPeriodClosed(host, 
            error,
            () =>
              resealPreparedBody(host, 
                msg,
                ciphertextBase64,
                messageType,
                recipientRegistrationId,
                sealedBody
              ),
            (resealed) => {
              sealedExpiry = resealed.certificateExpiresAt;
              periodClosedSpent = true;
              return postSealed(resealed.sentMessageBase64, {
                ...identifiedControl,
                ...(onRequest && { onRequest: () => onRequest('period-closed') }),
              });
            }
          );
        } finally {
          sealedExpiry = undefined;
        }
        if (result.uuids404.length > 0) {
          throw new SealedSenderRecipientRejectedError();
        }
        if (usedGroupRouteFallback(result)) {
          // The privacy of the post is the same on both routes. The record
          // shows that the Relay does not take the endorsement on the
          // direct route.
          host.logger.info('The Relay refused the group endorsement on the direct sealed route', {
            category: 'E2EE',
            data: {
              recipientUserId: msg.recipientUserId,
              recipientDeviceId: msg.recipientDeviceId,
              behavior: 'GROUP_ROUTE_FALLBACK',
            },
          });
        }
        // The group-token receipt names each refused destination with its
        // code. A declared post gets a whole-post refusal for a stale
        // registration instead. The refused count alone names no device, so
        // the send infers nothing from it.
        if (
          result.refusals?.some(
            (refusal) =>
              refusal.code === 'STALE_DEVICE' &&
              refusal.userId === msg.recipientUserId &&
              refusal.deviceId === msg.recipientDeviceId
          )
        ) {
          throw markSignalProtocolRelayDeviceRefusal(new Error('Recipient device registration changed'), {
            code: 'STALE_DEVICE',
            userId: msg.recipientUserId,
            deviceId: msg.recipientDeviceId,
          });
        }
        return result;
      } catch (error) {
        // Fall back to identified delivery only for sealed-sender authorization
        // failures. Other failures retain their original error semantics.
        if (error instanceof SealedSenderAuthError) {
          if (prepared.deliveryMode === 'required') {
            throw error;
          }
          await restrictUnidentifiedAccessMode(host, msg.recipientUserId);
          await reportIdentifiedFallback(host, msg.recipientUserId);
          fallbackFrom = error;
          // Fall through to identified path below
        } else {
          throw error;
        }
      }
    }

    // Identified sender path: refuse fallback whenever sealed sender is required.
    if (preparedSealedSender?.deliveryMode === 'required' || sealedSender?.config.deliveryMode === 'required' || (host.sealedSenderDeliveryMode === 'required' && msg.recipientUserId !== host.userId)) {
      throw new EncryptionError('Required sealed-sender delivery cannot fall back to identified transport', EncryptionErrorCode.SEALED_SENDER_REQUIRED, { recipientUserId: msg.recipientUserId });
    }
    try {
      return await postToSignalProtocolRelay(host, 
        () =>
          host.signalProtocolRelay!.send({
            targetUserId: msg.recipientUserId,
            targetDeviceId: msg.recipientDeviceId,
            senderUserId: host.userId,
            senderDeviceId: host.deviceId,
            ciphertext: ciphertextBase64,
            messageType,
            deliveryClass: identifiedControl.deliveryClass ?? 'user-visible',
            timestamp: msg.timestamp,
            ...(identifiedControl.operationEpochMilliseconds !== undefined && {
              operationEpochMilliseconds: identifiedControl.operationEpochMilliseconds,
            }),
            clientMessageId: effectiveClientMessageId,
            recipientRegistrationId,
            contentHint,
            ...(identifiedControl.declaredDeviceIds && {
              declaredDeviceIds: identifiedControl.declaredDeviceIds,
            }),
          }),
        false,
        identifiedControl
      );
    } catch (error) {
      if (fallbackFrom === undefined) throw error;
      // The posting deadline refused the fallback request, so the sealed
      // answer stays the answer of the post.
      if (isPostingDeadlineReached(error)) throw fallbackFrom;
      if (followedRepeatedRequest(fallbackFrom)) markAfterRepeatedRequest(error);
      throw error;
    }
  } finally {
    release?.();
  }
}

/**
 * Encrypt binary attachment with two-layer encryption
 *
 * Layer 1: AES-GCM-HKDF Streaming encrypts the file (Tink format)
 * Layer 2: Signal Protocol encrypts the AES key + metadata
 *
 * Uses streaming AEAD for:
 * - Per-chunk integrity verification
 * - Streaming decryption (video playback while downloading)
 * - Truncation detection via last-segment flag
 *
 * @param recipientId - User or group ID to send to
 * @param data - Binary file data as Uint8Array (use expo-file-system File.bytes())
 * @param options - Send options including mimeType, blurHash, dimensions
 *
 * @see https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming
 */
export async function encryptBinaryAttachment(
host: ServiceCipherHost,
recipientId: string,
  data: Uint8Array,
  options: SendOptions & SendTimestampOrigin & { clientMessageId: string },
  sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined
): Promise<SendResult> {
  if (!host.signalProtocolRelay) {
    throw new EncryptionError(
      'Relay server not configured. Cannot send attachments without server connection.',
      EncryptionErrorCode.INITIALIZATION_FAILED
    );
  }

  const fileDigest = CryptoUtils.bytesToBase64(await CryptoUtils.sha256(data));
  const stored = await getOutgoingMessageIntent(host.storage, options.clientMessageId);
  let message: string;
  let pointer: MediaAttachmentPointer;
  let sendOptions: SendOptions &
    SendTimestampOrigin &
    SendBinaryAttachment & { clientMessageId: string };
  let reservation: ReservedSendTimestamp | undefined;
  if (stored) {
    // A repeat sends the stored message under the stored timestamp, so the
    // locked send replays the stored intent and uploads nothing. Another
    // file, pointer metadata, recipient or timestamp is another logical
    // send, and the repeat refuses it before any upload.
    const group = isGroupId(recipientId);
    const storedPointer =
      stored.binaryAttachment && attachmentPointerOf(stored.binaryAttachment.message);
    if (
      !stored.binaryAttachment ||
      !storedPointer ||
      stored.binaryAttachment.fileDigest !== fileDigest ||
      !pointerHasAttachmentMetadata(storedPointer, attachmentMetadataFromOptions(options)) ||
      stored.kind !== (group ? 'group' : 'direct') ||
      stored.recipientId !== (group ? extractGroupId(recipientId) : recipientId) ||
      (options.timestamp !== undefined && stored.clientTimestamp !== options.timestamp)
    ) {
      throw new Error('A clientMessageId cannot identify two different logical sends');
    }
    message = stored.binaryAttachment.message;
    pointer = storedPointer;
    sendOptions = { ...options, timestamp: stored.clientTimestamp };
  } else {
    // The upload posts the file, so a new send checks and reserves its
    // timestamp first, once, against one clock reading. Without a caller
    // timestamp, the SDK reads its clock once, before the upload, and the
    // message and the intent take the reserved timestamp. The timestamp
    // mark stops the checks of the send after the upload, which would read
    // a later clock, and the inner reservation of the send finds the entry
    // with its own ID. The attachment mark puts the message in the intent.
    // A send to a managed group with no master key throws before the
    // upload, so it uploads, stores and posts nothing.
    if (isGroupId(recipientId)) await host.groupSendContext(extractGroupId(recipientId));
    reservation = await reserveNewSendTimestamp(host.storage, options);
    const timestamp = reservation.timestamp;
    const checked = { ...options, timestamp, [SEND_TIMESTAMP_ORIGIN]: 'checked' as const };
    try {
      const uploaded = await prepareAttachmentUpload(host, data, checked);
      message = serializeMediaAttachmentMessage({ attachment: uploaded, timestamp });
    } catch (error) {
      try {
        await releaseNewSendTimestampWithLock(host.storage, reservation);
      } catch (releaseError) {
        warnReleaseFailure(host, reservation, releaseError);
      }
      throw error;
    }
    // The pointer of the result comes from the message, as on a repeat.
    pointer = attachmentPointerOf(message);
    sendOptions = {
      ...checked,
      [SEND_BINARY_ATTACHMENT]: { fileDigest, message },
    };
  }

  const attachmentBytes = new TextEncoder().encode(message);
  let result: SendResult;
  try {
    if (isGroupId(recipientId)) {
      result = await host.encryptToGroup(
        recipientId,
        attachmentBytes,
        sendOptions,
        sessions,
        stopSignal
      );
    } else {
      result = await host.encryptToUser(recipientId, attachmentBytes, sendOptions, sessions);
    }
  } catch (error) {
    // The inner send found the reservation with its own ID, so it does not
    // remove it. A failure before the intent write removes it here.
    if (reservation) {
      try {
        await releaseNewSendTimestampWithLock(host.storage, reservation);
      } catch (releaseError) {
        warnReleaseFailure(host, reservation, releaseError);
      }
    }
    throw error;
  }

  return {
    ...result,
    storageId: pointer.storageId,
    aesKey: pointer.key,
    segmentSize: pointer.segmentSize,
    digest: pointer.digest,
    contentType: pointer.contentType,
  };
}

export async function prepareAttachmentUpload(
host: ServiceCipherHost,
data: Uint8Array,
  options?: SendOptions
): Promise<PreparedAttachmentUpload> {
  if (!host.remoteObjectStore) {
    throw new EncryptionError(
      'Remote object storage not configured. Provide remoteObjectStore in DefaultSignalProtocolClient.create() config.',
      EncryptionErrorCode.INITIALIZATION_FAILED
    );
  }

  return prepareMediaAttachmentUpload(data, {
    remoteObjectStore: host.remoteObjectStore,
    transfer: options?.attachment?.transfer,
    retry: options?.attachment?.retry,
    policy: options?.attachment?.policy,
    signal: options?.attachment?.signal,
    onProgress: options?.attachment?.onProgress,
    onCheckpoint: options?.attachment?.onCheckpoint,
    resume: options?.attachment?.resume,
    ...attachmentMetadataFromOptions(options),
  });
}

/**
 * Log a failed release of a send timestamp reservation. The send then
 * throws its own error, not the release error.
 */
export function warnReleaseFailure(
host: ServiceCipherHost,
reservation: ReservedSendTimestamp, error: unknown
): void {
  host.logger.warn('Failed to release the send timestamp reservation', {
    category: 'E2EE',
    data: { clientMessageId: reservation.clientMessageId, error: (error as Error).message },
  });
}
