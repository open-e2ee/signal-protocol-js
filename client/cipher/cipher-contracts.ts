/**
 * Shared contracts, error markers, and stateless send/receive helpers for
 * SignalProtocolServiceCipher.
 *
 * Extracted from client/signal-service-cipher.ts so cipher orchestration stays
 * focused on stateful protocol coordination.
 */

import { utf8Decode } from '../../internal/platform';
import type { Envelope, StaleSessionErrorData, SealedSenderAuth, GroupMemberDevice, DeliveryClass } from '../../remote/signal-relay/types';


import type { Base64, ReceiveWorkRecord, ReceiveWorkSeed } from '../../types';



import type { PreKeyBundle } from '../../keys';

import { base64ToBytes } from '../../internal/crypto';
import type { DecryptedEnvelope } from '../contracts/event-hooks';


import { isRemovedDevice, type UserRecord } from '../../internal/sesame/types';



import { type SenderKeyHandoffKey } from '../../internal/protocol/sender-keys/handoff-ledger';

import { extractGroupId } from '../../internal/groups';



import { GroupReceiveRefusedError, GroupReceiveUnavailableError } from '../groups/group-receive-authorization';




import type { SendOptions } from '../contracts/types';



import { ContentHint } from '../../types/messages';
import { type InspectedSignalProtocolContent } from '../contracts/content-adapter';

import * as CryptoUtils from '../../internal/crypto';
import { type GroupKeySyncDevice } from '../../internal/groups/key-sync-ledger';


import { outgoingDestinationProgressKey, retryAttemptClientMessageId, retryNullMessageClientMessageId, retryResendClientMessageId, manualResendMessageId, outgoingManualResends, RELIABILITY_RECORD_TTL_MS, type RetryResendTarget, type StoredDestinationProgress, type StoredDeviceSetUnresolved, type StoredManualResend, type StoredOutgoingDeviceMessage, type StoredOutgoingMessageIntent, type StoredRetryResend } from '../../local/store/reliability';






import { signalRelayDeviceRefusal } from '../signal-relay-wire/signal-relay-device-refusal';

import { aggregateSignalProtocolRelayAcceptance, sendResultAcceptance, type SignalProtocolRelayPostAcceptance } from '../signal-relay-wire/signal-relay-acceptance';

import { provenRefused, SendCallEvidence, sendDestinations, type SendDestination } from '../send/send-deadline';

import { callerBytesMatch, type IntentContent } from '../send/send-intent-driver';
import { type RepeatRequest } from '../../remote/signal-relay/request-admission';



import { type DeviceSetDevice, type DeviceSetPhase, type DeviceSetUnresolved } from '../send/device-set-reconciliation';




import { type SyncCopyRebuild } from '../groups/outbox';


import { type SealedSenderProvider as SealedSenderProviderContract } from './sealed-sender';

import { type MediaAttachmentPointer } from '../../attachments/types';
import { parseMediaAttachmentMessage } from '../../attachments/pointer';




/**
 * How long a recipient's relay device list stays current before a send reads
 * it again. A device linked or removed inside this window is found by the
 * first send after it ends.
 */
export const RECIPIENT_DEVICE_LIST_FRESH_MILLISECONDS = 60_000;

/**
 * The Relay message ID of the sync copy of a send to one own device. The ID
 * names the device, so a replay that adds or drops an own device keeps the
 * ID of each other copy.
 */
export function syncMessageId(clientMessageId: string, message: { recipientDeviceId: number }): string {
  return `${clientMessageId}:sync:device:${message.recipientDeviceId}`;
}

/**
 * The end of a direct or group send at a classification point, or undefined
 * when the send stays open. It reads the stored progress of `intent`, which
 * the caller read under the intent lock. The destinations are the stored
 * pre-messages and device messages. The own device of the sender is no
 * destination of the send.
 */
export function recipientSendEnd(
  intent: StoredOutgoingMessageIntent,
  evidence: SendCallEvidence,
  userId: string,
  deviceId: number
) {
  return evidence.end(recipientDestinations(intent, userId, deviceId), intent.destinationProgress);
}

/**
 * The recipient destinations of a direct or group intent, each once: the
 * stored pre-messages and device messages, without the own device of the
 * sender.
 */
export function recipientDestinations(
  intent: StoredOutgoingMessageIntent,
  userId: string,
  deviceId: number
): SendDestination[] {
  const destinations = sendDestinations(
    intent.clientMessageId,
    [...(intent.preMessages ?? []), ...intent.deviceMessages].filter(
      (message) => message.recipientUserId !== userId || message.recipientDeviceId !== deviceId
    )
  );
  const keys = new Set<string>();
  return destinations.filter(({ device, postMessageId }) => {
    const key = outgoingDestinationProgressKey(postMessageId, device);
    if (keys.has(key)) return false;
    keys.add(key);
    return true;
  });
}

/**
 * The recipient devices of an ended intent that a manual resend posts to:
 * each device with a destination that no post of the intent accepted, and
 * that no earlier manual resend got accepted.
 */
export function manualResendTargets(
  intent: StoredOutgoingMessageIntent,
  userId: string,
  deviceId: number
): { userId: string; deviceId: number }[] {
  const deviceKeyOf = (device: { userId: string; deviceId: number }) =>
    `${device.userId}:${String(device.deviceId)}`;
  const resent = new Set<string>();
  for (const resend of outgoingManualResends(intent)) {
    for (const entry of Object.values(resend.destinationProgress ?? {})) {
      if (entry.state === 'accepted') resent.add(deviceKeyOf(entry));
    }
  }
  const targets = new Map<string, { userId: string; deviceId: number }>();
  for (const { device, postMessageId } of recipientDestinations(intent, userId, deviceId)) {
    const entry = intent.destinationProgress?.[outgoingDestinationProgressKey(postMessageId, device)];
    if (entry?.state === 'accepted' || resent.has(deviceKeyOf(device))) continue;
    targets.set(deviceKeyOf(device), { userId: device.userId, deviceId: device.deviceId });
  }
  return [...targets.values()];
}

/** The key of the order lock that a manual resend of an intent holds. */
export function manualResendOrderKey(intent: Pick<StoredOutgoingMessageIntent, 'kind' | 'recipientId'>): string {
  return intent.kind === 'group' ? extractGroupId(intent.recipientId) : intent.recipientId;
}

/** The own devices that one own device list read or repair added and removed. */
export interface OwnDeviceListChange {
  readonly added: readonly number[];
  readonly removed: readonly number[];
}

/** A new manual resend that the intent lock decided on, before its encryption. */
export interface ManualResendPlan {
  intent: StoredOutgoingMessageIntent;
  content: IntentContent;
  targets: { userId: string; deviceId: number }[];
  manualMessageId: string;
  /** One clock read gives the creation time and the operation epoch of the resend. */
  createdAt: number;
}

/** The stored intent of a manual resend. Throws for a send that is missing or did not end. */
export function endedManualResendIntent(
  intent: StoredOutgoingMessageIntent | null
): StoredOutgoingMessageIntent {
  if (!intent) throw new Error('No stored send has this clientMessageId');
  if (intent.result || intent.outcome === undefined) {
    throw new Error('Only a send that ended at its posting deadline takes a manual resend');
  }
  return intent;
}

/**
 * Check a new manual resend of an ended intent with no open resend, and
 * plan it. The caller holds the intent lock. Nothing is encrypted.
 */
export async function planManualResend(
  intent: StoredOutgoingMessageIntent,
  content: IntentContent | undefined,
  userId: string,
  deviceId: number,
  withoutGroupContext: (plaintext: string) => string
): Promise<ManualResendPlan> {
  if (content === undefined) throw new Error('A new manual resend needs the content');
  // The intent digests the caller bytes, without the group context.
  const matches = content.withGroupContext
    ? await callerBytesMatch(content.content, withoutGroupContext, intent.plaintextDigest)
    : CryptoUtils.bytesToBase64(await CryptoUtils.sha256(content.content)) ===
      intent.plaintextDigest;
  if (!matches) {
    throw new Error('A clientMessageId cannot identify two different logical sends');
  }
  // The last manual resend posts at most RELIABILITY_RECORD_TTL_MS after the
  // intent, so the drop record of a recipient outlives each copy.
  if (Date.now() >= intent.createdAt + RELIABILITY_RECORD_TTL_MS) {
    throw new Error('Only a send younger than 30 days takes a manual resend');
  }
  const targets = manualResendTargets(intent, userId, deviceId);
  if (targets.length === 0) {
    throw new Error('The Relay accepted each recipient device of this send');
  }
  return {
    intent,
    content,
    targets,
    manualMessageId: manualResendMessageId(
      intent.clientMessageId,
      outgoingManualResends(intent).length + 1
    ),
    createdAt: Date.now(),
  };
}

/** The destinations of a manual resend: one per message, under the manual message ID. */
export function manualResendDestinations(resend: StoredManualResend): SendDestination[] {
  return sendDestinations(
    resend.manualMessageId,
    resend.messages.map(({ message }) => message)
  );
}

/** The result of a manual resend that the Relay accepted for each of its devices. */
export function manualResendResult(
  intent: StoredOutgoingMessageIntent,
  resend: StoredManualResend,
  acceptances: readonly SignalProtocolRelayPostAcceptance[]
): NonNullable<StoredManualResend['result']> {
  const first = sendResultAcceptance(acceptances);
  return {
    clientMessageId: intent.clientMessageId,
    messageId: first?.messageId ?? resend.manualMessageId,
    timestamp: first?.serverTimestamp ?? intent.clientTimestamp,
    recipientDeviceCount: resend.messages.length,
    ...aggregateSignalProtocolRelayAcceptance(acceptances),
    ...(intent.kind === 'group' && { groupId: intent.recipientId }),
  };
}

/** True when a group post names a list of destinations, as a shared body does. */
export function isDestinationList(
  destination: SendDestination | readonly SendDestination[]
): destination is readonly SendDestination[] {
  return Array.isArray(destination);
}

/**
 * True when the stored progress of `intent` proves that the Relay refused the
 * message of a device, so that a replay does not post it (`provenRefused`).
 */
export function storedRefusal(
  intent: StoredOutgoingMessageIntent,
  message: StoredOutgoingDeviceMessage
): boolean {
  const [destination] = sendDestinations(intent.clientMessageId, [message]);
  return provenRefused(
    intent.destinationProgress?.[
      outgoingDestinationProgressKey(destination!.postMessageId, destination!.device)
    ]
  );
}

/**
 * The destination of the sync copy of a send to one own device. Its post
 * message ID is the sync ID of the device, also after a repair gave the copy
 * a repair ID, so the stored progress of the copy keeps one key.
 */
export function syncDestination(
  clientMessageId: string,
  message: StoredOutgoingDeviceMessage
): SendDestination {
  return {
    device: { userId: message.recipientUserId, deviceId: message.recipientDeviceId },
    postMessageId: syncMessageId(clientMessageId, message),
  };
}

/**
 * How old a recipient's device list can be for a direct send to post before
 * it reads the list again. Only a relay that refuses a removed device's
 * mailbox allows it, so the age bounds how long the client posts first on a
 * list that no read confirmed, not how long a removed device receives.
 */
export const RECIPIENT_DEVICE_LIST_MAXIMUM_AGE_MILLISECONDS = 300_000;

/** How one device post of a send runs. */
export interface DevicePostControl {
  /** The stop signal of the send. No post starts after it aborts. */
  readonly stopSignal?: AbortSignal;
  /** Runs just before the relay request, and refuses the post by throwing. */
  readonly admit?: () => void;
  /**
   * The operation epoch that the relay admits the post by. Without it, the
   * post uses the message timestamp.
   */
  readonly operationEpochMilliseconds?: number;
  /** The delivery class of the post. Without it, the post is user-visible. */
  readonly deliveryClass?: DeliveryClass;
  /**
   * The device IDs that the post declares for its recipient account. Only a
   * relay that compares device sets gets a declaration. Without it, the
   * relay does not compare.
   */
  readonly declaredDeviceIds?: readonly number[];
  /**
   * Runs before each relay request of the post, also before a fallback
   * request, and refuses the request by rejecting. The request starts only
   * after it resolves. The transport runs it before a repeat request too.
   */
  readonly beforeRequest?: () => Promise<void>;
  /**
   * Runs when a relay request of the post starts, after `beforeRequest`.
   * For a transport repeat, it gets the answer that the repeat follows.
   */
  readonly onRequest?: (repeat?: RepeatRequest['after']) => void;
  /**
   * Runs before the relay request of a sync copy, and refuses the post by
   * throwing. The error of the check rejects the send unchanged.
   */
  readonly checkCopy?: (copy: StoredOutgoingDeviceMessage) => void;
}

/** The stored sealed body of one device post. */
export interface PreparedSealedBody {
  readonly sentMessageBase64: string;
  readonly auth: SealedSenderAuth;
  readonly deliveryMode: 'preferred' | 'required';
  /**
   * The signed expiration of the sender certificate in the body. Undefined
   * when the stored record names none.
   */
  readonly certificateExpiresAt: number | undefined;
  /** The hint in the seal. A new seal of the body keeps it. */
  readonly sealHint: ContentHint | undefined;
}

/** A distribution plaintext and the sender key that it gives. */
export interface SenderKeyHandoffDistribution {
  key: SenderKeyHandoffKey;
  /**
   * The plaintext. A replay serializes it only when a device needs the key,
   * so a replay that gives the key to no device never reads it.
   */
  bytes: () => Uint8Array;
}

/** What a group send attempt holds for the repair of a refused post. */
export interface PreMessageRepair {
  sessions?: SendSessionCallbacks;
  /**
   * The distribution of the attempt that prepared the send, at the chain
   * index of its group message. Its plaintext holds the sender chain key, so
   * it stays in memory and never reaches the outbox.
   */
  distribution?: SenderKeyHandoffDistribution;
}

/** What a sync post holds for the repair of a copy that the relay refuses as stale. */
export interface SyncCopyRepair {
  /** The session callbacks that refresh the session of the own device. */
  sessions: SendSessionCallbacks | undefined;
  /** The intent that stores the copy, when the send has one. */
  intentId?: string;
  /**
   * Encrypt the transcript again for one own device. Resolves to undefined
   * when the device has no session, and the repair then throws. Resolves to
   * `no-transcript` when the send has no transcript, and the copy then
   * leaves the intent.
   */
  rebuild(deviceId: number): Promise<SyncCopyRebuild>;
}

/**
 * One declared phase of a send, as the cipher runs it (§5.3 of the device-set
 * contract). Each post declares every device of its account that the phase
 * addresses.
 */
export interface DeclaredPhaseRun<T> {
  phase: DeviceSetPhase;
  /** The operation ID of the send, for the reconciliation error. */
  clientMessageId: string;
  /**
   * The stored intent of the send. With it, each repair and the new restart
   * count commit in one write. Without it, the repair changes only the
   * messages of this run.
   */
  intentId?: string;
  /** The restart count that the outbox holds for the phase. */
  restarts: number;
  messages: readonly StoredOutgoingDeviceMessage[];
  /**
   * The listed devices that had no prekey bundle at the last repair of the
   * phase, as the intent stores them. The first pass refuses each of them
   * as missing, so the repair starts a session with it again.
   */
  bundleMissing?: readonly DeviceSetDevice[];
  /**
   * The devices that the phase posts nothing to. Each pass declares them
   * beside the posts of their account, so the relay accepts the posts to
   * the other devices of the account. `encrypt` resolves to `no-transcript`
   * for each of them.
   */
  uncopied?: readonly DeviceSetDevice[];
  /**
   * The recipient account, when a pass with no message and no
   * bundle-missing device is an error, not a completed phase.
   */
  requirePostTo?: string;
  /** Post one message with the declared device IDs of its account. */
  post(message: StoredOutgoingDeviceMessage, declaredDeviceIds: readonly number[]): Promise<T>;
  /**
   * Encrypt the message of the phase again for one device that has a
   * current session. Resolves to undefined when the device has no session.
   * Resolves to `no-transcript` when a sync phase has no transcript: the
   * device then gets no message and is not bundle-missing, and each later
   * pass declares it.
   */
  encrypt(device: DeviceSetDevice): Promise<SyncCopyRebuild>;
  /** Forget a device that leaves the send, or whose registration changed. */
  forget?(device: DeviceSetDevice): Promise<void>;
  /**
   * Take the stored progress entry of a device whose message a repair in
   * this run appended or replaced. It runs after the store write.
   */
  repaired?(device: DeviceSetDevice, entry: StoredDestinationProgress): void;
  /**
   * The evidence of the send call of a recipient phase. With it, an
   * unresolved end of the phase stores the outcome of the send.
   */
  evidence?: SendCallEvidence;
  sessions: SendSessionCallbacks | undefined;
  stopSignal: AbortSignal | undefined;
}

/** The stored form of the terminal record of a declared phase. */
export function storedDeviceSetUnresolved(unresolved: DeviceSetUnresolved): StoredDeviceSetUnresolved {
  return {
    phase: unresolved.phase,
    reason: unresolved.reason,
    restarts: unresolved.restarts,
    ...(unresolved.lastRefusal && {
      lastRefusal: {
        code: unresolved.lastRefusal.code,
        accounts: unresolved.lastRefusal.accounts.map((account) => ({
          userId: account.userId,
          missingDeviceIds: [...account.missingDeviceIds],
          extraDeviceIds: [...account.extraDeviceIds],
          staleDeviceIds: [...account.staleDeviceIds],
        })),
      },
    }),
  };
}

export function declaredDeviceKey(device: DeviceSetDevice): string {
  return `${device.userId}\u0000${String(device.deviceId)}`;
}

/** The own devices that a sync payload send posts to. */
export interface SyncPayloadTarget {
  /** Post only to these own devices. Without it, post to each own device. */
  readonly deviceIds?: readonly number[];
  /**
   * On a relay that compares device sets, read the own list once when this
   * device holds no own device record.
   */
  readonly readOwnListWithoutRecord?: boolean;
  /**
   * The stop signal of the send. No post or wait starts after it aborts,
   * and the send then rejects with SignalProtocolRelayWorkStopped.
   */
  readonly stopSignal?: AbortSignal;
  /**
   * The own devices whose copy the relay accepted, also of a send that
   * fails. Each post that the relay accepts adds its device, with the
   * registration that the copy named. A copy that names no registration
   * adds no device.
   */
  readonly accepted?: GroupKeySyncDevice[];
  /**
   * The own devices whose copy the relay accepted, by device ID only. Each
   * accepted post adds its device, also when the copy names no
   * registration.
   */
  readonly acceptedDeviceIds?: number[];
  /** Runs before each post of a copy, and refuses the post by throwing. */
  readonly checkCopy?: (copy: StoredOutgoingDeviceMessage) => void;
}

/** The byte length of a group master key that a `GroupKeySync` applies. */
export const GROUP_KEY_SYNC_MASTER_KEY_LENGTH = 32;

/** The own devices of accepted sync copies that name a registration. */
export function acceptedSyncDevices(
  copies: ReadonlyArray<StoredOutgoingDeviceMessage | undefined>
): GroupKeySyncDevice[] {
  return copies.flatMap((copy) =>
    copy?.recipientRegistrationId !== undefined
      ? [{ deviceId: copy.recipientDeviceId, registrationId: copy.recipientRegistrationId }]
      : []
  );
}

/**
 * The device IDs of a user record that are not marked removed. A removed
 * record gets no fan-out, so a declared send neither declares it nor counts
 * it as a held device.
 */
export function unremovedDeviceIds(record: UserRecord | null): number[] {
  return Array.from(record?.devices.entries() ?? [])
    .filter(([, device]) => !isRemovedDevice(device))
    .map(([deviceId]) => deviceId);
}

/** A send-first post that waits for the reconcile pass. */
export class DeferredPost extends Error {
  constructor() {
    super('The post waits for the device-list read');
    this.name = 'DeferredPost';
  }
}

/** The posts of a send-first pass, by recipient device. */
export interface DirectIntentPosts {
  readonly accepted: Map<number, SignalProtocolRelayPostAcceptance>;
  readonly refused: Map<number, { error: unknown }>;
}

/** The result of a successful device-list read. */
export interface RecipientDeviceList {
  readonly listed: ReadonlySet<number>;
  readonly established: readonly number[];
}

/**
 * Sort envelopes so PreKeyMessages are processed first
 *
 * PreKeyMessages establish new sessions, so they must be processed before
 * ciphertexts that depend on those sessions. That order keeps SESAME session
 * convergence correct.
 *
 * @param envelopes - Array of encrypted envelopes to sort
 * @returns New sorted array (does not mutate input)
 *
 * @internal Used by DefaultSignalProtocolClient.processIncomingEnvelopes and background sync
 * @see https://signal.org/docs/specifications/sesame/ Section 3.4
 */
export function sortEnvelopesForDecryption<T extends { messageType?: string }>(
  envelopes: T[]
): T[] {
  return [...envelopes].sort((a, b) => {
    // Treat undefined messageType as non-prekey (ciphertext comes after prekey_bundle)
    const aIsPreKey = a.messageType === 'prekey_bundle' ? 0 : 1;
    const bIsPreKey = b.messageType === 'prekey_bundle' ? 0 : 1;
    return aIsPreKey - bIsPreKey;
  });
}

/**
 * Detect actual message type from ciphertext for envelope metadata
 *
 * PreKeyMessages (first messages) should have messageType: 'prekey_bundle'
 * Regular ratchet messages should have messageType: 'ciphertext'
 *
 * @param ciphertext - The encrypted message content (string or Uint8Array)
 * @returns 'prekey_bundle' for PreKeyMessages, 'ciphertext' for regular messages
 */
export function getEnvelopeMessageType(ciphertext: string | Uint8Array): 'prekey_bundle' | 'ciphertext' {
  const text = typeof ciphertext === 'string' ? ciphertext : utf8Decode(ciphertext);

  // Binary protobuf format: base64 decode, check first protobuf tag
  try {
    const bytes = CryptoUtils.base64ToBytes(text as Base64);
    if (bytes.length >= 2) {
      const firstTag = bytes[1];
      // PreKeySignalProtocolMessage: first tag is 0x08 (field 1 uint32) or 0x12 (field 2 bytes)
      if (firstTag === 0x08 || firstTag === 0x12) {
        return 'prekey_bundle';
      }
    }
  } catch {
    // Not valid base64 binary
  }

  return 'ciphertext';
}

/**
 * Give a send error the logical-send identifier of its send, so
 * `isOutgoingMessageError` is true for it.
 */
export function attachClientMessageId(error: unknown, clientMessageId: string): Error {
  const normalized = error instanceof Error ? error : new Error(String(error));
  try {
    Object.defineProperty(normalized, 'clientMessageId', {
      configurable: true,
      enumerable: true,
      value: clientMessageId,
    });
    return normalized;
  } catch {
    const wrapped = new Error(normalized.message);
    wrapped.name = normalized.name;
    Object.defineProperty(wrapped, 'clientMessageId', {
      enumerable: true,
      value: clientMessageId,
    });
    return wrapped;
  }
}

/**
 * Detect if an error is a stale session error from the server
 *
 * The relay returns STALE_DEVICE when a PreKeyMessage uses an outdated
 * registration ID.
 *
 * This SDK validates registration IDs at the relay boundary. Stale-prekey
 * detection remains client-side through authentication failure and retry.
 *
 * @param error - The error to check
 * @returns True if error indicates stale session requiring bundle refresh
 */
export function isStaleSessionError(error: unknown): error is { data: StaleSessionErrorData } {
  if (error && typeof error === 'object' && 'data' in error) {
    const data = (error as { data: unknown }).data;
    if (data && typeof data === 'object' && 'code' in data) {
      const code = (data as { code: string }).code;
      return code === 'STALE_DEVICE';
    }
  }
  return false;
}

export class SealedSenderRecipientRejectedError extends Error {
  constructor() {
    super('Sealed sender recipient was not accepted');
    this.name = 'SealedSenderRecipientRejectedError';
  }
}

export function isConclusiveDeviceRejection(error: unknown): boolean {
  return (
    isStaleSessionError(error) ||
    error instanceof SealedSenderRecipientRejectedError ||
    signalRelayDeviceRefusal(error)?.code === 'STALE_DEVICE'
  );
}

/** True when the relay refused this post because of the device that it names. */
export function isRefusalOfDevice(error: unknown, message: StoredOutgoingDeviceMessage): boolean {
  const refusal = signalRelayDeviceRefusal(error);
  return (
    refusal?.userId === message.recipientUserId && refusal.deviceId === message.recipientDeviceId
  );
}

/**
 * The transport identity of the repair of a refused pre-message or sync copy.
 * The repair payload changed, so it needs an identity that the relay has not
 * seen: `<id>:repair:1` for the first repair, and the next number for each
 * later one.
 */
export function repairMessageId(refusedId: string): string {
  const repair = /^(.*):repair:(\d+)$/u.exec(refusedId);
  return repair ? `${repair[1]!}:repair:${Number(repair[2]) + 1}` : `${refusedId}:repair:1`;
}

/** The encrypted bytes of a resend, without the retry request that it answers. */
export type EncryptedResend = Omit<StoredRetryResend, keyof RetryResendTarget | 'attempt'>;

/**
 * The options of one resend encryption. `senderKeyHandoff` names the own
 * sender key of the raw group that the content carries.
 */
export interface ResendOptions {
  timestamp: number;
  contentHint?: ContentHint;
  senderKeyHandoff?: { groupId: string; senderKeyId: string; generation: number };
  /** The operation epoch of the resend. Without it, the current time. */
  operationEpochMilliseconds?: number;
}


/** The client message ID of one attempt of a stored resend or null message. */
export function retryResendAttemptId(resend: StoredRetryResend): string {
  const id =
    resend.kind === 'resend'
      ? retryResendClientMessageId(resend.retryId)
      : retryNullMessageClientMessageId(resend.retryId);
  return retryAttemptClientMessageId(id, resend.attempt);
}

/**
 * The pointer metadata that a binary send takes from its options. The upload
 * puts each field in the pointer unchanged, and a repeat compares the fields
 * with the stored pointer.
 */
export function attachmentMetadataFromOptions(options?: SendOptions) {
  return {
    contentType: options?.mimeType || 'application/octet-stream',
    blurHash: options?.blurHash,
    thumbnail: options?.thumbnail,
    width: options?.width,
    height: options?.height,
    durationMs: options?.durationMs,
    waveform: options?.waveform,
    fileName: options?.fileName,
    caption: options?.caption,
    isViewOnce: options?.isViewOnce,
    flags: options?.flags,
    clientUuid: options?.clientUuid,
    cdnNumber: options?.cdnNumber,
  };
}

/**
 * Whether a stored pointer has the metadata of the options of a repeat. A
 * field that the options omit must be absent from the pointer, except
 * `clientUuid`: the upload generates one when the options give none.
 */
export function pointerHasAttachmentMetadata(
  pointer: MediaAttachmentPointer,
  metadata: ReturnType<typeof attachmentMetadataFromOptions>
): boolean {
  const fields = pointer as unknown as Record<string, unknown>;
  return Object.entries(metadata).every(
    ([key, value]) =>
      (key === 'clientUuid' && value === undefined) ||
      JSON.stringify(fields[key]) === JSON.stringify(value)
  );
}

/** The pointer of a serialized attachment message. */
export function attachmentPointerOf(message: string): MediaAttachmentPointer {
  const pointer = parseMediaAttachmentMessage(message)?.attachment;
  if (!pointer) throw new Error('The attachment message of the send is not valid');
  return pointer;
}

/**
 * Sealed sender context provider callback
 *
 * Provides the sender certificate and identity key pair needed for sealing.
 * Injected by SignalProtocolClient so the cipher does not need to manage certificate
 * caching or key lookup directly.
 *
 * @returns Sender certificate (base64), sender private key (bytes), and config
 */
export type SealedSenderProvider = SealedSenderProviderContract;

/**
 * Callback for reconciling a recipient's sessions with the relay's device list
 * Allows SignalProtocolClient to inject its session establishment logic. When
 * the send already read the recipient's devices, it passes them, and the
 * callback does not read the list again.
 */
export type SessionEstablisher = (
  recipientUserId: string,
  listedDevices?: readonly GroupMemberDevice[]
) => Promise<{
  /** Device IDs the relay lists as receiving for the recipient */
  activeDevices: number[];
  establishedDevices: number[];
  failedDevices: number[];
  failedDeviceErrors: Array<{ deviceId: number; error: Error }>;
}>;

/**
 * Callback for refreshing a stale session after STALE_DEVICE error
 *
 * Stale-device recovery:
 * 1. Archive the stale session (preserves for delayed message decryption)
 * 2. Fetch fresh prekey bundle from server
 * 3. Establish new session with fresh keys
 *
 * @param recipientUserId - User ID whose session needs refresh
 * @param recipientDeviceId - Device ID that returned stale error
 * @returns True if session was successfully refreshed
 */
export type StaleSessionRefresher = (
  recipientUserId: string,
  recipientDeviceId: number
) => Promise<boolean>;

/**
 * The session callbacks of a send. The client binds them to the hooks of the
 * work that sends, so a resend in relay work calls the app through that work.
 */
export interface SendSessionCallbacks {
  establishSessions: SessionEstablisher;
  refreshStaleSession: StaleSessionRefresher;
  replaceExpiredSession: ExpiredSessionReplacer;
}

/**
 * Callbacks for replacing a session that Sesame refuses for a send because it
 * is unacknowledged and older than the send limit (SESAME §4.2, MAXSEND).
 * The send fetches each bundle that it needs before it starts the first
 * session, so a failed fetch changes no session.
 */
export interface ExpiredSessionReplacer {
  /**
   * Fetch a fresh prekey bundle of the device. Resolves to null when the
   * Relay has none. Writes nothing.
   */
  fetchBundle(recipientUserId: string, recipientDeviceId: number): Promise<PreKeyBundle | null>;
  /**
   * Replace the sessions, all or none. Each replacement names the base key
   * of the refused session. A session that no longer has that base key, or
   * that received a message, is kept. Each new session archives the old
   * session in its record write, so a late reply on the old session still
   * decrypts. A failure before the first write changes no session.
   */
  replaceSessions(
    recipientUserId: string,
    replacements: readonly ExpiredSessionReplacement[]
  ): Promise<void>;
}

/** One refused session and the bundle of its replacement. */
export interface ExpiredSessionReplacement {
  deviceId: number;
  baseKey: string;
  bundle: PreKeyBundle;
}

/**
 * Callback for refreshing group send endorsements before V2 sealed sender send.
 *
 * Called when `shouldRefreshEndorsements()` indicates refresh is needed.
 * The implementation should fetch endorsements from the server and cache them.
 *
 * @param groupId - Group identifier
 * @param memberUserIds - User IDs of all group members to endorse (excluding self)
 * @returns true if endorsements were refreshed, false on failure
 *
 */
export type EndorsementRefresher = (groupId: string, memberUserIds: string[]) => Promise<boolean>;
export type GroupSendBarrierChecker = (groupId: string) => Promise<void>;

/**
 * The receive record that a decrypt commits with its ratchet step, and the
 * admission that runs the decrypt.
 */
export interface ReceiveCommit {
  /** The receive record ID: the delivered fingerprint of the envelope. */
  readonly workId: string;
  /**
   * Build the record seed for the envelope that the decrypt opens. The
   * envelope is the inner envelope of a seal. It never throws.
   */
  readonly seed: (envelope: Envelope, arrivedSealed: boolean) => ReceiveWorkSeed;
  /**
   * Run the decrypt under the receive admission. Null when the queue has no
   * room: then nothing is decrypted.
   *
   * @param groupId - The raw group of a sender-key message, or null
   */
  readonly admit: <T>(groupId: string | null, decrypt: () => Promise<T>) => Promise<{ value: T } | null>;
}

/** The options of one envelope commit. */
export interface EnvelopeCommitOptions {
  /** The trust roots of an unidentified_sender envelope. */
  sealedSender?: import('../config').SealedSenderConfig | undefined;
  /** When it aborts while the commit waits for a lock, the commit throws SignalProtocolRelayWorkStopped. */
  stopSignal?: AbortSignal | undefined;
  /** The receive record to commit. Without it, the decrypt commits no record. */
  work?: ReceiveCommit | undefined;
}

/** The sender of committed content. */
export interface CommittedSender {
  /** The envelope ID, or the sender and the admission time for an envelope with no ID. */
  readonly messageId: string;
  readonly senderUserId: string;
  readonly senderDeviceId: number;
}

/** Content that a decrypt committed, checked, and whose distribution installed. */
export interface CommittedContent extends CommittedSender {
  readonly messageType: DecryptedEnvelope['messageType'];
  readonly serverTimestamp?: number;
  readonly arrivedSealed: boolean;
  readonly plaintext: string;
  readonly inspected: InspectedSignalProtocolContent;
  /** The raw group of the sender key that decrypted the content, or null. */
  readonly transportGroupId: string | null;
  /** The raw group of a distribution that the content carries, or null. */
  readonly distributionGroupId: string | null;
  /** The time of the first durable admission. */
  readonly receivedAt: number;
}

/** The result of one envelope commit. */
export type EnvelopeCommit =
  | {
      readonly kind: 'committed';
      /** The committed receive record. Null with no `work`. */
      readonly record: ReceiveWorkRecord | null;
      /** True when a stored record gave the content, with no ratchet step. */
      readonly reused: boolean;
      readonly content: CommittedContent;
    }
  /** The queue has no room. Nothing is decrypted. */
  | { readonly kind: 'refused' }
  /** The record holds no content any more: the application got it. */
  | { readonly kind: 'settled'; readonly record: ReceiveWorkRecord }
  /**
   * The content failed a check after its commit. The ratchet step is spent,
   * and no distribution installed.
   */
  | ({
      readonly kind: 'denied';
      readonly error: Error;
      readonly record: ReceiveWorkRecord | null;
    } & CommittedSender);

/** The group decision on committed content. */
export type GroupContentDecision =
  | { readonly kind: 'authorized'; readonly groupId: string | null }
  | { readonly kind: 'denied'; readonly error: GroupReceiveRefusedError }
  | {
      readonly kind: 'unavailable';
      readonly error: GroupReceiveUnavailableError;
      /** The raw group whose state must update first. */
      readonly groupId: string;
    };

