import type { SendLogDevice, SignalProtocolLocalStore } from '../../../types';
import { EncryptionError, EncryptionErrorCode } from '../../../types';
import { SealedSenderAuthError } from '../../../types/errors';
import { ContentHint } from '../../../types/messages';
import type { GroupMemberDevice, SignalProtocolRelayServer, SealedSenderAuth } from '../../../remote/signal-relay/types';
import type {
  StoredDestinationProgress,
  StoredGroupSharedMessage,
  StoredOutgoingDeviceMessage,
  StoredOutgoingMessageIntent,
} from '../../../local/store/reliability';
import { deviceSetRefusal, markDeviceSetRefusal } from '../../../remote/signal-relay/device-set';
import type {
  DeviceSetAccountRepair,
  DeviceSetDevice,
  DeviceSetReconciliationError,
  DeviceSetUnresolved,
  SignalProtocolRelayProtocolRoute,
  DeclaredPostReceipt,
  DeclaredSyncOutcome,
} from '../../send/device-set-reconciliation';
import { isStaleDeviceRefusal } from '../../signal-relay-wire/signal-relay-device-refusal';
import { sealedBodyNeedsReseal } from '../../cipher/sealed-sender';
import { estimateServerTimestamp } from '../../../internal/server-clock';
import type { SendOptions } from '../../contracts/types';
import type { SignalProtocolRelayPostAcceptance } from '../../signal-relay-wire/signal-relay-acceptance';
import type { SendDevice, SendDestination } from '../../send/send-deadline';

/** The relay phases of a group send, in their order. */
export type GroupSendPhase = 'pre-message' | 'device' | 'sync';


/** The transport of one sender-key pre-message for one dispatch. */
export interface PreMessageTransport {
  /** The pre-message as the intent stores it. */
  message: StoredOutgoingDeviceMessage;
  /** The sealed-sender authorization of the post. Absent for an identified post. */
  auth?: SealedSenderAuth;
}


/**
 * The pre-message of one post, and whether the Relay accepted it, the send
 * dropped it, or the send dropped it because the device list no longer shows
 * the device. `held`: the Relay holds other bytes under the repair ID of this
 * pre-message. The send records no handoff row.
 */
export interface PreMessagePostResult {
  message: StoredOutgoingDeviceMessage;
  outcome: 'accepted' | 'held' | 'dropped' | 'removed';
  /**
   * True when a repair in the post refreshed the session of the device. The
   * stored device message of the send then names the earlier registration.
   */
  refreshed?: boolean;
}


/**
 * The work of a group send on a relay that compares device sets (§5.5 of the
 * device-set contract). The cipher gives it only for such a relay.
 */
export interface GroupDeviceSetContext {
  /**
   * Repair the refused devices of one account in the repair turn of the
   * account. `postedRegistration` gives the registration that the refused
   * post named for a device. `unposted` is true when the pass refused the
   * account here, because each of its stored devices lacked a bundle. Then a
   * device that still has no bundle leaves the send, and each other device
   * that the account record still holds is ready when it has a session or a
   * bundle. An account left with no device record gets one list read. Resolves to
   * the devices that leave the send, the refreshed or added devices that
   * have a current session, and the devices that got no session.
   */
  repairDevices(
    repair: DeviceSetAccountRepair,
    postedRegistration: (device: DeviceSetDevice) => number | undefined,
    unposted: boolean
  ): Promise<{
    removed: DeviceSetDevice[];
    ready: DeviceSetDevice[];
    bundleMissing: DeviceSetDevice[];
  }>;
  /** Read the own device list, for a receipt that sets `needsSync` when no own device has a record. */
  readOwnDevices(): Promise<GroupMemberDevice[]>;
  /**
   * Run the declared sync phase of a completed intent. A failure or an
   * unresolved end is logged and leaves the phase pending. The outcome keeps
   * the receipt of each accepted sync post, also when the phase fails. A
   * device whose rebuild answers `no-transcript` gets no copy and is not
   * bundle-missing: its stored copy leaves the intent, and each later post
   * declares the device.
   */
  runSyncPhase(
    intent: StoredOutgoingMessageIntent,
    rebuild: (device: DeviceSetDevice) => Promise<SyncCopyRebuild>
  ): Promise<DeclaredSyncOutcome>;
  /**
   * Record the terminal state of the recipient phase, with the outcome of
   * the send. Resolves to the stored outcome.
   */
  unresolve(
    clientMessageId: string,
    unresolved: DeviceSetUnresolved
  ): Promise<DeviceSetReconciliationError['outcome']>;
  /** Wait before the next pass. Rejects when the send stops. */
  wait(milliseconds: number): Promise<void>;
  /** Log a failed post of a pass that does not decide the phase. */
  logFailure(device: DeviceSetDevice, error: unknown): void;
  /** Log a failure that does not fail the send. */
  warn(message: string, error: unknown): void;
  /**
   * Mark a result whose relay accepted a declared post without the
   * `deviceSetChecked` mark. The result does not change otherwise.
   */
  markUnchecked<T extends object>(
    result: T,
    receipts: readonly DeclaredPostReceipt[],
    clientMessageId: string
  ): T;
}


/**
 * The answer of the rebuild of a sync copy for one own device: the new copy,
 * undefined when the device gets no copy, or `no-transcript` when the send
 * has no transcript. A send has no transcript when it has no logged content
 * and the client has no master key of its managed group.
 */
export type SyncCopyRebuild = StoredOutgoingDeviceMessage | undefined | 'no-transcript';


/**
 * The work of one group send.
 *
 * The phases of a send run in order, with a barrier between phases: the
 * pre-messages and their handoff rows, then the group message and its device
 * posts, then the sync copies. Inside a phase, the items run at the
 * same time. Each relay request takes a slot of the client's relay request
 * bound, and a phase holds no slot.
 */
export interface GroupOutboxContext {
  storage: SignalProtocolLocalStore;
  signalProtocolRelay?: SignalProtocolRelayServer;
  senderUserId: string;
  senderDeviceId: number;
  deliveryMode: 'preferred' | 'required' | 'disabled';
  /**
   * Bind the evidence of this `send()` call to the stored intent, before any
   * post. Each request of the call then meets the posting deadline of the
   * intent, and each answer is stored in its progress.
   */
  bindEvidence(intent: StoredOutgoingMessageIntent): void;
  /**
   * Give the evidence of the call the stored entry of a device that a repair
   * in this call returned, so a later RETRY_CONFLICT of the repost reads its
   * repair mark.
   */
  refreshEntry(device: SendDevice, entry: StoredDestinationProgress): void;
  /** Log a failure that does not fail the send. */
  warn(message: string, data: Readonly<Record<string, unknown>>): void;
  /**
   * Decide the recipient phase of a send that failed. At or after the
   * posting deadline with an open destination, or when every open
   * destination got OPERATION_EXPIRED, the send ends: the outbox stores its
   * outcome, and the error is the class of the end. Before that, the error
   * is thrown with the deadline, and the intent stays open.
   */
  endRecipientPhase(intent: StoredOutgoingMessageIntent, error: unknown): Promise<never>;
  /**
   * Prepare the sender-key payload and a distribution pre-message for each
   * member device that needs the current key. The preparation gets the
   * member devices from readMembers, so the send reads each member's device
   * list once.
   */
  preparePayload(
    groupId: string,
    plaintextBytes: Uint8Array,
    options: SendOptions & { clientMessageId: string; timestamp: number },
    readMembers: () => Promise<GroupMemberDevice[]>
  ): Promise<{
    ciphertext: string;
    preMessages: StoredOutgoingDeviceMessage[];
    senderKeyDistributionId?: string;
  }>;
  /**
   * Record the handoff row of a pre-message that the Relay accepted. It runs
   * after the acceptance and before the intent confirms the pre-message.
   */
  recordSenderKeyHandoff(groupId: string, message: StoredOutgoingDeviceMessage): Promise<void>;
  /**
   * The content of a new send as the group gets it: with the group context
   * of a managed group in it, or unchanged. The payload, the sent-sync
   * transcript, and the send log entry all carry the result.
   */
  prepareContent(groupId: string, plaintextBytes: Uint8Array): Promise<Uint8Array>;
  resolveMemberDevices(
    groupId: string,
    options: SendOptions & { clientMessageId: string }
  ): Promise<GroupMemberDevice[]>;
  /** Seal the group message for every member with a known identity. The seal carries the hint. */
  prepareSharedMessage(
    groupId: string,
    members: GroupMemberDevice[],
    ciphertext: string,
    contentHint: ContentHint | undefined
  ): Promise<StoredOutgoingMessageIntent['groupSharedMessage']>;
  /** Prepare the group message for one device. A sealed copy carries the hint. */
  prepareDeviceMessage(
    member: GroupMemberDevice,
    groupId: string,
    ciphertext: string,
    timestamp: number,
    contentHint: ContentHint | undefined
  ): Promise<StoredOutgoingDeviceMessage>;
  /**
   * Read the device list of the sender's own account. Each listed own device
   * other than the sending device gets a session first, and each own device
   * record that the list does not show is removed. Resolves to the listed own
   * devices other than the sending device.
   */
  resolveOwnDevices(): Promise<GroupMemberDevice[]>;
  /** Prepare a sent-sync transcript of the content for each device in `ownDevices`. */
  prepareSyncMessages(
    groupId: string,
    plaintextBytes: Uint8Array,
    timestamp: number,
    clientMessageId: string,
    ownDevices: readonly GroupMemberDevice[]
  ): Promise<StoredOutgoingDeviceMessage[]>;
  resolveGroupAuthorization(
    groupId: string,
    recipientUserIds: string[]
  ): Promise<Extract<SealedSenderAuth, { type: 'groupSendToken' }> | null>;
  /**
   * Clear the group's cached endorsements, refresh them once under the lock
   * of the group's endorsements, and resolve the authorization again. A
   * shared post calls it after the Relay refused its group credential.
   * Resolves to null when no new authorization resolves.
   */
  renewGroupAuthorization(
    groupId: string,
    recipientUserIds: string[]
  ): Promise<Extract<SealedSenderAuth, { type: 'groupSendToken' }> | null>;
  /**
   * Seal a stored shared body again from the stored group ciphertext, with
   * the current sender certificate. The new body names the same accounts,
   * devices, and registrations. Resolves to undefined when the client
   * cannot seal it again.
   */
  resealSharedMessage(
    intent: StoredOutgoingMessageIntent,
    body: StoredGroupSharedMessage
  ): Promise<string | undefined>;
  reportIdentifiedFallback(recipientUserId: string): Promise<void>;
  /**
   * Refresh the group's endorsements for the recipients of a dispatch before
   * its pre-messages resolve their transports. A membership change clears
   * the endorsements, and a pre-message to a member with no access key needs
   * one to stay sealed.
   */
  refreshPreMessageEndorsements(groupId: string, recipientUserIds: string[]): Promise<void>;
  /**
   * Resolve the transport of one stored pre-message before any post of the
   * dispatch. A pre-message with no sealed transport is sealed from its
   * stored ciphertext, with no new ratchet effect. When `required` is true
   * and the pre-message cannot be sealed, it throws SEALED_SENDER_REQUIRED.
   */
  authorizePreMessage(
    groupId: string,
    message: StoredOutgoingDeviceMessage,
    required: boolean
  ): Promise<PreMessageTransport>;
  /**
   * Post one pre-message. A rejected access key falls back to the group
   * endorsement. A preferred sealed post goes identified only after each
   * sealed authorization is rejected. A conclusive refusal of the device
   * refreshes its session once, and the repair replaces the stored
   * pre-message before it posts. A NOT_FOUND refusal of a device that the
   * device list no longer shows removes the device from the send, and the
   * result names no refresh. Resolves to the pre-message that the relay
   * accepted or that the send dropped, with the outcome.
   */
  postPreMessage(
    intent: StoredOutgoingMessageIntent,
    transport: PreMessageTransport,
    required: boolean
  ): Promise<PreMessagePostResult>;
  /**
   * The sender-key pre-messages that give the key of the send to the listed
   * devices of other members that have no handoff row. `listed` holds only
   * the devices that can get a pre-message. Three outbox steps call this
   * method. The device additions of a post and the device-list change of a
   * replay pass the complete list of each member that they name. The
   * shared-body leave passes only the leaving devices. The stale-device
   * repair does not call this method: it calls the cipher preparer directly
   * with only the refused device. Each device of such a subset has a
   * session, so the preparation reads no device list. Only the listed
   * devices count for the failure rule. The attempt fails for a member when
   * each listed device of the member that needs the key fails, and no other
   * listed device of the member has the key. A listed device has the key
   * when it has a handoff row, or when a pending pre-message of the send
   * targets it. A failed repair fails by the same rule.
   */
  prepareSenderKeyHandoffs(
    intent: StoredOutgoingMessageIntent,
    listed: readonly GroupMemberDevice[]
  ): Promise<StoredOutgoingDeviceMessage[]>;
  /** The registration of the current session of a device, or undefined with no session. */
  remoteRegistrationId(device: GroupMemberDevice): Promise<number | undefined>;
  /** True when the relay refused a one-device post because of its device. */
  isConclusiveDeviceRejection(error: unknown): boolean;
  /**
   * Repair the device of a refused group device post. Resolves to the
   * pre-messages that give the device the key of the send, and to a new
   * device message with the registration of the current session.
   */
  repairStaleDevice(
    intent: StoredOutgoingMessageIntent,
    message: StoredOutgoingDeviceMessage
  ): Promise<{
    preMessages: StoredOutgoingDeviceMessage[];
    deviceMessage: StoredOutgoingDeviceMessage;
  }>;
  /**
   * Post one sync copy to an own device. When the relay refuses the device as
   * stale, the session of the device is refreshed once, `rebuild` encrypts
   * the transcript again for the device, the new copy replaces the refused
   * copy in the intent, and the new copy is posted under a repair ID. When
   * the relay refuses the new copy as stale too, the session is archived,
   * the copy leaves the intent, and the post resolves, so the send completes
   * without it. When the rebuild answers `no-transcript`, the copy leaves
   * the intent, the refreshed session stays, and the post resolves. When the
   * refresh fails or the rebuild gives no copy, the post throws, and the copy
   * and the refreshed session stay. Resolves to true when the posting
   * deadline stopped the copy: it then stays pending.
   */
  postSyncMessage(
    intent: StoredOutgoingMessageIntent,
    message: StoredOutgoingDeviceMessage,
    rebuild: (deviceId: number) => Promise<SyncCopyRebuild>
  ): Promise<boolean>;
  /**
   * Post one sealed device message. With `declaredDeviceIds`, the post
   * declares the devices of its account.
   */
  sendPreparedSealedDevice(
    intent: StoredOutgoingMessageIntent,
    message: StoredOutgoingDeviceMessage,
    auth: SealedSenderAuth,
    declaredDeviceIds?: readonly number[]
  ): Promise<SignalProtocolRelayPostAcceptance>;
  /**
   * Run local work for each item at the same time. It rejects after every
   * item settles, with the error of the first failed item in input order. A
   * stop does not end it.
   */
  prepareEach<T, R>(items: readonly T[], task: (item: T) => Promise<R>): Promise<R[]>;
  /**
   * Run one relay phase: a task for each device message at the same time.
   * Every device is attempted. It rejects after every device settles, with
   * the error of the first failed device in input order.
   */
  sendPhase<R>(
    messages: readonly StoredOutgoingDeviceMessage[],
    task: (message: StoredOutgoingDeviceMessage) => Promise<R>,
    phase: GroupSendPhase
  ): Promise<R[]>;
  /**
   * Send one relay request of a post under a slot of the bound. With one
   * destination, the evidence of the call records the requests and the
   * answer of the device. With a list, the post is a shared body, and its one
   * answer is recorded on each destination of the list.
   */
  postToSignalProtocolRelay<T>(send: () => Promise<T>, sealed: boolean): Promise<T>;
  postToSignalProtocolRelay<T extends SignalProtocolRelayPostAcceptance>(
    send: () => Promise<T>,
    sealed: boolean,
    destination: SendDestination
  ): Promise<SignalProtocolRelayPostAcceptance>;
  postToSignalProtocolRelay<T extends SignalProtocolRelayPostAcceptance & { uuids404: string[] }>(
    send: () => Promise<T>,
    sealed: boolean,
    destinations: readonly SendDestination[]
  ): Promise<T>;
  /**
   * The declared work of the send. Present only for a relay that compares
   * device sets. Without it, the send keeps the per-send device list reads.
   */
  deviceSets?: GroupDeviceSetContext;
}


/**
 * The declaration of one device post of a declared group send. The post
 * declares `deviceIds` for its account, and `routes` records the route of
 * each declared acceptance.
 */
export interface DevicePostDeclaration {
  deviceIds: readonly number[];
  routes: Map<SignalProtocolRelayPostAcceptance, SignalProtocolRelayProtocolRoute>;
}


/**
 * Post one stored device message. With a declaration, an identified post
 * and an access-key sealed post declare the devices of the account. A
 * group-token sealed post stays undeclared: the Relay takes a declaration on
 * the group route only when each declared device has a destination in the
 * post, and the post has one destination.
 */
export function sealedSenderRequiredError(message: string, details: Record<string, unknown>): EncryptionError {
  return new EncryptionError(message, EncryptionErrorCode.SEALED_SENDER_REQUIRED, details);
}


/**
 * The destinations of a shared body: each device that the body names, under
 * the client message ID of the send, which the shared post sends.
 */
export function sharedBodyDestinations(
  clientMessageId: string,
  devices: ReadonlyMap<string, number>
): SendDestination[] {
  return [...devices.keys()].map((key) => {
    const [userId, deviceId] = key.split('\u0000') as [string, string];
    return { device: { userId, deviceId: Number(deviceId) }, postMessageId: clientMessageId };
  });
}


/** The device of a stored device message. */
export function messageDevice(message: StoredOutgoingDeviceMessage): DeviceSetDevice {
  return { userId: message.recipientUserId, deviceId: message.recipientDeviceId };
}


/** True when a send must not post a pre-message or a body that names the sender. */
export function requiresSealedSender(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent
): boolean {
  return (
    context.deliveryMode === 'required' ||
    intent.transportMode === 'sealed_sender_required' ||
    (intent.preMessages ?? []).some((message) => message.sealedSenderDeliveryMode === 'required')
  );
}


/**
 * Post the shared body of a group send under one client message ID.
 *
 * The receiver checks the sender certificate against the time at which the
 * Relay stores the post. So a stored body whose certificate expires within
 * `SEALED_SENDER_RESEAL_SKEW_MS` of the estimated Relay time, or whose
 * record names no expiration, is sealed again from the stored group
 * ciphertext first. The new body keeps the message ID, the accounts, and
 * the devices. The client does not store it, so each replay that needs a
 * new seal makes one.
 *
 * The Relay stores nothing when it refuses the group credential. So after
 * the first refusal, the post renews the group's endorsements once and
 * posts the same body once more with the new credential. A second refusal,
 * or no new credential, goes to the caller.
 */
export async function postSharedBody<T>(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent,
  body: StoredGroupSharedMessage,
  auth: Extract<SealedSenderAuth, { type: 'groupSendToken' }>,
  post: (
    sentMessageBase64: string,
    auth: Extract<SealedSenderAuth, { type: 'groupSendToken' }>
  ) => Promise<T>
): Promise<T> {
  let sentMessageBase64 = body.sentMessageBase64;
  if (sealedBodyNeedsReseal(body.sealedSenderCertificateExpiresAt, estimateServerTimestamp())) {
    sentMessageBase64 = (await context.resealSharedMessage(intent, body)) ?? sentMessageBase64;
  }
  try {
    return await post(sentMessageBase64, auth);
  } catch (error) {
    if (!(error instanceof SealedSenderAuthError)) throw error;
    const renewed = await context.renewGroupAuthorization(body.groupId, body.recipientUserIds);
    if (!renewed) throw error;
    return post(sentMessageBase64, renewed);
  }
}


/**
 * Seal the shared body of a declared group send again, for the device
 * messages that the intent holds after a repair (RQ3 of the device-set
 * contract). The group ciphertext does not change, so a device post that
 * the Relay accepted in the same pass replays byte for byte. Only the
 * accounts of the refused body take part, and each account is wholly in the
 * new body or wholly out of it. Resolves to null when no account remains in
 * a body.
 */
export async function resealSharedBody(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent,
  deviceMessages: readonly StoredOutgoingDeviceMessage[]
): Promise<StoredGroupSharedMessage | null> {
  const body = intent.groupSharedMessage!;
  const accounts = new Set(body.recipientUserIds);
  const members = deviceMessages
    .filter((message) => accounts.has(message.recipientUserId))
    .map(messageDevice);
  const resealed = await context.prepareSharedMessage(
    intent.recipientId,
    members,
    intent.groupCiphertext!,
    intent.contentHint
  );
  return resealed ?? null;
}


/**
 * Mark a refusal of an undeclared device post as a stale refusal of its
 * device, so the reconciliation repairs the device with the others of the
 * pass. Any other error is returned unchanged.
 */
export function asDeviceSetFailure(error: unknown, device: DeviceSetDevice): unknown {
  if (deviceSetRefusal(error) || !isStaleDeviceRefusal(error) || !(error instanceof Error)) {
    return error;
  }
  return markDeviceSetRefusal(error, {
    kind: 'stale',
    accounts: [{ userId: device.userId, staleDeviceIds: [device.deviceId] }],
  });
}


/** The sent transcript of one group send. See {@link sentTranscript}. */
export type SentTranscript = () => Promise<Uint8Array | undefined>;


/**
 * The one transcript read of a group send. Each site of the send that
 * builds a sync copy reads it, so the send builds its transcript at most
 * once, and a send with no transcript logs its warning once. A failed read
 * is not kept, so the next site reads again.
 */
export function sentTranscript(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent,
  plaintextBytes: Uint8Array
): SentTranscript {
  let read: Promise<Uint8Array | undefined> | undefined;
  return () =>
    (read ??= transcriptContent(context, intent, plaintextBytes).catch((error: unknown) => {
      read = undefined;
      throw error;
    }));
}


/**
 * The content of a sent transcript of a stored group send. A logged send
 * gives its logged content, so the transcript is equal to the content that
 * the other devices got. With no logged content, the transcript carries the
 * content as the group gets it now. Undefined when the send has no logged
 * content and the client no longer has the master key of its managed
 * group: the send skips the transcript, keeps its posts, and logs a warning
 * with the code GROUP_MASTER_KEY_MISSING.
 */
export async function transcriptContent(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent,
  plaintextBytes: Uint8Array
): Promise<Uint8Array | undefined> {
  const logged = await loggedContent(context, intent);
  if (logged) return logged;
  try {
    return await context.prepareContent(intent.recipientId, plaintextBytes);
  } catch (error) {
    if (
      error instanceof EncryptionError &&
      error.code === EncryptionErrorCode.GROUP_MASTER_KEY_MISSING
    ) {
      context.warn('A send skipped its sent transcript: no group master key is stored', {
        code: EncryptionErrorCode.GROUP_MASTER_KEY_MISSING,
        clientMessageId: intent.clientMessageId,
      });
      return undefined;
    }
    throw error;
  }
}


/** The logged content of a send, or undefined when the send is not logged or no row remains. */
export async function loggedContent(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent
): Promise<Uint8Array | undefined> {
  if (!isLoggedSend(intent)) return undefined;
  const [row] = await context.storage.getSendLogRecipients(intent.clientMessageId);
  if (!row) return undefined;
  const entry = await context.storage.getSendLogEntry(intent.clientMessageId, row);
  return entry?.payload.plaintext;
}


/** True when the send logs its content for a resend. Only a `Resendable` send is logged. */
export function isLoggedSend(intent: StoredOutgoingMessageIntent): boolean {
  return intent.contentHint === ContentHint.Resendable;
}


/** The devices of stored device messages, as send log recipients. */
export function sendLogDevices(messages: readonly StoredOutgoingDeviceMessage[]): SendLogDevice[] {
  return messages.map((message) => ({
    userId: message.recipientUserId,
    deviceId: message.recipientDeviceId,
  }));
}


/** Every device that a group intent sends the content to: the members, then the sync devices. */
export function intentSendLogDevices(intent: StoredOutgoingMessageIntent): SendLogDevice[] {
  return sendLogDevices([...intent.deviceMessages, ...intent.syncMessages]);
}


/**
 * Write the send log entry of a resendable send. The entry is written before
 * the intent and before any post, so a device that gets the message always
 * has a row. A failed write throws, and the send posts nothing. The entry is
 * written once: a stored intent proves it was written, so a replay never
 * writes it again. A row that an E2EE receipt, `forgetSentContent`, or the
 * retention sweep deleted stays deleted.
 */
export async function storeSendLog(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent,
  plaintextBytes: Uint8Array
): Promise<void> {
  const recipients = intentSendLogDevices(intent);
  if (!isLoggedSend(intent) || recipients.length === 0) return;
  await context.storage.storeSendLogEntry(
    {
      clientMessageId: intent.clientMessageId,
      groupId: intent.recipientId,
      clientTimestamp: intent.clientTimestamp,
      contentHint: ContentHint.Resendable,
      plaintext: plaintextBytes,
    },
    recipients
  );
}


/** Mark the send log entry of a finished resendable send complete. */
export async function completeSendLog(
  context: GroupOutboxContext,
  intent: StoredOutgoingMessageIntent
): Promise<void> {
  if (isLoggedSend(intent)) await context.storage.markSendLogComplete(intent.clientMessageId);
}
