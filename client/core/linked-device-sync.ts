/**
 * DefaultSignalProtocolClient collaborator: linked-device-sync.
 *
 * Extracted from client/client.ts.
 */

import type { ClientCoreHost } from './client-host';
import type {
  Envelope,
} from '../../remote/signal-relay/types';
import type { SendLogDevice } from '../../types';

import {
  EncryptionError,
  EncryptionErrorCode,
} from '../../types';
import {
  ContentHint,
} from '../../types/messages';
import {
  generateUuidV4,
} from '../../internal/crypto';
import {
  callHook,
} from '../contracts/event-hooks';
import {
  signalRelayProtocolErrorOf,
} from '../send/device-set-reconciliation';
import {
  type BlockedRecipientsSyncInput,
  type MediaAttachmentDeleteSyncInput,
  type GroupContentContext,
  type ReadSyncEntryInput,
  type RecipientUsernameSyncInput,
  type ViewOnceOpenSyncInput,
} from '../contracts/content-adapter';
import { isGroupId } from '../../internal/groups';



import {
  profileKeyExchange,
} from '../contracts/profile-key-exchange';
import { attachClientMessageId, sortEnvelopesForDecryption } from '../cipher/service-cipher';

import type {
  DataMessageInput,
} from '../contracts/types';
import type {
  AttachmentTransferOptions,
  SignalProtocolClientContext,
  SendOptions,
  SendResult,
  IncomingEnvelope,
  PendingReceive,
  ProcessEnvelopeOptions,
  ReceiveOutcome,
} from '../contracts/types';
import * as CallerReceiveOps from '../receive/caller-receive';
import {
  getOutgoingMessageIntent,
  type OutgoingIntentEndReport,
  type StoredOutgoingDeviceMessage,
} from '../../local/store/reliability';
import {
  manualResendOutcomeEvent,
  SEND_END_REPORT,
  sendOutcomeEvent,
  type ManualResendEndReport,
  type SendEndReportMark,
} from '../send/send-deadline';
import {
  intentContent,
} from '../send/send-intent-driver';
import {
  checkNewSendTimestamp,
  releaseNewSendTimestampWithLock,
  type ReservedSendTimestamp,
  reserveNewSendTimestamp,
  SEND_TIMESTAMP_ORIGIN,
  type SendTimestampOrigin,
  type SendTimestampOriginKind,
} from '../send/send-timestamp';
import {
  deliveredEnvelopeFingerprint,
} from '../../local/store/received-content';
import * as SignalProtocolRelaySubscriptionOps from '../receive/signal-relay-subscription';
import {
  SignalProtocolRelayWorkStopped,
} from '../signal-relay-wire/signal-relay-work';
import type {
  FirstSyncInput,
} from './first-sync-bundle';
import {
  deleteMediaAttachment,
  resolveMediaAttachment,
} from '../../attachments/lifecycle';
import { type MediaAttachmentPointer } from '../../attachments/types';

function isDataMessage(
  content: DataMessageInput | string | Uint8Array
): content is DataMessageInput {
  return (
    typeof content === 'object' &&
    content !== null &&
    !(content instanceof Uint8Array) &&
    !ArrayBuffer.isView(content)
  );
}

// ============================================================================
// PRIMARY PUBLIC API
// ============================================================================

/**
 * Send encrypted content to a user or group
 *
 * This is the ONE way to send content. Handles:
 * - DataMessageInput: Structured proto content (serialized to protobuf)
 * - String content: Text or structured data (encoded to UTF-8 bytes)
 * - Uint8Array: Pre-serialized binary content (passed through)
 * - User recipients: Encrypts for all user's devices via SESAME
 * - Group recipients: Uses Sender Keys for O(1) encryption
 *
 * The client normalizes all inputs to Uint8Array before they reach the cipher layer.
 *
 * A direct or group send has a posting deadline: the earlier of 24 hours
 * after the SDK first stores the send and 24 hours after its timestamp. A
 * replay with the same `clientMessageId` or a restart never moves it. At or
 * after the deadline, the SDK starts no relay request for the send. A
 * request that started before it still counts when its answer arrives
 * later. When the deadline ends with a device of unknown acceptance, the
 * send throws `SendAcceptanceUnknownError`. Otherwise the send ends failed:
 * when the call raised a refusal (a thrown refusal or a refusal in the
 * receipt of a shared body), it throws the first such refusal. Otherwise it
 * throws an `Error` with the stored code of the first refused device that
 * has one, in the order of the destinations. Otherwise it throws
 * `SendNeverAcceptedBySignalProtocolRelayError` with code `SEND_NEVER_ACCEPTED`. A send
 * error before the deadline gives `deadlineAt`, and `retryable` is true
 * when a replay can still post the send.
 *
 * A backdated `timestamp` shortens the deadline. A send with a timestamp
 * 23 hours old has at most 1 hour to post. A send with a timestamp 24 hours
 * old posts nothing and throws `SendNeverAcceptedBySignalProtocolRelayError`.
 *
 * @param recipientId - User ID or group ID (groups use the package group ID prefix)
 * @param content - DataMessageInput, string, or Uint8Array to encrypt and send
 * @param options - Optional send options (isBinary for blob encryption, etc.)
 * @returns SendResult with messageId, timestamp, and device count
 *
 * @example
 * ```typescript
 * import { createGroupId } from '@open-e2ee/signal-protocol-sdk/groups';
 *
 * // Send text message
 * await signal.send('bob', 'Hello!');
 *
 * // Send structured data
 * await signal.send('bob', { body: 'Hello!', timestamp: Date.now() });
 *
 * // Send binary attachment (two-layer encryption)
 * await signal.send('bob', photoBytes, { isBinary: true, mimeType: 'image/jpeg' });
 *
 * // Send to group (use createGroupId helper)
 * await signal.send(createGroupId('abc123'), 'Hello everyone!');
 * ```
 */
export async function send(
host: ClientCoreHost,
recipientId: string,
  content: DataMessageInput | string | Uint8Array,
  options?: SendOptions
): Promise<SendResult> {
  return sendWithContext(host, recipientId, content, options, host.ctx, undefined);
}

/**
 * Send with session callbacks whose hooks run through the given context.
 * The stop signal of relay work ends a wait for the recipient's lock.
 *
 * The send driver gives a driven `report`: the end write of the send then
 * marks the intent, and the driver reports the end. For an application
 * call, the end write or the completion write of this call records the end
 * in memory, and `onSendOutcome` runs once before the call returns or
 * throws.
 */
export async function sendWithContext(
host: ClientCoreHost,
recipientId: string,
  content: DataMessageInput | string | Uint8Array,
  options: SendOptions | undefined,
  context: SignalProtocolClientContext,
  stopSignal: AbortSignal | undefined,
  report: OutgoingIntentEndReport = { driven: false }
): Promise<SendResult> {
  // Every send error carries the logical-send identifier, also an error
  // before the encryption, such as a failed content serialization.
  const clientMessageId = options?.clientMessageId ?? (await generateUuidV4());
  try {
    return await sendIdentified(host, 
      recipientId,
      content,
      options,
      context,
      stopSignal,
      clientMessageId,
      report
    );
  } catch (error) {
    throw attachClientMessageId(error, clientMessageId);
  } finally {
    // An internal send, such as a sender key distribution, is never reported.
    if (!report.driven && !report.internal && report.ended && !report.ended.internal) {
      await callHook(context.hooks, 'onSendOutcome', sendOutcomeEvent(report.ended));
    }
  }
}

/** Send under a logical-send identifier that the caller already chose. */
async function sendIdentified(
host: ClientCoreHost,
recipientId: string,
  content: DataMessageInput | string | Uint8Array,
  options: SendOptions | undefined,
  context: SignalProtocolClientContext,
  stopSignal: AbortSignal | undefined,
  clientMessageId: string,
  report: OutgoingIntentEndReport
): Promise<SendResult> {
  // Normalize all inputs to Uint8Array before calling cipher.encrypt()
  let plaintextBytes: Uint8Array;
  let clientTimestamp: number | undefined;
  // A new send checks an application-supplied timestamp once, here, before
  // the profile key work, the sweep, the intent write and any post. A send
  // that repeats a stored intent keeps the stored timestamp, which can be
  // outside the window, so a refused value passes only when a stored intent
  // for this identifier holds the same timestamp. The mark stops the inner
  // checks of this send. A new DataMessage send also reserves its timestamp
  // here, because the serialized message holds it. A new send with an
  // application timestamp reserves it here too, before the profile key
  // offer, so the profile key update cannot take that value. The inner
  // reservation of the send then finds the entry with its own ID.
  const applicationTimestamp = isDataMessage(content)
    ? (content.timestamp as number | undefined)
    : options?.timestamp;
  // A 1:1 send to a contact carries this account's profile key when an
  // exchange is bound. A replay of the send driver sends the stored
  // content, so it does no profile key work.
  const profileKeys =
    report.driven || isGroupId(recipientId) || recipientId === host.userId
      ? undefined
      : profileKeyExchange(host.client);
  let profileKey: string | undefined;
  let timestampOrigin: SendTimestampOriginKind | undefined;
  let reservation: ReservedSendTimestamp | undefined;
  let result: SendResult;
  // A receipt for this send waits until the send resolves. The hold starts
  // before the stored-intent read, so a receipt for a replay of a sent
  // message also waits.
  host.deliveries.beginSend(clientMessageId);
  try {
    // A send that names its identifier can repeat a stored intent. A
    // DataMessage replay then takes the stored timestamp, so it serializes
    // the same plaintext. The read is outside the intent lock: the locked
    // send reads the intent again and compares the plaintext digest.
    const stored =
      options?.clientMessageId !== undefined
        ? await getOutgoingMessageIntent(host._storage, clientMessageId)
        : null;
    if (applicationTimestamp == null) {
      if (isDataMessage(content)) timestampOrigin = stored ? 'checked' : 'sdk-clock';
    } else {
      try {
        checkNewSendTimestamp({ timestamp: applicationTimestamp });
        timestampOrigin = 'checked';
      } catch (error) {
        if (stored?.clientTimestamp !== applicationTimestamp) throw error;
      }
    }
    if (!stored && (isDataMessage(content) || applicationTimestamp != null)) {
      reservation = await reserveNewSendTimestamp(host._storage, {
        clientMessageId,
        timestamp: applicationTimestamp,
        [SEND_TIMESTAMP_ORIGIN]: timestampOrigin,
      });
      timestampOrigin = 'checked';
    }

    if (isDataMessage(content)) {
      // DataMessage path: build Content, set timestamp, serialize to protobuf (application send-pipeline ordering)
      const timestamp =
        reservation?.timestamp ??
        (content.timestamp as number | undefined) ??
        stored?.clientTimestamp ??
        Date.now();
      clientTimestamp = timestamp;
      profileKey = await profileKeys?.outgoing();
      const dm: DataMessageInput = { ...content, timestamp, ...(profileKey && { profileKey }) };
      plaintextBytes = host.contentAdapter.serializeDataMessage(dm);
    } else if (typeof content === 'string') {
      await profileKeys?.offer(recipientId);
      plaintextBytes = new TextEncoder().encode(content);
    } else {
      await profileKeys?.offer(recipientId);
      plaintextBytes = content; // already Uint8Array
    }

    // A replay of the send driver gives the stored content hint.
    const contentHint =
      isGroupId(recipientId) && !report.driven
        ? host.groupContentHint(options?.contentHint, clientTimestamp !== undefined)
        : options?.contentHint;
    if (isGroupId(recipientId) && !report.driven && contentHint === ContentHint.Resendable) {
      await host.sweepResendableContentDaily();
    }
    // The public options type of the cipher has no marks, so the marked
    // options go in as a value of that type.
    const sendOptions: SendOptions & SendTimestampOrigin & SendEndReportMark = {
      ...options,
      clientMessageId,
      ...(clientTimestamp !== undefined && { timestamp: clientTimestamp }),
      [SEND_TIMESTAMP_ORIGIN]: timestampOrigin,
      [SEND_END_REPORT]: report,
      ...(contentHint !== undefined && { contentHint }),
    };
    const encrypt = (sendContext: SignalProtocolClientContext) =>
      host.cipher.encrypt(
        recipientId,
        plaintextBytes,
        sendOptions,
        host.sendSessionCallbacks(() => sendContext, stopSignal),
        stopSignal
      );
    // A group send sets up sessions while it holds the group's Sender Key lock.
    result = await (isGroupId(recipientId)
      ? host.withDeferredHooks(context, encrypt)
      : encrypt(context));
  } catch (error) {
    // A send that failed before its intent write removes its reservation.
    // A stored intent with the reserved timestamp keeps it. A failed
    // release does not replace the error of the send.
    if (reservation) {
      try {
        await releaseNewSendTimestampWithLock(host._storage, reservation);
      } catch (releaseError) {
        host.logger.warn('Failed to release the send timestamp reservation', {
          category: 'E2EE',
          data: { clientMessageId, error: (releaseError as Error).message },
        });
      }
    }
    throw error;
  } finally {
    host.deliveries.endSend(clientMessageId);
  }
  // A Relay that accepted a declared post without comparing it does not
  // change the result. The hook reports it once for the completed send.
  const protocolError = signalRelayProtocolErrorOf(result);
  host.releaseDeliveries(clientMessageId);
  if (profileKey) await profileKeys?.delivered(recipientId, profileKey);
  if (protocolError) await callHook(context.hooks, 'onRelayProtocolError', protocolError);
  return result;
}

/** @see SignalProtocolClient.resendMessage */
export async function resendMessage(
host: ClientCoreHost,
clientMessageId: string
): Promise<SendResult> {
  const report: ManualResendEndReport = {};
  try {
    const intent = await getOutgoingMessageIntent(host._storage, clientMessageId);
    if (!intent) throw new Error('No stored send has this clientMessageId');
    // An open resend posts its stored bytes, so only a new one reads the content.
    const content = await intentContent(host._storage, intent, (plaintext) =>
      host.cipher.withoutGroupContext(plaintext)
    );
    return await host.cipher.resendOutgoingMessage(clientMessageId, content, { report });
  } catch (error) {
    throw attachClientMessageId(error, clientMessageId);
  } finally {
    if (report.ended) {
      await callHook(
        host.ctx.hooks,
        'onSendOutcome',
        manualResendOutcomeEvent(report.ended.intent, report.ended.resend)
      );
    }
  }
}

/** @see SignalProtocolClient.forgetSentContent */
export async function forgetSentContent(
host: ClientCoreHost,
clientMessageId: string
): Promise<boolean> {
  return host.resendableContent.forget(clientMessageId);
}

/** @see SignalProtocolClient.getPendingRecipients */
export async function getPendingRecipients(
host: ClientCoreHost,
clientMessageId: string
): Promise<SendLogDevice[]> {
  return host.resendableContent.pendingRecipients(clientMessageId);
}

export async function uploadAttachment(
host: ClientCoreHost,
data: Uint8Array,
  options: SendOptions & { mimeType: string }
): Promise<import('../contracts/types').PreparedAttachmentUpload> {
  return host.cipher.uploadAttachment(data, options);
}

export async function downloadAttachment(
host: ClientCoreHost,
attachment: MediaAttachmentPointer,
  options?: AttachmentTransferOptions
): Promise<import('../contracts/types').DownloadedAttachment> {
  if (!host.remoteObjectStore) {
    throw new EncryptionError(
      'Remote object storage not configured. Provide remoteObjectStore in DefaultSignalProtocolClient.create() config.',
      EncryptionErrorCode.INITIALIZATION_FAILED
    );
  }

  return resolveMediaAttachment(attachment, {
    remoteObjectStore: host.remoteObjectStore,
    transfer: options?.transfer,
    retry: options?.retry,
    policy: options?.policy,
    signal: options?.signal,
    onProgress: options?.onProgress,
    onCheckpoint: options?.onCheckpoint,
    resume: options?.resume,
  });
}

export async function deleteRemoteAttachment(
host: ClientCoreHost,
attachment: MediaAttachmentPointer,
  options?: Pick<AttachmentTransferOptions, 'signal' | 'onProgress'>
): Promise<void> {
  if (!host.remoteObjectStore) {
    throw new EncryptionError(
      'Remote object storage not configured. Provide remoteObjectStore in DefaultSignalProtocolClient.create() config.',
      EncryptionErrorCode.INITIALIZATION_FAILED
    );
  }

  await deleteMediaAttachment(attachment, {
    remoteObjectStore: host.remoteObjectStore,
    signal: options?.signal,
    onProgress: options?.onProgress,
  });
}

/**
 * Process an incoming encrypted message envelope.
 *
 * The receive helper for an application that pulls envelopes itself. It
 * decrypts the envelope and commits its content as a receive record with
 * the ratchet step, then decides the group of the content. The content
 * stays recoverable until the application calls `completeReceive`, or
 * until `onPersist` resolves.
 *
 * The outcome tells the caller what to do with the envelope:
 *
 * - `processed`: give the content to the application, then acknowledge
 *   the envelope. A redelivery of the envelope before `completeReceive`
 *   returns the same outcome again with no second decrypt.
 * - `pending`: the content is stored, and its group state must update
 *   first. Acknowledge the envelope. The client decides the content again
 *   when the group updates, and `listPendingReceives({ ready: true })`
 *   then lists it.
 * - `duplicate`: this client processed the envelope, or the application
 *   already has the content of the failed envelope of a retry request.
 *   The client acknowledged the envelope.
 * - `null-message`: the envelope carries no content for the application.
 *   It is a null message, or a `GroupKeySync` from an own device that the
 *   client consumed. The client acknowledged it. A null message for a
 *   failed envelope marks that envelope processed, but a content resend
 *   for it that comes later still gives its content.
 * - `denied`: the client refused the content. The ratchet step is spent,
 *   and the client acknowledged the envelope. Content from another
 *   account that carries a sync message is denied in any envelope.
 * - `refused`: the receive queue has no room. Nothing is decrypted or
 *   stored. Do not acknowledge the envelope. Give it again later.
 *
 * On a retryable decrypt failure the client sends a SESAME retry request,
 * which acknowledges the envelope, and throws the error. A message with
 * the Implicit content hint gets no request and is acknowledged.
 *
 * A `retry_request` envelope holds no plaintext. This method rejects it
 * before decryption and sends no retry request. Give it to
 * `receiveIncomingEnvelopes`, which handles it.
 *
 * A resend that brings only the sender key of a failed group message
 * gives no content. It does not mark the failed envelope processed, so a
 * redelivery of that envelope decrypts with the key.
 *
 * @param envelope - The encrypted message envelope
 * @param options - Transport callbacks for background (no relay)
 *   scenarios, and `onPersist`
 * @returns The receive outcome
 * @throws EncryptionError after sending retry request if decryption fails
 * @throws EncryptionError INVALID_CIPHERTEXT for a `retry_request` envelope,
 *   identified or sealed
 */
export async function processIncomingEnvelope(
host: ClientCoreHost,
envelope: IncomingEnvelope,
  options?: ProcessEnvelopeOptions
): Promise<ReceiveOutcome> {
  return (await host.receiveForCaller(envelope, options)).outcome;
}

export async function receiveForCaller(
host: ClientCoreHost,
envelope: IncomingEnvelope,
  options?: ProcessEnvelopeOptions
): Promise<{ outcome: ReceiveOutcome; error?: Error }> {
  return CallerReceiveOps.receiveForCaller(callerReceiveHost(host), envelope, options);
}

function callerReceiveHost(
host: ClientCoreHost
): CallerReceiveOps.CallerReceiveHost {
  const self = host;
  return {
    userId: host.userId,
    deviceId: host.deviceId,
    storage: host._storage,
    ctx: host.ctx,
    cipher: host.cipher,
    receiveQueue: host.receiveQueue,
    contentAdapter: host.contentAdapter,
    senderKeyManager: host.senderKeyManager,
    groupSenderKeys: host.groupSenderKeys,
    hooks: host.hooks,
    logger: host.logger,
    get sealedSender() {
      return self.config.sealedSender;
    },
    markMessageDeliveredSilently: (messageId, options) =>
      host.markMessageDeliveredSilently(messageId, options),
    sendRetryRequestInternal: (envelope, error, family, receiveId, options) =>
      host.sendRetryRequestInternal(envelope, error, family, receiveId, options),
    receiveForCaller: (envelope, options) => host.receiveForCaller(envelope, options),
  };
}

/**
 * Complete a helper receive: delete its receive record and mark its
 * envelope processed. Call it after the application stored the content
 * of a `processed` outcome. An unknown or completed message ID is a no-op.
 *
 * @param messageId - The `messageId` of the `processed` outcome
 */
export async function completeReceive(
host: ClientCoreHost,
messageId: string
): Promise<void> {
  return CallerReceiveOps.completeCallerReceive(callerReceiveHost(host), messageId);
}

/**
 * List the stored receives in arrival order, one page at a time. A receive
 * whose content the application has, and whose receipt waits, is not
 * listed.
 *
 * @param query - `ready` lists only the helper receives whose content
 *   waits for `completeReceive`. `after` is the `next` value of the page
 *   before. `limit` is the page size, 100 by default.
 * @returns The page, and `next` when a later page can follow
 * @throws Error when `after` is not a `next` value or `limit` is not a
 *   positive integer
 */
export async function listPendingReceives(
host: ClientCoreHost,
query: { ready?: boolean; after?: string; limit?: number } = {}
): Promise<{ items: PendingReceive[]; next?: string }> {
  return CallerReceiveOps.listPendingCallerReceives(callerReceiveHost(host), query);
}

/**
 * Remove one stored receive that the application gives up on, such as a
 * receive whose `onMessageDecrypted` hook fails at each start. The client
 * deletes the receive and marks its envelope processed, so a redelivery
 * of the envelope is a duplicate. The call sends no receipt, calls no
 * hook, and runs no `onReceiveExpired`. A hook call that already started
 * for the receive still runs, and no receipt follows it.
 *
 * @param messageId - The `messageId` of a receive that
 *   `listPendingReceives` lists
 * @returns The removed receive, or null when the client removed nothing:
 *   no listed receive has the ID, or another path wrote the receive during
 *   the call and again after one read
 */
export async function discardPendingReceive(
host: ClientCoreHost,
messageId: string
): Promise<PendingReceive | null> {
  return CallerReceiveOps.discardPendingCallerReceive(callerReceiveHost(host), messageId);
}

/**
 * Run one pass of the receive queue now, and stop between records at the
 * deadline. A host that wakes for a push calls it after it acknowledged
 * the pulled envelopes.
 *
 * @param options - `deadlineMs` bounds the pass. With no deadline, the
 *   pass runs until each record is handled.
 * @returns The receives that the pass handled, and the receives that
 *   still wait
 */
export async function processPendingReceives(
host: ClientCoreHost,
options: { deadlineMs?: number } = {}
): Promise<{ processed: number; remaining: number }> {
  const { processed, remaining } = await host.receiveQueue.processPending(options);
  return { processed, remaining };
}

/**
 * Decrypt one envelope with no receive record.
 *
 * The decrypt installs a sender key distribution that the content
 * carries, and checks that a managed group context binds to the group of
 * the transport. It stores no content, decides no group state, and sends
 * no receipt.
 *
 * Warning: the decrypt spends the ratchet step. When the application
 * loses the returned plaintext, no later decrypt of the envelope gives it
 * again. Use `processIncomingEnvelope`, which keeps the content until the
 * application completes the receive.
 *
 * @param envelope - The encrypted message envelope
 * @returns The plaintext as its sender gave it, and the group context of
 *   managed-group content
 * @throws EncryptionError when the decrypt fails, and INVALID_CIPHERTEXT
 *   for a `retry_request` envelope, identified or sealed
 * @throws GroupReceiveRefusedError when the group context is malformed or
 *   names another group than the transport
 */
export async function decryptEnvelope(
host: ClientCoreHost,
envelope: IncomingEnvelope
): Promise<{ plaintext: string; groupContext?: GroupContentContext }> {
  return CallerReceiveOps.decryptCallerEnvelope(callerReceiveHost(host), envelope);
}

/** The Relay envelope of an envelope that the application passed. */
function signalRelayEnvelopeOf(
host: ClientCoreHost,
envelope: IncomingEnvelope
): Envelope {
  return CallerReceiveOps.signalRelayEnvelopeOf(host.userId, host.deviceId, envelope);
}

/**
 * Process multiple incoming encrypted message envelopes.
 *
 * This is the preferred method for batch message processing. It handles:
 * 1. Sorting PreKeyMessages before ciphertexts (SESAME session convergence)
 * 2. Processing each envelope in order
 * 3. Collecting results/errors for caller to handle
 *
 * The sorting processes PreKeyMessages (which establish sessions)
 * before ciphertexts that depend on those sessions. SESAME Section 3.4
 * session convergence requires this when the client promotes archived sessions.
 *
 * @param envelopes - Array of encrypted message envelopes
 * @param options - Transport callbacks for background scenarios, and `onPersist`
 * @returns Array of results, each either the receive outcome or the error
 *
 * @example
 * ```typescript
 * const results = await signal.processIncomingEnvelopes(pendingMessages);
 * for (const result of results) {
 *   if ('outcome' in result) {
 *     handleReceiveOutcome(result.envelope, result.outcome);
 *   } else {
 *     handleDecryptionError(result.envelope, result.error);
 *   }
 * }
 * ```
 *
 * @see https://signal.org/docs/specifications/sesame/ Section 3.4
 */
export async function processIncomingEnvelopes(
host: ClientCoreHost,
envelopes: IncomingEnvelope[],
  options?: ProcessEnvelopeOptions
): Promise<
  Array<
    | { envelope: IncomingEnvelope; outcome: ReceiveOutcome }
    | { envelope: IncomingEnvelope; error: Error }
  >
> {
  return CallerReceiveOps.processIncomingCallerEnvelopes(
    callerReceiveHost(host),
    envelopes,
    options
  );
}

/**
 * Receive a pulled batch through the subscription content handler.
 * The application must register onMessageDecrypted before calling this method.
 * Processed IDs are ready for transport acknowledgment. They include
 * each envelope that the client drops as a duplicate, and each null
 * message that the content adapter reports, which the client consumes
 * and never gives to onMessageDecrypted.
 *
 * The content reaches onMessageDecrypted in a later pass of the receive
 * queue, after this call returns. After `stop()`, the content waits for
 * the next start of the queue from `startRelaySubscription`, or for
 * `processPendingReceives`.
 */
export async function receiveIncomingEnvelopes(
host: ClientCoreHost,
envelopes: IncomingEnvelope[]
): Promise<{
  processedMessageIds: string[];
  failedMessageIds: string[];
}> {
  const { release, ...results } = await commitIncomingEnvelopes(host, envelopes);
  release();
  return results;
}

/**
 * @internal Commit a pulled batch as `receiveIncomingEnvelopes` does, and
 * keep each record held until `release` runs. A queue pass skips a held
 * record, so the hosted pull releases only after its acknowledgment
 * settles, and no content reaches the application before it. `release`
 * then wakes the queue.
 */
export async function commitIncomingEnvelopes(
host: ClientCoreHost,
envelopes: IncomingEnvelope[]
): Promise<{
  processedMessageIds: string[];
  failedMessageIds: string[];
  release: () => void;
}> {
  if (!host.hooks?.onMessageDecrypted) {
    throw new Error('Register onMessageDecrypted before receiving Relay messages');
  }
  const processedMessageIds: string[] = [];
  const failedMessageIds: string[] = [];
  const releases: Array<() => void> = [];
  const release = () => {
    for (const releaseOne of releases) releaseOne();
    host.receiveQueue.wake();
  };
  const context = { ...host.ctx, cipher: host.cipher, receiveQueue: host.receiveQueue };
  try {
    for (const envelope of sortEnvelopesForDecryption(envelopes)) {
      releases.push(
        host.receiveQueue.hold(
          await deliveredEnvelopeFingerprint(host.userId, host.deviceId, envelope)
        )
      );
      try {
        const processed = await SignalProtocolRelaySubscriptionOps.processSignalProtocolRelayMessage(
          context,
          signalRelayEnvelopeOf(host, envelope),
          host.signalRelaySubscriptionState,
          host.signalRelaySubscriptionCallbacks(context),
          { ...host.signalRelaySubscriptionConfig, acknowledgeFailures: false }
        );
        (processed ? processedMessageIds : failedMessageIds).push(envelope.id);
      } catch {
        failedMessageIds.push(envelope.id);
      }
    }
  } catch (error) {
    release();
    throw error;
  }
  return { processedMessageIds, failedMessageIds, release };
}

/**
 * @internal Send serialized first-sync content to one listed own device as
 * relay work. See `SignalProtocolServiceCipher.sendFirstSyncToOwnDevice`.
 *
 * @throws SignalProtocolRelayWorkStopped when `signal` aborts or the client stops before
 *   the send ends
 */
export async function sendFirstSyncToOwnDevice(
host: ClientCoreHost,
payload: Uint8Array,
  deviceId: number,
  timestamp: number,
  options: {
    readonly signal?: AbortSignal;
    readonly checkCopy?: (copy: StoredOutgoingDeviceMessage) => void;
  } = {}
): Promise<'accepted' | 'unlisted' | 'not-accepted'> {
  const { signal, checkCopy } = options;
  if (signal?.aborted) throw new SignalProtocolRelayWorkStopped();
  let result: 'accepted' | 'unlisted' | 'not-accepted' | undefined;
  await host.state.signalRelayWork.run(async (work) => {
    // Either the stop of the client or the signal of the caller stops the send.
    const stop = new AbortController();
    const abort = () => stop.abort();
    const sources = [work.stopSignal, ...(signal ? [signal] : [])];
    for (const source of sources) {
      if (source.aborted) stop.abort();
      else source.addEventListener('abort', abort, { once: true });
    }
    try {
      result = await host.cipher.sendFirstSyncToOwnDevice(payload, deviceId, timestamp, {
        stopSignal: stop.signal,
        ...(checkCopy && { checkCopy }),
      });
    } finally {
      for (const source of sources) source.removeEventListener('abort', abort);
    }
  });
  if (result === undefined) throw new SignalProtocolRelayWorkStopped();
  return result;
}

/**
 * @internal The first-sync serializer of the content adapter, bound to
 * the adapter, or undefined when the adapter has none.
 */
export function firstSyncSerializer(
host: ClientCoreHost
): ((input: FirstSyncInput) => Uint8Array) | undefined {
  const adapter = host.contentAdapter;
  const serialize = adapter.serializeFirstSync;
  return serialize === undefined ? undefined : (input) => serialize.call(adapter, input);
}

/**
 * Sync local read state to our other linked devices.
 *
 * Unlike read receipts, this is account-local multi-device state and should
 * happen regardless of the user's remote read-receipt privacy preference.
 */
export async function syncReadToLinkedDevices(
host: ClientCoreHost,
entries: ReadSyncEntryInput[]
): Promise<void> {
  await host.cipher.sendReadSyncToLocalOtherDevices(entries);
}

/**
 * Sync a local view-once open event to our other linked devices.
 */
export async function syncViewOnceOpenToLinkedDevices(
host: ClientCoreHost,
entry: ViewOnceOpenSyncInput
): Promise<void> {
  await host.cipher.sendViewOnceOpenSyncToLocalOtherDevices(entry);
}

/**
 * Sync a local media attachment delete event to our other linked devices.
 */
export async function syncMediaAttachmentDeleteToLinkedDevices(
host: ClientCoreHost,
entry: MediaAttachmentDeleteSyncInput
): Promise<void> {
  await host.cipher.sendMediaAttachmentDeleteSyncToLocalOtherDevices(entry);
}

/**
 * Sync local account-level communication/privacy configuration to our other linked devices.
 */
export async function syncConfigurationToLinkedDevices(
host: ClientCoreHost,
configuration: import('../contracts/content-adapter').ConfigurationSyncInput
): Promise<void> {
  await host.cipher.sendConfigurationSyncToLocalOtherDevices(configuration);
}

/**
 * Sync local username and username-link state to the account's other linked devices.
 *
 * Linked devices converge on the same username-link handle and entropy
 * without rotating it.
 */
export async function syncUsernameStateToLinkedDevices(
host: ClientCoreHost,
usernameState: import('../contracts/content-adapter').UsernameStateSyncInput
): Promise<void> {
  await host.cipher.sendUsernameStateSyncToLocalOtherDevices(usernameState);
}

/**
 * Sync learned recipient username metadata to the account's other linked devices.
 *
 * Remote usernames are transient metadata, but once one local device learns
 * them they should converge across the account's linked devices.
 */
export async function syncRecipientUsernameToLinkedDevices(
host: ClientCoreHost,
recipientUsername: RecipientUsernameSyncInput
): Promise<void> {
  await host.cipher.sendRecipientUsernameSyncToLocalOtherDevices(recipientUsername);
}

/**
 * Sync local safety-number verification state to our other linked devices.
 *
 * The client syncs only explicit `verified` and cleared-to-`default` states.
 * Key-conflict/untrusted state remains local and derived from identity-key
 * changes. Each other device of the account applies the state to its pinned
 * identity of the target when `identityKey` is that pinned identity.
 */
export async function syncVerificationStateToLinkedDevices(
host: ClientCoreHost,
verificationState: import('../contracts/content-adapter').VerificationStateSyncInput
): Promise<void> {
  await host.cipher.sendVerificationStateSyncToLocalOtherDevices(verificationState);
}

/**
 * Sync task-notification acknowledgment state to our other linked devices.
 *
 * This is account-local notification state: if one device dismisses or acts
 * on a task reminder, the user's other devices should cancel their copies.
 */
export async function syncTaskNotificationAckToLinkedDevices(
host: ClientCoreHost,
input: Omit<import('../contracts/content-adapter').TaskNotificationAckSyncInput, 'acknowledgedOnDevice'>
): Promise<void> {
  await host.cipher.sendTaskNotificationAckSyncToLocalOtherDevices({
    ...input,
    acknowledgedOnDevice: host.deviceId,
  });
}

/**
 * Sync the current blocked-recipient snapshot to the account's other linked devices.
 *
 * The payload is a full snapshot, not a block/unblock delta.
 */
export async function syncBlockedRecipientsToLinkedDevices(
host: ClientCoreHost,
blocked: BlockedRecipientsSyncInput
): Promise<void> {
  await host.cipher.sendBlockedRecipientsSyncToLocalOtherDevices(blocked);
}
