/**
 * Relay subscription operations for SignalProtocolClient
 *
 * Extracted from DefaultSignalProtocolClient class to reduce file size (~330 lines).
 * Handles the relay subscription callback logic for incoming message processing.
 */

import type { Envelope } from '../../remote/signal-relay/types';
import { EncryptionError, EncryptionErrorCode, type Base64 } from '../../types';
import {
  determineRetryReason,
  isPartialCommitKyberPreKeyUse,
  isRetryableDecryptionError,
  retryFailedEnvelope,
} from '../retry/retry-utils';
import { checkRetryRateLimit, RETRY_REQUEST_WINDOW_MS } from '../retry';

import { receiveRefusal, reportReceiveRefusal } from './delivery-error';


import type { SesameMessage } from '../../internal/sesame/types';

import { base64ToBytes } from '../../internal/crypto';
import {
  getProcessedEnvelope,
  retryFamilyMember,
  storeProcessedEnvelope,
} from '../../local/store/reliability';
import { deliveredEnvelopeFingerprint } from '../../local/store/received-content';
import { isImplicitContentType } from '../constants';
import type { CommittedContent, EnvelopeCommit } from '../cipher/service-cipher';

import { rethrowSignalProtocolRelayWorkStopped } from '../signal-relay-wire/signal-relay-work';
import { readRetryRequestEnvelope, retryRequestPost } from '../retry/retry-request-envelope';
import { acknowledgesRetryRequest, requestRetryInFamily } from '../retry/retry-request-lifecycle';
import { receiveInRetryFamily, type RetryFamilyReceive } from '../retry/retry-family';
import { SealedRetryRequestReceived, unsealedEnvelopeOf } from '../cipher/sealed-sender';
import { failedGroupOf } from '../retry/retry-terminal-recovery';
import { signalRelayReceiptJoinOf } from '../signal-relay-wire/signal-relay-receipt-join';
import { createReceiveCommit } from './receive-work-seed';
import { completeReceiveWork, denyReceiveWork, type ReceiveQueue } from './receive-queue';
import {
  accumulateDeliveryReceipt,
  flushPendingReceipts,
  RECEIPT_BATCH_DELAY_MS,
  RECEIPT_BATCH_MAX,
  RECEIPT_BATCH_MAX_AGE_MS,
  STOP_RECEIPT_FLUSH_MS,
  type ReceiptAccumulator,
  type ReceiptBatch,
  type SignalProtocolRelayDeliveryContext,
  type SignalProtocolRelaySubscriptionCallbacks,
  type SignalProtocolRelaySubscriptionConfig,
  type SignalProtocolRelaySubscriptionState,
} from './receipt-accumulator';

export {
  accumulateDeliveryReceipt,
  flushPendingReceipts,
  RECEIPT_BATCH_DELAY_MS,
  RECEIPT_BATCH_MAX,
  RECEIPT_BATCH_MAX_AGE_MS,
  STOP_RECEIPT_FLUSH_MS,
};
export type {
  ReceiptAccumulator,
  ReceiptBatch,
  SignalProtocolRelayDeliveryContext,
  SignalProtocolRelaySubscriptionCallbacks,
  SignalProtocolRelaySubscriptionConfig,
  SignalProtocolRelaySubscriptionState,
};

// ════════════════════════════════════════════════════════════════════════════
// TYPES
// ════════════════════════════════════════════════════════════════════════════

/**
 * Extended context for relay subscription operations
 */
export interface SignalProtocolRelaySubscriptionContext extends SignalProtocolRelayDeliveryContext {
  /** The processor of the committed receive records. */
  receiveQueue: ReceiveQueue;
}

// ════════════════════════════════════════════════════════════════════════════
// HELPERS
// ════════════════════════════════════════════════════════════════════════════

/**
 * Mark a message as delivered on the relay, silently ignoring errors
 */
async function markDeliveredSilently(
  signalProtocolRelay: { markDelivered?: (id: string) => Promise<void> } | undefined,
  envelopeId: string | undefined,
  logger: SignalProtocolRelaySubscriptionContext['logger']
): Promise<void> {
  if (!envelopeId || !signalProtocolRelay?.markDelivered) return;

  try {
    await signalProtocolRelay.markDelivered(envelopeId);
  } catch (error) {
    logger.warn('Failed to mark message as delivered', {
      category: 'E2EE',
      data: { envelopeId, error: (error as Error).message },
    });
  }
}

// ════════════════════════════════════════════════════════════════════════════
// MAIN HANDLER
// ════════════════════════════════════════════════════════════════════════════

/**
 * Handle incoming relay message - main subscription callback
 *
 * The handler commits the envelope and acknowledges it once its content is
 * stored (`processSignalProtocolRelayMessage`). The receive queue then decides on its
 * group, gives it to the application, and sends its delivery receipt. The
 * handler also runs the error paths: ContentHint classification, retry
 * requests, and stale prekey handling.
 *
 * MESSAGE ROUTING ARCHITECTURE (profile):
 *
 * ```
 * ┌─────────────────────────────────────────────────────────────────┐
 * │ All messages arrive as 'ciphertext' envelopes (or 'prekey_bundle')
 * │ The relay contract carries only the outer ciphertext type.      │
 * │                                                                 │
 * │ After the commit, the receive queue inspects the Content proto: │
 * │   → dataMessage: Content → onMessageDecrypted → ContentRouter   │
 * │   → receiptMessage: Receipt → handleDeliveryReceipt             │
 * │   → typingMessage: Typing → handleTypingIndicator               │
 * │                                                                 │
 * │ A 'retry_request' envelope is not ratchet-encrypted. An         │
 * │ identified one skips decryption. A sealed one is routed after   │
 * │ the unseal. Both go to handleRetryRequest.                      │
 * └─────────────────────────────────────────────────────────────────┘
 * ```
 *
 * Why receipts/typing bypass ContentRouter:
 * - Receipts update message STATUS, not create new content
 * - Typing indicators are ephemeral (no storage needed)
 * - No schema validation or domain routing needed for these
 */
export async function handleSignalProtocolRelayMessage(
  ctx: SignalProtocolRelaySubscriptionContext,
  envelope: Envelope,
  state: SignalProtocolRelaySubscriptionState,
  callbacks: SignalProtocolRelaySubscriptionCallbacks,
  config: SignalProtocolRelaySubscriptionConfig
): Promise<void> {
  // A queue pass skips the record until the transport has its acknowledgment.
  const release = ctx.receiveQueue.hold(
    await deliveredEnvelopeFingerprint(ctx.userId, ctx.deviceId, envelope)
  );
  try {
    if (await processSignalProtocolRelayMessage(ctx, envelope, state, callbacks, config)) {
      await markDeliveredSilently(ctx.relay, envelope.id, ctx.logger);
    }
  } finally {
    release();
    ctx.receiveQueue.wake();
  }
}

/**
 * Commit one Relay envelope before either foreground or background
 * transport acknowledges it.
 *
 * @returns True when the transport can acknowledge the envelope: its
 *   content is committed as a receive record, its distribution is
 *   installed when the record is a Relay record or there is no record (a
 *   reused caller record leaves the distribution with its caller), and the
 *   retry family recorded its arrival (outcome 1). Also
 *   true for an envelope that the client drops or refuses. False when the
 *   envelope must stay at the Relay.
 */
export async function processSignalProtocolRelayMessage(
  ctx: SignalProtocolRelaySubscriptionContext,
  envelope: Envelope,
  state: SignalProtocolRelaySubscriptionState,
  callbacks: SignalProtocolRelaySubscriptionCallbacks,
  config: SignalProtocolRelaySubscriptionConfig
): Promise<boolean> {
  // The record sorts after the stored records once the resume ends. The
  // wait comes before the retry family lock, which the resume also takes.
  await ctx.receiveQueue.seeded();
  return receiveInRetryFamily(ctx.storage, ctx.logger, ctx.hooks, envelope, (family) =>
    handleSignalProtocolRelayMessageLocked(ctx, envelope, family, state, callbacks, config)
  );
}

async function handleSignalProtocolRelayMessageLocked(
  ctx: SignalProtocolRelaySubscriptionContext,
  envelope: Envelope,
  family: RetryFamilyReceive,
  state: SignalProtocolRelaySubscriptionState,
  callbacks: SignalProtocolRelaySubscriptionCallbacks,
  config: SignalProtocolRelaySubscriptionConfig
): Promise<boolean> {
  const workId = await deliveredEnvelopeFingerprint(ctx.userId, ctx.deviceId, envelope);
  // The processed record of an envelope with no ID has no key.
  const receiveId = envelope.id ? workId : undefined;
  const processed = envelope.id ? await getProcessedEnvelope(ctx.storage, envelope.id) : null;
  if (processed) {
    // After the Relay forgets a row, the same ID can carry a new encryption.
    // The local device processed that ID, so it drops the new bytes too.
    const identityChanged = receiveId !== undefined && receiveId !== processed.fingerprint;
    ctx.logger.debug(
      identityChanged
        ? 'Acknowledging a processed relay envelope ID with changed content'
        : 'Acknowledging previously processed relay envelope',
      {
        category: 'E2EE',
        data: {
          envelopeId: envelope.id,
          behavior: 'PERSISTENT_DUPLICATE_DISCARD',
        },
      }
    );
    return true;
  }

  if (envelope.messageType === 'retry_request') {
    await handleRetryRequestEnvelope(ctx, envelope, callbacks);
    if (envelope.id) {
      await storeProcessedEnvelope(ctx.storage, envelope.id, Date.now(), receiveId);
    }
    return true;
  }

  if (!(await family.admit(receiveId))) {
    if (envelope.id) await storeProcessedEnvelope(ctx.storage, envelope.id, Date.now(), receiveId);
    return true;
  }

  const receipts = ctx.config.deliveryReceipts ?? 'auto';
  const join =
    receipts === 'auto' && ctx.relay !== undefined ? signalRelayReceiptJoinOf(ctx.relay) : undefined;
  const handle = createReceiveCommit({
    storage: ctx.storage,
    policy: ctx.receiveQueue.policy,
    logger: ctx.logger,
    contentAdapter: ctx.contentAdapter,
    family,
    workId,
    origin: 'signal-relay',
    receiptJoin: join !== undefined,
  });
  let commit: EnvelopeCommit;
  try {
    // The commit stores the decrypted content with the ratchet step.
    commit = await ctx.cipher.commitEnvelope(envelope, {
      sealedSender: ctx.config.sealedSender,
      stopSignal: ctx.stopSignal,
      work: handle.commit,
    });
  } catch (error) {
    rethrowSignalProtocolRelayWorkStopped(error);
    // A seal that holds a retry request goes to the same handler as an
    // identified one. It never asks for a resend of itself.
    if (error instanceof SealedRetryRequestReceived) {
      await handleRetryRequestEnvelope(ctx, error.envelope, callbacks);
      if (envelope.id) {
        await storeProcessedEnvelope(ctx.storage, envelope.id, Date.now(), receiveId);
      }
      return true;
    }
    // The decrypt succeeded and its store commit failed. The ratchet step
    // rolled back, so the redelivery decrypts again. It asks for no resend.
    // One Signal client also sends no acknowledgment when its commit fails.
    // A Kyber prekey use without a session is a partial-commit artifact
    // that a redelivery cannot repair, so it goes to the retry request.
    if (handle.seeded() && !isPartialCommitKyberPreKeyUse(error as Error)) {
      ctx.logger.warn('The receive record of a decrypted envelope failed to commit', {
        category: 'E2EE',
        data: {
          envelopeId: envelope.id,
          behavior: 'RECEIVE_COMMIT_FAILED',
          error: (error as Error).message,
        },
      });
      return false;
    }
    // A failure inside the seal names the unsealed sender, so the retry
    // request goes to that device. The unsealed envelope keeps the ID. A
    // member whose seal fails to open asks the device of its request.
    const failed = family.withRequestedSender(unsealedEnvelopeOf(error) ?? envelope);
    // A failure that no resend can repair asks for nothing. The envelope
    // is processed and acknowledged, on this path and on the other.
    const refusal = receiveRefusal(error);
    if (refusal !== null) {
      ctx.logger.error('Error handling incoming envelope', {
        category: 'E2EE',
        error,
        data: {
          envelopeId: failed.id,
          senderId: failed.senderUserId,
          messageType: failed.messageType,
          deliveryClass: failed.deliveryClass,
          refusal,
        },
      });
      await reportReceiveRefusal(ctx.storage, ctx.hooks, failed, error as Error, receiveId);
      return true;
    }
    await handleDecryptionError(
      ctx,
      failed,
      error as Error,
      state,
      callbacks,
      config,
      receiveId,
      family
    );
    return false;
  }

  switch (commit.kind) {
    // The queue has no room. The envelope stays at the Relay.
    case 'refused':
      return false;
    // The application has the content. The queue owns the rest.
    case 'settled':
      return true;
    // The ratchet step is spent, so a resend cannot repair the content.
    case 'denied':
      await denyReceiveWork(
        ctx,
        commit.record,
        { ...commit, ...(envelope.id && { envelopeId: envelope.id, workId }) },
        commit.error
      );
      return true;
  }
  const { content, record } = commit;
  // A null message carries no content, so the application never gets it
  // and it fulfills nothing. It is acknowledged as a duplicate is.
  if (content.inspected.nullMessage) {
    await family.consumeNull(receiveId);
    if (record) await completeReceiveWork(ctx, record);
    return true;
  }
  // Outcome 1: the arrival of a resend, before the acknowledgment.
  await family.fulfill({
    senderKeyDistribution: content.inspected.senderKeyDistribution !== undefined,
    content:
      content.inspected.senderKeyDistribution === undefined ||
      content.inspected.senderKeyDistributionOnly === false,
    ...groupOfFulfill(content),
  });
  // 'auto' leaves the receipt of an identified arrival to the Relay when
  // the reply to its acknowledgment lists it. The record keeps the intent,
  // and the queue keeps the decision.
  if (join !== undefined && envelope.id && record?.ackIntent?.hasReceiptJoin) {
    const queue = ctx.receiveQueue;
    join.await(envelope.id, (relayOwnsReceipt) => queue.joinDecided(workId, relayOwnsReceipt));
  }
  return true;
}

/** The raw group of committed content, for the request record of a resend. */
export function groupOfFulfill(content: CommittedContent): { groupId?: string } {
  const groupId =
    content.transportGroupId ??
    (content.inspected.senderKeyDistributionOnly === false ? content.distributionGroupId : null);
  return groupId === null ? {} : { groupId };
}

/**
 * Handle a `retry_request` envelope: an identified one, or the unsealed
 * envelope of a sealed one, whose sender comes from the validated sender
 * certificate. The payload is not ratchet-encrypted, so the envelope never
 * reaches a ratchet decrypt.
 *
 * The function returns normally when the request is handled, refused or
 * dropped, and the caller then acknowledges the envelope. It drops an
 * envelope from an anonymous sender and an envelope that does not decode,
 * with one warn line. An error from the handler propagates, so the envelope
 * stays in the mailbox for the next pull.
 */
async function handleRetryRequestEnvelope(
  ctx: SignalProtocolRelaySubscriptionContext,
  envelope: Envelope,
  callbacks: SignalProtocolRelaySubscriptionCallbacks
): Promise<void> {
  if (!envelope.senderUserId || !(envelope.senderDeviceId >= 1)) {
    ctx.logger.warn('Dropping retry request without an identified sender', {
      category: 'E2EE',
      data: { envelopeId: envelope.id, behavior: 'RETRY_REQUEST_DROP' },
    });
    return;
  }

  const read = readRetryRequestEnvelope(envelope, { userId: ctx.userId, deviceId: ctx.deviceId });
  if (!read.ok) {
    ctx.logger.warn('Dropping malformed retry request', {
      category: 'E2EE',
      data: {
        envelopeId: envelope.id,
        sender: `${envelope.senderUserId}:${envelope.senderDeviceId}`,
        cause: read.cause,
        behavior: 'RETRY_REQUEST_DROP',
      },
    });
    return;
  }

  // The requester names each request attempt
  // `<retryId>:retry-request[:n]`. The Signal Protocol Relay delivers that
  // name as the envelope ID. A relay that assigns its own envelope IDs
  // delivers it as the client message ID. The sender keys one resend
  // encryption by it and answers with its attempt number, so a redelivery
  // of the same request replays the stored resend.
  const requestEnvelopeId = envelope.clientMessageId ?? envelope.id;
  const member = requestEnvelopeId ? retryFamilyMember(requestEnvelopeId) : undefined;
  if (
    read.retry &&
    (member?.kind !== 'retry-request' || member.retryId !== read.retry.retryId)
  ) {
    ctx.logger.warn('Dropping malformed retry request', {
      category: 'E2EE',
      data: {
        envelopeId: envelope.id,
        sender: `${envelope.senderUserId}:${envelope.senderDeviceId}`,
        cause: 'envelope ID is not a request attempt of the retry ID',
        behavior: 'RETRY_REQUEST_DROP',
      },
    });
    return;
  }
  await callbacks.handleRetryRequest(
    read.request,
    read.retry && { ...read.retry, requestEnvelopeId: requestEnvelopeId! }
  );
}

/**
 * Handle decryption error with retry logic
 *
 * Classifies failures by ContentHint:
 * - IMPLICIT: silently discard (typing indicators, receipts, legacy messages)
 * - RESENDABLE: request retry from sender
 *
 * A failed resend or null message of a retry request asks again for its
 * failed envelope, whatever its content hint: the failed envelope still has
 * no content.
 */
async function handleDecryptionError(
  ctx: SignalProtocolRelaySubscriptionContext,
  envelope: Envelope,
  error: Error,
  state: SignalProtocolRelaySubscriptionState,
  callbacks: SignalProtocolRelaySubscriptionCallbacks,
  config: SignalProtocolRelaySubscriptionConfig,
  receiveId: string | undefined,
  family: RetryFamilyReceive
): Promise<void> {
  // A consumed ratchet key proves decryption, not application persistence.
  // Only the processed-envelope receipt above can authorize duplicate ACKs.
  if (error instanceof EncryptionError && error.code === EncryptionErrorCode.MESSAGE_DUPLICATE) {
    ctx.logger.debug('Retaining unhandled duplicate relay envelope without retry', {
      category: 'E2EE',
      data: {
        envelopeId: envelope.id,
        senderUserId: envelope.senderUserId,
        senderDeviceId: envelope.senderDeviceId,
        behavior: 'UNHANDLED_DUPLICATE',
      },
    });
    return;
  }

  if (family.member !== undefined && envelope.timestamp > 0) {
    await sendRetryRequest(ctx, envelope, error, state, callbacks, config, receiveId, family);
    return;
  }

  // Early exit: Implicit messages (typing indicators, receipts) should be
  // silently discarded without ERROR-level logs. This prevents log spam
  // for expected failures on messages that will not be retried anyway.
  if (isImplicitContentType(envelope)) {
    ctx.logger.debug('Discarding undecryptable protocol message (IMPLICIT)', {
      category: 'E2EE',
      data: {
        senderUserId: envelope.senderUserId,
        senderDeviceId: envelope.senderDeviceId,
        messageType: envelope.messageType,
        deliveryClass: envelope.deliveryClass,
        timestamp: envelope.timestamp,
        reason: 'Protocol message - ephemeral, no retry',
        behavior: 'IMPLICIT_DISCARD',
        errorType: error.name,
      },
    });

    if (config.acknowledgeFailures !== false) {
      await markDeliveredSilently(ctx.relay, envelope.id, ctx.logger);
    }
    return;
  }

  // Log errors for non-implicit messages that actually matter
  const isExpectedRetryCase = isRetryableDecryptionError(error);

  if (isExpectedRetryCase) {
    ctx.logger.info('Message requires retry (expected recovery flow)', {
      category: 'E2EE',
      data: {
        envelopeId: envelope.id,
        senderId: envelope.senderUserId,
        messageType: envelope.messageType,
        deliveryClass: envelope.deliveryClass,
        reason: error.message,
      },
    });
  } else {
    ctx.logger.error('Error handling incoming envelope', {
      category: 'E2EE',
      error,
      data: {
        envelopeId: envelope.id,
        senderId: envelope.senderUserId,
        messageType: envelope.messageType,
        deliveryClass: envelope.deliveryClass,
      },
    });
  }

  // Check if message can be retried (requires timestamp for identification)
  // Per Signal Protocol, retry requests use timestamp, not sequenceNumber
  const canRetry = envelope.timestamp !== undefined && envelope.timestamp > 0;

  if (!canRetry) {
    // IMPLICIT behavior: silently discard legacy messages without timestamp
    ctx.logger.warn('Discarding undecryptable legacy message (IMPLICIT)', {
      category: 'E2EE',
      data: {
        senderUserId: envelope.senderUserId,
        senderDeviceId: envelope.senderDeviceId,
        messageType: envelope.messageType,
        reason: 'No timestamp - cannot request retry',
        behavior: 'IMPLICIT_DISCARD',
      },
    });

    if (config.acknowledgeFailures !== false) {
      await markDeliveredSilently(ctx.relay, envelope.id, ctx.logger);
    }
    return;
  }

  // RESENDABLE behavior: request retry from sender
  await sendRetryRequest(ctx, envelope, error, state, callbacks, config, receiveId, family);
}

/**
 * Send a `retry_request` envelope to the device that sent a failed message.
 *
 * The checks run in this order: an identified sender that is not the local
 * device, then the per-sender rate limit. A failed envelope that does not
 * pass the sender checks gets no request, and the caller keeps it or
 * acknowledges it as for any failed envelope. The request is stored under
 * the failed envelope ID before its post, and the request record then owns
 * it, as `requestRetryInFamily` tells. A redelivery of the same envelope
 * posts nothing.
 *
 * A failed resend or null message asks again for its failed envelope
 * through the retry family (`RetryFamilyReceive.requestRetry`).
 */
async function sendRetryRequest(
  ctx: SignalProtocolRelaySubscriptionContext,
  envelope: Envelope,
  error: Error,
  state: SignalProtocolRelaySubscriptionState,
  callbacks: SignalProtocolRelaySubscriptionCallbacks,
  config: SignalProtocolRelaySubscriptionConfig,
  receiveId: string | undefined,
  family: RetryFamilyReceive
): Promise<void> {
  try {
    // An anonymous envelope names no device to ask. A member stays
    // unacknowledged, so the content of its failed envelope is not lost.
    if (!envelope.senderUserId || !(envelope.senderDeviceId >= 1)) {
      ctx.logger.warn('No retry request for a failed envelope without an identified sender', {
        category: 'E2EE',
        data: {
          envelopeId: envelope.id,
          messageType: envelope.messageType,
          behavior: 'RETRY_REQUEST_SKIP',
        },
      });
      if (config.acknowledgeFailures !== false && family.member === undefined) {
        await markDeliveredSilently(ctx.relay, envelope.id, ctx.logger);
      }
      return;
    }

    // A device never asks itself for a resend. Its resend would fail again.
    if (envelope.senderUserId === ctx.userId && envelope.senderDeviceId === ctx.deviceId) {
      ctx.logger.warn('No retry request for a failed envelope from the local device', {
        category: 'E2EE',
        data: {
          envelopeId: envelope.id,
          messageType: envelope.messageType,
          behavior: 'RETRY_REQUEST_SKIP',
        },
      });
      if (config.acknowledgeFailures !== false) {
        await markDeliveredSilently(ctx.relay, envelope.id, ctx.logger);
      }
      return;
    }

    // Convert envelope to SesameMessage format for retry request
    const failedMessage: SesameMessage = {
      senderUserId: envelope.senderUserId,
      senderDeviceId: envelope.senderDeviceId,
      recipientUserId: ctx.userId,
      recipientDeviceId: ctx.deviceId,
      sessionId: `${envelope.senderUserId}:${envelope.senderDeviceId}`,
      // A seal that fails to open gives no ratchet key.
      ciphertext:
        envelope.messageType === 'unidentified_sender'
          ? new Uint8Array()
          : typeof envelope.ciphertext === 'string'
            ? base64ToBytes(envelope.ciphertext as Base64)
            : (envelope.ciphertext as Uint8Array),
      isInitiating: envelope.messageType === 'prekey_bundle',
      initHeader: null,
      timestamp: envelope.timestamp,
    };

    const retryReason = determineRetryReason(error);

    if (!ctx.relay) throw new Error('Relay not configured - cannot send a retry request');
    const signalProtocolRelay = ctx.relay;
    const outcome = await requestRetryInFamily(family, receiveId, {
      storage: ctx.storage,
      logger: ctx.logger,
      hooks: ctx.hooks,
      local: { userId: ctx.userId, deviceId: ctx.deviceId },
      senderUserId: envelope.senderUserId,
      senderDeviceId: envelope.senderDeviceId,
      // Receiver-side rate limiting. A failed envelope with a request record
      // spends nothing, as `requestRetryInFamily` tells.
      allow: () => checkRetryRateLimit(state, envelope.senderUserId),
      windowMs: RETRY_REQUEST_WINDOW_MS,
      send: retryRequestPost(
        ctx.sealRetryRequest,
        signalProtocolRelay,
        (request) => signalProtocolRelay.send(request),
        ctx.recipientRegistrationId,
        (userId, deviceId) => ctx.refreshStaleSession?.(ctx, userId, deviceId) ?? Promise.resolve(false)
      ),
      failedEnvelope: await retryFailedEnvelope(ctx.storage, envelope),
      createRequest: async (senderKey) => {
        // Handle stale prekey indicators
        await handleStalePreKeyIndicator(ctx, envelope, error, state, callbacks, config);
        const retryRequest = await ctx.sesameManager.createRetryRequest(
          failedMessage,
          retryReason,
          { senderKey }
        );
        ctx.logger.info('Retry request created for failed message', {
          category: 'E2EE',
          data: {
            sender: `${envelope.senderUserId}:${envelope.senderDeviceId}`,
            timestamp: envelope.timestamp,
            reason: retryReason,
            localUserId: ctx.userId,
            localDeviceId: ctx.deviceId,
          },
        });
        return retryRequest;
      },
      schedule: ctx.scheduleRetryRequest,
      groupId: failedGroupOf(error),
      reset: ctx.retryTerminalReset?.(ctx),
    });
    if (outcome === 'posted' || outcome === 'pending') {
      ctx.logger.info('Retry request sent to sender', {
        category: 'E2EE',
        data: {
          originalSender: `${envelope.senderUserId}:${envelope.senderDeviceId}`,
          timestamp: envelope.timestamp,
          reason: retryReason,
          outcome,
        },
      });
    }
    // The record of the failed envelope owns its request, so the envelope
    // is acknowledged. A deferred member stays unacknowledged, so its
    // redelivery after the rate limit window asks again.
    if (!acknowledgesRetryRequest(outcome, family.member !== undefined)) return;

    // Mark failed message as delivered so it does not reappear
    if (envelope.id && config.acknowledgeFailures !== false) {
      try {
        await signalProtocolRelay.markDelivered(envelope.id);
        ctx.logger.debug('Marked failed message as delivered after retry request', {
          category: 'E2EE',
          data: { envelopeId: envelope.id },
        });
      } catch (markError) {
        ctx.logger.warn('Failed to mark message as delivered after retry', {
          category: 'E2EE',
          data: {
            envelopeId: envelope.id,
            error: (markError as Error).message,
          },
        });
      }
    }
  } catch (retryError) {
    rethrowSignalProtocolRelayWorkStopped(retryError);
    ctx.logger.warn('Failed to send retry request', {
      category: 'E2EE',
      data: {
        originalError: error.message,
        retryError: (retryError as Error).message,
      },
    });
  }
}

/**
 * Handle stale prekey indicators by forcing prekey rotation
 *
 * Generate new keys and upload to server before sending retry request.
 * This handles both server-lost-keys AND local key corruption / PQXDH §4.13
 * identifier collisions.
 *
 * Triggers on:
 * 1. PREKEY_NOT_FOUND - server does not have the key we expect
 * 2. DECRYPTION_FAILED on PreKeyMessage - MAC failure on fresh session
 */
async function handleStalePreKeyIndicator(
  ctx: SignalProtocolRelaySubscriptionContext,
  envelope: Envelope,
  error: Error,
  state: SignalProtocolRelaySubscriptionState,
  callbacks: SignalProtocolRelaySubscriptionCallbacks,
  config: SignalProtocolRelaySubscriptionConfig
): Promise<void> {
  const isStalePreKeyIndicator =
    error instanceof EncryptionError &&
    (error.code === EncryptionErrorCode.PREKEY_NOT_FOUND ||
      (error.code === EncryptionErrorCode.DECRYPTION_FAILED &&
        envelope.messageType === 'prekey_bundle'));

  if (!isStalePreKeyIndicator) return;

  // Debounce forced rotation across repeated stale-prekey indicators.
  const now = Date.now();
  const timeSinceLastRotation = now - state.lastPreKeyRotationTime;

  if (timeSinceLastRotation > config.keyRotationDebounceMs || timeSinceLastRotation < 0) {
    const previousRotationTime = state.lastPreKeyRotationTime;
    state.lastPreKeyRotationTime = now;
    try {
      const reason =
        error.code === EncryptionErrorCode.PREKEY_NOT_FOUND
          ? 'PREKEY_NOT_FOUND'
          : 'MAC_FAILED_ON_PREKEY_MESSAGE';

      ctx.logger.info('Stale prekey detected: forcing prekey rotation before retry', {
        category: 'E2EE',
        data: {
          reason,
          messageType: envelope.messageType,
        },
      });

      await callbacks.forcePreKeyRotation();
      state.lastPreKeyRotationTime = Date.now();
    } catch (rotationError) {
      state.lastPreKeyRotationTime = previousRotationTime;
      ctx.logger.warn('Failed to force prekey rotation', {
        category: 'E2EE',
        data: { error: (rotationError as Error).message },
      });
    }
  } else {
    ctx.logger.debug('Stale prekey detected: skipping rotation (debounced)', {
      category: 'E2EE',
      data: { timeSinceLastRotationMs: timeSinceLastRotation },
    });
  }
}
