/**
 * DefaultSignalProtocolClient collaborator: receipt-controller.
 *
 * Extracted from client/client.ts.
 */

import type { ClientCoreHost } from './client-host';
import type { Envelope } from '../../remote/signal-relay/types';
import type { PreKeyBundle } from '../../keys';

import {
  EncryptionError,
  EncryptionErrorCode,
} from '../../types';
import { ContentHint } from '../../types/messages';
import {
  assertHookName,
  callHook,
  deferHooks,
  type SignalProtocolClientHooks,
} from '../contracts/event-hooks';
import {
  signalRelayReceiptIntakeOf,
  type SignalProtocolRelayDeliveryReceipt,
} from '../signal-relay-wire/signal-relay-receipt-intake';
import { ProtocolAddress } from '../../types/address';
import {
  type ParsedReceiptContent,
  type ParsedTypingContent,
} from '../contracts/content-adapter';
import { type SendSessionCallbacks } from '../cipher/service-cipher';
import { isSessionLockContention } from '../../internal/session/session-trust';
import type { SignalProtocolClientContext, IncomingEnvelope, ProcessEnvelopeOptions } from '../contracts/types';

import {
  ReceiptType,
  TypingAction,
} from '../contracts/types';
import * as MessageOps from '../send/messages';
import * as SessionOps from './sessions';
import * as RetryOps from '../retry';
import { type RetryFamilyReceive } from '../retry/retry-family';
import type { RetryTerminalResetSteps } from '../retry/retry-terminal-recovery';
import { boundReceiveHooks } from '../receive/receive-hook-bound';
import * as SignalProtocolRelaySubscriptionOps from '../receive/signal-relay-subscription';
import {
  rethrowSignalProtocolRelayWorkStopped,
  SignalProtocolRelayWorkStopped,
  type SignalProtocolRelayWork,
} from '../signal-relay-wire/signal-relay-work';
import { StaleSessionRefreshError } from '../signal-relay-wire/signal-relay-device-refusal';

/**
 * Apply one Relay delivery receipt, then announce its deliveries. A
 * receipt whose write or announcement does not complete throws, so the
 * Relay replays it: after a stop(), and after an error from the
 * `onDelivered` hook. The replay announces each delivery whose hook did not
 * return.
 */
export async function receiveSignalProtocolRelayReceipt(
host: ClientCoreHost,
receipt: SignalProtocolRelayDeliveryReceipt
): Promise<void> {
  let announced = false;
  await host.state.signalRelayWork.run(async (work) => {
    work.proceed();
    const events = await host.deliveries.applySignalProtocolRelayReceipt(receipt);
    await host.deliveries.announce(work.wrapHooks(host.hooks), events);
    announced = true;
  });
  if (!announced) throw new SignalProtocolRelayWorkStopped();
}

/**
 * Announce the deliveries that waited for a send of this client message ID
 * to resolve. A delivery whose hook throws or stops stays unannounced, and
 * the next receipt for the message announces it again.
 */
export function releaseDeliveries(
host: ClientCoreHost,
clientMessageId: string
): void {
  void host.state.signalRelayWork
    .run(async (work) => {
      work.proceed();
      const events = await host.deliveries.release(clientMessageId);
      await host.deliveries.announce(work.wrapHooks(host.hooks), events);
    })
    .catch((error: unknown) => {
      host.logger.warn('Failed to announce deliveries', {
        category: 'E2EE',
        data: { clientMessageId, error: (error as Error).message },
      });
    });
}

/**
 * Get retry callbacks for retry operations. Session changes use the given
 * context, so their hooks run through its relay work. A resend goes only to
 * the device that asked, and waits for the recipient's lock only until the
 * stop signal aborts.
 */
export function retryCallbacks(
host: ClientCoreHost,
stopSignal: AbortSignal | undefined,
  ctx: SignalProtocolClientContext
): RetryOps.RetryCallbacks {
  return {
    archiveSession: (address) => SessionOps.archiveSession(ctx, address),
    establishSession: (address, bundle) =>
      SessionOps.establishSession(ctx, host.sesameManager, address, bundle),
    resend: (userId, deviceId, content, options) =>
      host.cipher.resendToDevice(userId, deviceId, content, options, stopSignal),
    forcePreKeyRotation: () => host.regeneratePreKeysWithFreshIds(),
    groupMembership: host.groupMembership,
    findSentGroupId: (userId, clientTimestamp) =>
      host.cipher.findSentGroupId(userId, clientTimestamp),
    currentGroupDistribution: (groupId) =>
      host.cipher.currentGroupDistribution(groupId, stopSignal),
    invalidateSenderKeyHandoff: (groupId, device) =>
      host.groupSenderKeys.run(
        groupId,
        (rawGroupId) => host.cipher.invalidateSenderKeyHandoff(rawGroupId, device),
        stopSignal
      ),
  };
}

/**
 * Get relay subscription callbacks (delegate back to DefaultSignalProtocolClient methods).
 * Receipts, typing indicators and retry requests use the given context, so
 * their hooks run through its relay work. Each receipt send is relay work of
 * its own. A retry request runs in the current work, so a stop of that work
 * reaches the receive route, and the route keeps the request envelope.
 */
export function signalRelaySubscriptionCallbacks(
host: ClientCoreHost,
ctx: SignalProtocolClientContext,
  stopSignal?: AbortSignal
): SignalProtocolRelaySubscriptionOps.SignalProtocolRelaySubscriptionCallbacks {
  return {
    forcePreKeyRotation: () => host.regeneratePreKeysWithFreshIds(),
    handleDeliveryReceipt: (envelope, receipt) =>
      host.handleDeliveryReceipt(envelope, receipt, ctx),
    handleTypingIndicator: (envelope, typing) =>
      host.handleTypingIndicator(envelope, typing, ctx),
    sendDeliveryReceipt: (userId, timestamps) => sendDeliveryReceiptAsSignalProtocolRelayWork(host, userId, timestamps),
    handleRetryRequest: (request, retry) =>
      RetryOps.handleRetryRequestAndResend(
        ctx as RetryOps.RetryContext,
        request,
        host.retryResponseState,
        retryCallbacks(host, stopSignal, ctx),
        host.retryConfig,
        retry
      ),
  };
}

/**
 * Send one delivery receipt batch as relay work of its own. The context
 * carries the stop signal of the tracker, which also aborts at a stop
 * after the work ends, so a retry timer of the send sees that stop. The
 * send is in deliveryReceiptSends while it runs.
 *
 * @throws SignalProtocolRelayWorkStopped when a stop ended the send before it finished,
 *   so the receive queue keeps the receipt and sends it after the next
 *   start
 */
async function sendDeliveryReceiptAsSignalProtocolRelayWork(
host: ClientCoreHost,
userId: string,
  timestamps: number[]
): Promise<void> {
  let sent = false;
  await host.state.signalRelayWork.run(async (work) => {
    const send = host.sendDeliveryReceipt(userId, timestamps, {
      ...signalRelayWorkContext(host, work),
      stopSignal: host.state.signalRelayWork.stopSignal,
    });
    host.deliveryReceiptSends.set(work, send);
    try {
      await send;
      sent = true;
    } finally {
      host.deliveryReceiptSends.delete(work);
    }
  });
  if (!sent) throw new SignalProtocolRelayWorkStopped();
}

/**
 * Start the send of every batched delivery receipt, once each. The batches
 * leave the accumulator, so no batch timer sends them again. The returned
 * promises settle when the sends finish. They never reject.
 */
export function flushPendingDeliveryReceipts(
host: ClientCoreHost
): Promise<void>[] {
  return SignalProtocolRelaySubscriptionOps.flushPendingReceipts(
    host.signalRelaySubscriptionState.receiptAccumulator,
    (userId, timestamps) => sendDeliveryReceiptAsSignalProtocolRelayWork(host, userId, timestamps),
    host.logger
  );
}

/**
 * Wait for the receipt sends that stop() waits for, with their app hooks,
 * for no more than the given time.
 */
export async function waitForStopReceiptSends(
host: ClientCoreHost,
sends: Promise<void>[], ms: number
): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const bound = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, Math.max(0, ms));
  });
  try {
    await Promise.race([Promise.allSettled(sends), bound]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * The session reset steps of a retry request that ended as
 * `posting-deadline`. Their session hooks run through
 * the given context, and its stop signal stops their lock waits and relay
 * requests. There are none without a relay.
 */
export function retryTerminalReset(
host: ClientCoreHost,
context: SignalProtocolClientContext
): RetryTerminalResetSteps | undefined {
  const signalProtocolRelay = host.signalProtocolRelay;
  if (!signalProtocolRelay) return undefined;
  const { stopSignal } = context;
  return {
    archiveSession: ({ userId, deviceId }) =>
      host.cipher.archiveDeviceSession(userId, deviceId, stopSignal),
    // No stop signal: a stop must not split the archive from the invalidation.
    invalidateAccountSenderKeyHandoffs: async (userId, groupId) => {
      if (groupId === undefined) {
        await host.cipher.invalidateAccountSenderKeyHandoffs(userId);
        return false;
      }
      return host.groupSenderKeys.run(groupId, async (rawGroupId) => {
        await host.cipher.invalidateAccountSenderKeyHandoffs(userId);
        const current = await host.senderKeyManager.getCurrentSenderKeyDistribution(
          rawGroupId,
          host.userId,
          host.deviceId
        );
        return current !== null;
      });
    },
    sendNullMessage: async ({ userId, deviceId }) => {
      const address = ProtocolAddress.create(userId, deviceId);
      if (!(await SessionOps.hasSession(context, address))) {
        const bundle = await host.fanOut.request(
          () => signalProtocolRelay.fetchPreKeyBundle(userId, deviceId),
          stopSignal
        );
        if (!bundle) throw new Error('No prekey bundle for the device of a session reset');
        await SessionOps.establishSession(context, host.sesameManager, address, bundle);
      }
      await host.cipher.resendToDevice(
        userId,
        deviceId,
        host.contentAdapter.serializeNullMessage(),
        { timestamp: Date.now(), contentHint: ContentHint.Implicit },
        stopSignal
      );
    },
  };
}

/**
 * Refresh the session with a device that the Relay refused as stale, for a
 * receipt or a retry request. It fetches a fresh bundle first, then starts
 * a new session from the bundle. The session start archives the stale
 * session and promotes the new one in one record write. After a successful
 * start, the onSessionArchived hook runs for the device. Resolves to true
 * when the new session is ready. Resolves to false without a relay, and
 * when the Relay has no bundle of the device: the session is then
 * archived. Rejects with StaleSessionRefreshError when the fetch or the new
 * session fails. A failure before the session record write keeps the
 * stale session, so the next post is refused again and refreshes again. A
 * failure after that write, in the SESAME registration, leaves the new
 * session, and the next post uses it.
 */
export async function refreshRefusedSession(
host: ClientCoreHost,
context: SignalProtocolClientContext,
  recipientUserId: string,
  recipientDeviceId: number
): Promise<boolean> {
  const signalProtocolRelay = host.signalProtocolRelay;
  if (!signalProtocolRelay) return false;
  const address = ProtocolAddress.create(recipientUserId, recipientDeviceId);
  try {
    const freshBundle = await host.fanOut.request(
      () => signalProtocolRelay.fetchPreKeyBundle(recipientUserId, recipientDeviceId),
      context.stopSignal
    );
    if (!freshBundle) {
      // Per SESAME §3.2: the session is archived, not deleted, to decrypt
      // delayed messages. No bundle is terminal for the post.
      await SessionOps.archiveSession(context, address);
      host.logger.warn('No prekey bundle available for stale session refresh', {
        category: 'E2EE',
        data: { recipientUserId, recipientDeviceId },
      });
      return false;
    }
    // The session start archives the stale session in the same record write
    // that stores the new one, so a start that fails before that write
    // keeps the stale session.
    // The hook runs only after the start succeeds, for the session that the
    // write archived.
    const staleSession = (await context.storage.getSessionRecord(address))?.currentSession;
    await SessionOps.establishSession(context, host.sesameManager, address, freshBundle);
    if (staleSession) {
      await callHook(context.hooks, 'onSessionArchived', ProtocolAddress.toString(address));
    }
    host.logger.info('Refreshed stale session with fresh bundle', {
      category: 'E2EE',
      data: { recipientUserId, recipientDeviceId, newRegistrationId: freshBundle.registrationId },
    });
    return true;
  } catch (error) {
    rethrowSignalProtocolRelayWorkStopped(error);
    host.logger.warn('Failed to refresh stale session, the post retries', {
      category: 'E2EE',
      data: { recipientUserId, recipientDeviceId, error: (error as Error).message },
    });
    throw new StaleSessionRefreshError(recipientUserId, recipientDeviceId, error);
  }
}

/** Client context whose hooks call the app through the given relay work. */
export function signalRelayWorkContext(
host: ClientCoreHost,
work: SignalProtocolRelayWork
): SignalProtocolClientContext {
  return { ...host.ctx, hooks: work.wrapHooks(host.hooks) };
}

/**
 * Client context of a receive queue pass. Its hooks run under the receive
 * hook bound, inside the given relay work, so the work stops waiting in the
 * app at a timeout.
 */
export function receivePassContext(
host: ClientCoreHost,
work: SignalProtocolRelayWork
): SignalProtocolClientContext {
  const bound = boundReceiveHooks(
    host.hooks,
    host.receiveQueue.policy.receiveHookTimeoutMs,
    host.logger
  );
  return { ...host.ctx, hooks: work.wrapHooks(bound) };
}

/**
 * Session callbacks of a send. Their session hooks run through the given
 * context, so a send in relay work calls the app through that work. Session
 * setup sends its relay requests under the client's relay request bound, and
 * the stop signal ends it. There are none without a relay.
 */
export function sendSessionCallbacks(
host: ClientCoreHost,
context: () => SignalProtocolClientContext,
  stopSignal?: AbortSignal
): SendSessionCallbacks | undefined {
  const signalProtocolRelay = host.signalProtocolRelay;
  if (!signalProtocolRelay) return undefined;
  const establishSession = (address: ProtocolAddress, bundle: PreKeyBundle) =>
    SessionOps.establishSession(context(), host.sesameManager, address, bundle);
  return {
    establishSessions: (recipientUserId, listedDevices) =>
      host.establishMultiDeviceSessionsFor(signalProtocolRelay, recipientUserId, {
        establishSession,
        // A start that cannot lock the own sessions ends the setup, so the
        // send fails before it posts and the copy is not lost.
        rethrowFatal: (error) => {
          rethrowSignalProtocolRelayWorkStopped(error);
          if (isSessionLockContention(error)) throw error;
        },
        fanOut: host.fanOut,
        stopSignal,
        ...(listedDevices && { listedDevices }),
      }),
    // A session past the send limit is replaced in two steps: the send
    // fetches each bundle first, then one locked replacement archives the
    // old sessions. A device with no bundle keeps its session.
    replaceExpiredSession: {
      fetchBundle: (recipientUserId, recipientDeviceId) =>
        host.fanOut.request(
          () => signalProtocolRelay.fetchPreKeyBundle(recipientUserId, recipientDeviceId),
          stopSignal
        ),
      replaceSessions: async (recipientUserId, replacements) => {
        await SessionOps.replaceUnacknowledgedSessions(
          context(),
          host.sesameManager,
          replacements.map(({ deviceId, baseKey, bundle }) => ({
            address: ProtocolAddress.create(recipientUserId, deviceId),
            baseKey,
            bundle,
          }))
        );
      },
    },
    // Stale-device recovery archives the old session, fetches a fresh bundle,
    // and establishes a replacement.
    // Per SESAME §3.2: session is archived (not deleted) to handle delayed messages
    refreshStaleSession: async (recipientUserId, recipientDeviceId) => {
      try {
        const address = ProtocolAddress.create(recipientUserId, recipientDeviceId);

        // 1. Archive the stale session (preserves for delayed message decryption)
        await SessionOps.archiveSession(context(), address);

        host.logger.debug('Archived stale session for refresh', {
          category: 'E2EE',
          data: { recipientUserId, recipientDeviceId },
        });

        // 2. Fetch fresh prekey bundle
        const freshBundle = await host.fanOut.request(
          () => signalProtocolRelay.fetchPreKeyBundle(recipientUserId, recipientDeviceId),
          stopSignal
        );

        if (!freshBundle) {
          host.logger.warn('No prekey bundle available for stale session refresh', {
            category: 'E2EE',
            data: { recipientUserId, recipientDeviceId },
          });
          return false;
        }

        // 3. Establish new session with fresh keys
        await establishSession(address, freshBundle);

        host.logger.info('Refreshed stale session with fresh bundle', {
          category: 'E2EE',
          data: {
            recipientUserId,
            recipientDeviceId,
            newSignedPreKeyId: freshBundle.ecSignedPreKey.keyId,
            newRegistrationId: freshBundle.registrationId,
          },
        });

        return true;
      } catch (error) {
        rethrowSignalProtocolRelayWorkStopped(error);
        host.logger.error('Failed to refresh stale session', {
          category: 'E2EE',
          data: {
            recipientUserId,
            recipientDeviceId,
            error: (error as Error).message,
          },
        });
        return false;
      }
    },
  };
}

/**
 * Run a task with hooks that the task queues and this method calls after
 * the task settles. A task that holds a group's Sender Key lock uses it, so
 * a hook can call a client method that takes the same lock.
 */
export async function withDeferredHooks<T>(
host: ClientCoreHost,
context: SignalProtocolClientContext,
  task: (context: SignalProtocolClientContext) => Promise<T>
): Promise<T> {
  const deferred = deferHooks(context.hooks);
  let result: T;
  try {
    result = await task({ ...context, hooks: deferred.hooks });
  } catch (error) {
    await deferred.flush().catch(() => undefined);
    throw error;
  }
  await deferred.flush();
  return result;
}

// ============================================================================
// SIGNAL PROTOCOL RELAY SUBSCRIPTION (Auto-decrypt and notify ContentManager via hook)
// ============================================================================

/**
 * Start relay subscription for automatic message decryption
 *
 * When configured with both `relay` and `onMessageDecrypted` hook, DefaultSignalProtocolClient will:
 * 1. Subscribe to incoming envelopes from the relay
 * 2. Decrypt messages appropriately (pairwise vs group/sender key)
 * 3. Call onMessageDecrypted hook with DecryptedEnvelope (for ContentManager storage)
 * 4. Mark messages as delivered on the relay
 *
 * This enables ContentManager to store decrypted content in an encrypted SQLite
 * database without any knowledge of cryptography.
 *
 * Callers can run this manually after registering hooks via registerHook().
 * Called automatically by create() when relay + hook configured.
 * A call while stop() runs is refused and logged; start again after stop()
 * resolves.
 *
 * @see SignalProtocolClient.startRelaySubscription
 */
export function startRelaySubscription(
host: ClientCoreHost
): void {
  if (!host.signalProtocolRelay) {
    host.logger.warn('Cannot start relay subscription: relay not configured', {
      category: 'E2EE',
    });
    return;
  }

  if (!host.hooks?.onMessageDecrypted) {
    host.logger.warn('Cannot start relay subscription: onMessageDecrypted hook required', {
      category: 'E2EE',
    });
    return;
  }

  // A start while stop() runs would outlive stop()
  if (host.stopping) {
    host.logger.debug('Relay subscription not started: stop() in progress', {
      category: 'E2EE',
    });
    return;
  }

  if (!host.receiptIntakeUnsubscribe) {
    host.receiptIntakeUnsubscribe = signalRelayReceiptIntakeOf(host.signalProtocolRelay)?.subscribe((receipt) => host.receiveSignalProtocolRelayReceipt(receipt));
  }
  // Avoid duplicate subscriptions
  if (host.signalProtocolRelayUnsubscribe) {
    host.logger.debug('Relay subscription already active', {
      category: 'E2EE',
    });
    return;
  }

  host.logger.debug('Starting relay subscription', {
    category: 'E2EE',
    data: { userId: host.userId, deviceId: host.deviceId },
  });
  startRetryRequests(host);

  host.signalProtocolRelayUnsubscribe = host.signalProtocolRelay.subscribe(
    host.userId,
    host.deviceId,
    (envelope) => {
      const handled = host.state.signalRelayWork.run((work) => {
        const ctx = signalRelayWorkContext(host, work);
        return SignalProtocolRelaySubscriptionOps.handleSignalProtocolRelayMessage(
          {
            ...ctx,
            cipher: host.cipher,
            receiveQueue: host.receiveQueue,
            stopSignal: work.stopSignal,
          },
          envelope,
          host.signalRelaySubscriptionState,
          host.signalRelaySubscriptionCallbacks(ctx, work.stopSignal),
          host.signalRelaySubscriptionConfig
        );
      });
      handled.catch((error) => {
        // The relay delivers an envelope that it did not acknowledge again.
        host.logger.error('Failed to handle relay envelope', {
          category: 'E2EE',
          data: { envelopeId: envelope.id, error: (error as Error).message },
        });
      });
      // A relay that waits for the work, as the hosted transport does, ends
      // its batch and accepts an ephemeral message only after the work
      // settles, and pulls again after the work fails. A relay that does not
      // wait ignores the promise, and the handler above already holds its
      // failure.
      return handled;
    },
    {
      // Batching callbacks for notification coalescing
      onBatchStart: () => host.setSignalProtocolRelayBatching(true),
      onBatchEnd: () => host.setSignalProtocolRelayBatching(false),
    }
  );
}

/**
 * Start the receive queue. After its resume, start the retry request
 * lifecycle.
 */
export function startRetryRequests(
host: ClientCoreHost
): void {
  void host.receiveQueue.start(() => startRetryLifecycle(host));
}

/**
 * Start the retry request scheduler, the resend job driver and the send
 * driver, each with a pass in the background. Each relay transition to
 * connected runs the resend jobs and the send driver again until stop().
 * On a store with no `listMetadataKeys`, the send driver logs one line and
 * stays disabled, with no subscription. The key transparency checks start
 * with them.
 */
function startRetryLifecycle(
host: ClientCoreHost
): void {
  host.retryLifecycleStarted = true;
  host.keyTransparency?.start();
  void host.retryRequests.start();
  host.groupFetcher?.start().catch((error: unknown) => {
    host.logger.warn('The group fetcher failed to start', {
      category: 'E2EE',
      data: { behavior: 'GROUP_FETCH_START_FAILED', error: (error as Error).message },
    });
  });
  void host.groupKeySync?.start();
  void host.resendJobs.start();
  const signalProtocolRelay = host.signalProtocolRelay;
  if (host.resendJobsOnConnect === undefined && signalProtocolRelay) {
    host.resendJobsOnConnect = signalProtocolRelay.subscribeRelayConnectionState((connection) => {
      if (connection.state === 'connected') void host.resendJobs.start();
    });
  }
  void host.sendIntents.start();
  if (host.sendDriverOnConnect === undefined && signalProtocolRelay && host.sendIntents.enabled) {
    host.sendDriverOnConnect = signalProtocolRelay.subscribeRelayConnectionState((connection) => {
      if (connection.state === 'connected') void host.sendIntents.start();
    });
  }
}

/** Tell the content adapter that a relay batch starts or ends. */
export function setSignalProtocolRelayBatching(
host: ClientCoreHost,
active: boolean
): void {
  host.contentAdapter.setRelayBatching?.(active);
}

/**
 * Stop the relay subscription
 *
 * Pauses message processing via the relay subscription without destroying
 * DefaultSignalProtocolClient state. startRelaySubscription() restarts the subscription.
 *
 * Use this when the app backgrounds to let the background task handle messages.
 * Resume when the app foregrounds for real-time message delivery.
 *
 * @see SignalProtocolClient.stopRelaySubscription
 */
export function stopRelaySubscription(
host: ClientCoreHost
): void {
  // Send the batched delivery receipts before unsubscribing. During the
  // hold, stop() sends the batches that wait at each of its flushes and
  // drops a batch made after its last flush.
  if (!host.signalRelaySubscriptionState.receiptAccumulator.held) {
    host.flushPendingDeliveryReceipts();
  }

  if (host.signalProtocolRelayUnsubscribe) {
    host.signalProtocolRelayUnsubscribe();
    host.signalProtocolRelayUnsubscribe = undefined;
    host.logger.debug('Relay subscription stopped', {
      category: 'E2EE',
      data: { userId: host.userId, deviceId: host.deviceId },
    });
  }
}

/**
 * Send delivery receipt to original sender (all devices)
 *
 * Per Signal Protocol, after successfully decrypting a message, the recipient
 * sends a delivery receipt back to the sender. The receipt identifies messages
 * by their timestamps (not sequence numbers).
 *
 * Multi-device: fans out to all known devices for the sender.
 *
 * @param recipientUserId - The sender's user ID (we are receipting TO them)
 * @param timestamps - Array of message timestamps that have been delivered
 * @param ctx - Client context, whose hooks run through the relay work of the send
 *
 * A failed send rejects and makes no retry of its own: the receive queue
 * keeps the receive in `receipt-due` and sends again. A send that the
 * Relay refused rejects with ReceiptSendTerminalError, and the queue
 * completes the receive with no receipt.
 */
export async function sendDeliveryReceipt(
host: ClientCoreHost,
recipientUserId: string,
  timestamps: number[],
  ctx: SignalProtocolClientContext = receiptContext(host)
): Promise<void> {
  return MessageOps.sendReceipt(ctx, recipientUserId, timestamps, ReceiptType.DELIVERY, {
    report: true,
  });
}

/**
 * Send read receipt to original message sender (all devices)
 *
 * Called when the user views messages in a conversation.
 * Similar to delivery receipts but indicates message was actually read.
 *
 * Respects SDK privacy settings: if the configuration disables read receipts,
 * this method returns early without sending.
 *
 * @param recipientUserId - Original sender's user ID
 * @param timestamps - Server timestamps of the messages the user read
 */
export async function sendReadReceipt(
host: ClientCoreHost,
recipientUserId: string, timestamps: number[]
): Promise<void> {
  // Check privacy setting at protocol layer
  const enabled = await host.contentAdapter.areReadReceiptsEnabled();
  if (!enabled) {
    host.logger.debug('Read receipts disabled by user preference', {
      category: 'E2EE',
    });
    return;
  }

  return sendReceipt(host, recipientUserId, timestamps, ReceiptType.READ);
}

/**
 * Send viewed receipt to original message sender (all devices).
 *
 * Uses the same privacy gate as read receipts.
 */
export async function sendViewedReceipt(
host: ClientCoreHost,
recipientUserId: string, timestamps: number[]
): Promise<void> {
  const enabled = await host.contentAdapter.areReadReceiptsEnabled();
  if (!enabled) {
    host.logger.debug('Viewed receipts disabled by user preference', {
      category: 'E2EE',
    });
    return;
  }

  return sendReceipt(host, recipientUserId, timestamps, ReceiptType.VIEWED);
}

/**
 * Send typing indicator to conversation recipient
 *
 * Delegates to MessageOps.sendTypingIndicator for implementation.
 */
export async function sendTypingIndicator(
host: ClientCoreHost,
recipientUserId: string,
  recipientDeviceId: number,
  conversationId: string,
  action: TypingAction,
  groupId?: string
): Promise<void> {
  return MessageOps.sendTypingIndicator(
    host.ctx,
    recipientUserId,
    recipientDeviceId,
    conversationId,
    action,
    groupId
  );
}

/**
 * Client context of a receipt send outside relay work, such as a read
 * receipt that the app sends. It carries the stop signal of the tracker,
 * so the next stop() clears the retry timer of the send. stop() does not
 * wait for the send.
 */
function receiptContext(
host: ClientCoreHost
): SignalProtocolClientContext {
  return { ...host.ctx, stopSignal: host.state.signalRelayWork.stopSignal };
}

/**
 * Internal method to send receipt (delivery or read)
 *
 * Delegates to MessageOps.sendReceipt for implementation. The context
 * carries the stop signal of the tracker, so the next stop() clears the
 * retry timer of the send.
 */
async function sendReceipt(
host: ClientCoreHost,
recipientUserId: string,
  timestamps: number[],
  type: ReceiptType,
  ctx: SignalProtocolClientContext = receiptContext(host)
): Promise<void> {
  return MessageOps.sendReceipt(ctx, recipientUserId, timestamps, type);
}

/**
 * Handle incoming delivery/read receipt and clean up MessageRecords
 *
 * Delegates to MessageOps.handleDeliveryReceipt for implementation.
 */
export async function handleDeliveryReceipt(
host: ClientCoreHost,
envelope: Envelope,
  receipt: ParsedReceiptContent | null,
  ctx: SignalProtocolClientContext = host.ctx
): Promise<void> {
  return MessageOps.handleDeliveryReceipt(ctx, envelope, receipt);
}

/**
 * Handle incoming typing indicator
 *
 * Delegates to MessageOps.handleTypingIndicator for implementation.
 */
export async function handleTypingIndicator(
host: ClientCoreHost,
envelope: Envelope,
  typing: ParsedTypingContent | null,
  ctx: SignalProtocolClientContext = host.ctx
): Promise<void> {
  return MessageOps.handleTypingIndicator(ctx, envelope, typing);
}

/**
 * Mark a message as read/delivered
 *
 * Signals to the server that the message was successfully received
 * and processed. Server may delete the message based on privacy settings.
 *
 * @param messageId - The message ID from SendResult
 *
 * @example
 * ```typescript
 * // After processing received message
 * await signal.markAsRead(envelope.id);
 * ```
 */
export async function markAsRead(
host: ClientCoreHost,
messageId: string
): Promise<void> {
  if (!host.signalProtocolRelay) {
    throw new EncryptionError(
      'Relay server not configured',
      EncryptionErrorCode.INITIALIZATION_FAILED
    );
  }

  await host.signalProtocolRelay.markDelivered(messageId);

  host.logger.debug('Message marked as read', {
    category: 'E2EE',
    data: { messageId },
  });
}

/**
 * Mark a message as delivered, silently ignoring errors.
 *
 * Used when discarding undecryptable messages (IMPLICIT content, stale prekeys)
 * to prevent them from reappearing in the queue.
 *
 * @param envelopeId - The envelope ID to mark as delivered
 * @param options - Decryption options containing optional markDelivered callback
 */
export async function markMessageDeliveredSilently(
host: ClientCoreHost,
envelopeId: string | undefined,
  options?: { markDelivered?: (id: string) => Promise<void> }
): Promise<void> {
  if (!envelopeId) return;

  if (host.signalProtocolRelay?.markDelivered) {
    await host.signalProtocolRelay.markDelivered(envelopeId).catch((_error) => {
      host.logger.warn('Failed to mark delivered', {
        category: 'E2EE',
        data: { envelopeId },
      });
    });
  } else if (options?.markDelivered) {
    await options.markDelivered(envelopeId).catch((_error) => {
      host.logger.warn('Failed to mark delivered', {
        category: 'E2EE',
        data: { envelopeId },
      });
    });
  }
}

/**
 * Internal: Send SESAME retry request for failed decryption.
 *
 * Uses relay if available, otherwise falls back to options callback.
 * Called automatically by processIncomingEnvelope on retryable errors.
 *
 * @param envelope - The failed message envelope
 * @param error - The decryption error
 * @param family - The retry family of the delivered envelope
 * @param fingerprint - The fingerprint of the delivered envelope
 * @param options - Optional transport callbacks (for background without relay)
 */
export async function sendRetryRequestInternal(
host: ClientCoreHost,
envelope: IncomingEnvelope,
  error: Error,
  family: RetryFamilyReceive,
  fingerprint: string | undefined,
  options?: ProcessEnvelopeOptions
): Promise<void> {
  return RetryOps.sendRetryRequestInternal(
    host.ctx as RetryOps.RetryContext,
    envelope,
    error,
    host.rateLimitState,
    { forcePreKeyRotation: () => host.regeneratePreKeysWithFreshIds() },
    host.retryConfig,
    family,
    fingerprint,
    options
  );
}

// ============================================================================
// HOOK REGISTRATION (For post-construction hook registration)
// ============================================================================

/**
 * Register a hook callback after construction
 *
 * Enables dependency injection patterns where callers register hooks
 * after the DefaultSignalProtocolClient exists. ServicesProvider uses this
 * to wire up ContentManager's decryption hook.
 *
 * @param name - The hook name to register
 * @param callback - The callback function to invoke
 *
 * @example
 * ```typescript
 * // In ServicesProvider: wire up ContentManager after creation
 * const signal = await DefaultSignalProtocolClient.create(userId, { storage, relay });
 * const content = new ContentManager({ db, signal });
 *
 * signal.registerHook('onMessageDecrypted', content.getDecryptionHook());
 * signal.startRelaySubscription(); // Now safe to start
 * ```
 *
 * @see SignalProtocolClient.registerHook
 */
export function registerHook<K extends keyof import('../contracts/event-hooks').SignalProtocolClientHooks>(
host: ClientCoreHost,
name: K,
  callback: NonNullable<import('../contracts/event-hooks').SignalProtocolClientHooks[K]>
): void {
  assertHookName(name);
  (host.hooks as Record<keyof SignalProtocolClientHooks, unknown>)[name] = callback;
  // Received content waits for this hook, or failed in the hook before.
  if (name === 'onMessageDecrypted') host.receiveQueue.retryFailedHooks();

  host.logger.debug('Hook registered', {
    category: 'E2EE',
    data: { hookName: name },
  });
}
