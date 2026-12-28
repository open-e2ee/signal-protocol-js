import type { Envelope, SignalProtocolRelayServer } from '../../remote/signal-relay/types';
import type { PreKeyBundle } from '../../keys';
import { EncryptionError, EncryptionErrorCode } from '../../types';
import { ContentHint } from '../../types/messages';
import { ProtocolAddress } from '../../types/address';
import { determineRetryReason, retryFailedEnvelope } from './retry-utils';
import { failedGroupOf } from './retry-terminal-recovery';
import { rethrowSignalProtocolRelayWorkStopped } from '../signal-relay-wire/signal-relay-work';
import { acknowledgesRetryRequest, requestRetryInFamily } from './retry-request-lifecycle';
import { retryRequestPost } from './retry-request-envelope';
import type { RetryFamilyReceive } from './retry-family';
import type { SignalProtocolClientContext, IncomingEnvelope, ProcessEnvelopeOptions } from '../contracts/types';
import type { SesameManager, SesameMessage, RetryRequest } from '../../internal/sesame/types';
import { isImplicitContentType, SIGNAL_PROTOCOL_CLIENT_CONSTANTS } from '../constants';
import { base64ToBytes } from '../../internal/crypto/utils';
import type { Base64 } from '../../types/utils';
import type { SenderKeyDistributionMessage } from '../../internal/protocol/sender-keys';
import type { GroupMembershipChecker } from '../groups/group-receive-authorization';
import type { RetryResendTarget } from '../../local/store/reliability';
import { createKeyedLocks } from '../../internal/concurrency/keyed-lock';

/**
 * Retry response state (passed by client, mutated in place)
 */
export interface RetryResponseState {
  /**
   * Retry responses per message: key = `${sessionId}:${failedTimestamp}`,
   * value = response count. The row of a logged group send counts its
   * resends instead, and that count survives a restart.
   */
  retryResponseCounts: Map<string, number>;
  /**
   * The groups with no source of current membership whose refused resend
   * the client logged, by raw group ID. Each is logged once.
   */
  refusedGroupResends: Set<string>;
}


/**
 * Extended context for retry operations (adds sesame and relay)
 */
export interface RetryContext extends SignalProtocolClientContext {
  sesameManager: SesameManager;
}


/**
 * The request attempt that a retry request envelope is: the failed envelope,
 * the retry ID of its request record and the ID of the request envelope.
 */
export type RetryRequestAttempt = Omit<RetryResendTarget, 'kind'>;


/**
 * The requesting device of an answer and the client timestamp of the
 * message that it asks for. A retry request is one. A resend job names the
 * same values from its logged entry.
 */
export type AnswerRequester = Pick<
  RetryRequest,
  'requesterUserId' | 'requesterDeviceId' | 'failedTimestamp'
> &
  Partial<Pick<RetryRequest, 'reason'>>;


/** One resend job of a store runs at a time in this process. */
export const resendJobLocks = createKeyedLocks();


/**
 * The ID of the resend job of one logged send for one request envelope. A
 * redelivery of the request envelope names the same job.
 */
export function resendJobId(requestEnvelopeId: string, clientMessageId: string): string {
  return `${requestEnvelopeId}:${clientMessageId}`;
}


/**
 * Callbacks for operations that need to delegate back to SignalProtocolClient
 */
export interface RetryCallbacks {
  /** Archive a session (for orphaned session handling) */
  archiveSession: (address: ProtocolAddress) => Promise<void>;
  /** Establish a new session with prekey bundle */
  establishSession: (address: ProtocolAddress, bundle: PreKeyBundle) => Promise<void>;
  /**
   * Encrypt content for one device of a user and post it to that device
   * only. The send makes no sent-sync transcript. With a retry target, the
   * sender keeps one resend record for the device and the failed envelope.
   * A call for the request attempt and the kind of that record posts its
   * stored bytes again under their own ID. A call for another request
   * attempt or kind encrypts once under its own attempt ID, and the resend
   * takes the attempt number of the request. When the Relay refuses the
   * stored bytes as expired, the record is marked acceptance-unknown, and
   * nothing more posts under that ID: no new encryption replaces it. Null
   * content posts only a stored attempt. It returns false when null content
   * posted no stored bytes in this call. It returns true when the stored
   * bytes posted, or when content exists and the stored attempt has unknown
   * acceptance, and then nothing posts.
   */
  resend: (
    userId: string,
    deviceId: number,
    content: string | null,
    options: {
      timestamp: number;
      contentHint?: ContentHint;
      retry?: RetryResendTarget;
      /**
       * The own sender key of the raw group that the content carries. When
       * the Relay accepts the encryption that carries it, the sender records
       * a handoff row of that key for the device.
       */
      senderKeyHandoff?: { groupId: string; senderKeyId: string; generation: number };
    }
  ) => Promise<boolean>;
  /** Generate replacement prekeys and upload their public material. */
  forcePreKeyRotation: () => Promise<void>;
  /** The current membership of a user in a group, before group content goes to it again. */
  groupMembership: GroupMembershipChecker;
  /**
   * The group of the group send that this client sent to the user at this
   * client timestamp, if any.
   */
  findSentGroupId: (userId: string, clientTimestamp: number) => Promise<string | undefined>;
  /**
   * The current sender-key distribution of this device for a group, with
   * the raw group ID, or null when the device has no sender key for it.
   */
  currentGroupDistribution: (
    groupId: string
  ) => Promise<{ groupId: string; distribution: SenderKeyDistributionMessage } | null>;
  /**
   * Delete the sender-key handoff rows of one device in one group, so the
   * next group send gives the current key to that device. It returns true
   * when a row was deleted.
   */
  invalidateSenderKeyHandoff: (
    groupId: string,
    device: { userId: string; deviceId: number }
  ) => Promise<boolean>;
}


/**
 * Configuration constants for retry operations
 */
export interface RetryConfig {
  /** Debounce interval for forced prekey rotations in ms */
  keyRotationDebounceMs: number;
}


// Max 10 retry requests per sender per 3-hour window
export const MAX_RETRY_REQUESTS_PER_SENDER = 10;

export const RETRY_REQUEST_WINDOW_MS = 3 * 60 * 60 * 1000; // 3 hours


/**
 * State for receiver-side retry rate limiting.
 * Uses reset-if-idle struct instead of sliding window.
 */
export interface RetryRateLimitState {
  /** LRU-evicted map: senderId → {count, lastReceivedTime}. */
  retryRateLimitCounts: Map<string, { count: number; lastReceivedTime: number }>;
  /** Timestamp of last forced prekey rotation (for debounce) */
  lastPreKeyRotationTime: number;
}


const MAX_RATE_LIMIT_ENTRIES = 100;


/**
 * Check receiver-side retry rate limit for a sender.
 * Returns true if the request is allowed, false if rate-limited.
 *
 * Reset-if-idle struct with LRU eviction.
 */
export function checkRetryRateLimit(
  rateLimitState: RetryRateLimitState,
  senderId: string,
  now: number = Date.now()
): boolean {
  const entry = rateLimitState.retryRateLimitCounts.get(senderId);

  if (entry) {
    // Reset the count after a full idle window.
    if (now - entry.lastReceivedTime > RETRY_REQUEST_WINDOW_MS && entry.count > 0) {
      entry.count = 0;
    }

    // Increment before checking so exactly ten requests remain allowed.
    entry.count++;
    // Update blocked requests too so sustained abuse cannot reset the window.
    entry.lastReceivedTime = now;

    // Move the entry to the newest position in Map iteration order.
    rateLimitState.retryRateLimitCounts.delete(senderId);
    rateLimitState.retryRateLimitCounts.set(senderId, entry);

    if (entry.count > MAX_RETRY_REQUESTS_PER_SENDER) {
      return false;
    }
    return true;
  }

  // New sender. Evict least-recently-used entry if at capacity
  if (rateLimitState.retryRateLimitCounts.size >= MAX_RATE_LIMIT_ENTRIES) {
    const oldestKey = rateLimitState.retryRateLimitCounts.keys().next().value;
    if (oldestKey) rateLimitState.retryRateLimitCounts.delete(oldestKey);
  }

  rateLimitState.retryRateLimitCounts.set(senderId, { count: 1, lastReceivedTime: now });
  return true;
}


/**
 * Default configuration values
 */
export const DEFAULT_RETRY_CONFIG: RetryConfig = {
  keyRotationDebounceMs: SIGNAL_PROTOCOL_CLIENT_CONSTANTS.KEY_ROTATION_DEBOUNCE_MS,
};


/**
 * Mark a message as delivered silently (without throwing on failure)
 */
async function markMessageDeliveredSilently(
  messageId: string | undefined,
  signalProtocolRelay: SignalProtocolRelayServer | undefined,
  logger: RetryContext['logger'],
  options?: ProcessEnvelopeOptions
): Promise<void> {
  if (!messageId) return;

  try {
    if (signalProtocolRelay?.markDelivered) {
      await signalProtocolRelay.markDelivered(messageId);
    } else if (options?.markDelivered) {
      await options.markDelivered(messageId);
    }
  } catch (error) {
    logger.warn('Failed to mark message as delivered silently', {
      category: 'E2EE',
      data: { messageId, error: (error as Error).message },
    });
  }
}


/**
 * Get session key string from userId and deviceId
 */
export function getSessionKey(userId: string, deviceId: number): string {
  return `${userId}:${deviceId}`;
}


/**
 * Send retry request for failed decryption (internal)
 *
 * Sends a `retry_request` envelope to the failed sender device through the
 * relay. Without a relay, it gives the envelope to the options callback.
 * Handles IMPLICIT content type discarding, rate limiting, and stale prekey rotation.
 * An envelope without an identified sender, or from the local device, gets
 * one warn line and no request. The request is stored under the failed
 * envelope ID before its post, and the request record then owns it, as
 * `requestRetryInFamily` tells. A redelivery of the failed envelope posts
 * nothing. A failed resend or null message asks again for its failed
 * envelope through the retry family, whatever its content hint. A member
 * that fails with an error that is not retryable posts nothing here, and its
 * redelivery on the pull path asks again.
 *
 * @param ctx - Retry context with dependencies
 * @param envelope - The failed message envelope
 * @param error - The decryption error
 * @param rateLimitState - State for rate limiting (mutated in place)
 * @param callbacks - Callbacks for operations needing SignalProtocolClient
 * @param config - Configuration constants
 * @param family - The retry family of the envelope
 * @param fingerprint - The fingerprint of the envelope as the Relay delivered
 *   it, before any unseal. The stored request binds to it.
 * @param options - Optional transport callbacks (for background without relay)
 */
export async function sendRetryRequestInternal(
  ctx: RetryContext,
  envelope: IncomingEnvelope,
  error: Error,
  rateLimitState: RetryRateLimitState,
  callbacks: Pick<RetryCallbacks, 'forcePreKeyRotation'>,
  config: RetryConfig,
  family: RetryFamilyReceive,
  fingerprint: string | undefined,
  options?: ProcessEnvelopeOptions
): Promise<void> {
  try {
    // Implicit messages (typing indicators, receipts) do not store MessageRecords -
    // retry would always fail. The Signal Protocol behavior is to discard it.
    if (family.member === undefined && isImplicitContentType(envelope)) {
      ctx.logger.debug('Skipping retry request for protocol message (IMPLICIT)', {
        category: 'E2EE',
        data: {
          messageType: envelope.messageType,
          timestamp: envelope.timestamp,
          behavior: 'IMPLICIT_DISCARD',
        },
      });

      await markMessageDeliveredSilently(envelope.id, ctx.relay, ctx.logger, options);
      return;
    }

    // An anonymous envelope names no device to ask.
    if (!envelope.senderUserId || !(envelope.senderDeviceId >= 1)) {
      ctx.logger.warn('No retry request for a failed envelope without an identified sender', {
        category: 'E2EE',
        data: {
          envelopeId: envelope.id,
          messageType: envelope.messageType,
          behavior: 'RETRY_REQUEST_SKIP',
        },
      });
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
      return;
    }

    const retryReason = determineRetryReason(error);

    // Send via relay (foreground) or callback (background)
    const signalProtocolRelay = ctx.relay;
    // The seal also applies to the background callback. With no relay it
    // has no anonymous delivery, so the request goes identified only when
    // the sealed sender delivery mode permits it.
    const sendIdentified = signalProtocolRelay
      ? (request: Envelope) => signalProtocolRelay.send(request)
      : options?.sendRetryRequest;
    const send =
      sendIdentified &&
      retryRequestPost(
        ctx.sealRetryRequest,
        signalProtocolRelay,
        sendIdentified,
        ctx.recipientRegistrationId,
        (userId, deviceId) => ctx.refreshStaleSession?.(ctx, userId, deviceId) ?? Promise.resolve(false)
      );
    const createRequest = async (senderKey: boolean): Promise<RetryRequest> => {
      // Rotate before sending a retry request for a stale-prekey failure.
      const isStalePreKeyIndicator =
        error instanceof EncryptionError &&
        (error.code === EncryptionErrorCode.PREKEY_NOT_FOUND ||
          (error.code === EncryptionErrorCode.DECRYPTION_FAILED &&
            envelope.messageType === 'prekey_bundle'));

      if (isStalePreKeyIndicator) {
        // Debounce to prevent excessive rotations
        const now = Date.now();
        const timeSinceLastRotation = now - rateLimitState.lastPreKeyRotationTime;

        if (timeSinceLastRotation > config.keyRotationDebounceMs || timeSinceLastRotation < 0) {
          const previousRotationTime = rateLimitState.lastPreKeyRotationTime;
          try {
            if (ctx.relay) {
              rateLimitState.lastPreKeyRotationTime = now;
              await callbacks.forcePreKeyRotation();
              rateLimitState.lastPreKeyRotationTime = Date.now();
              ctx.logger.info('Forced prekey rotation before retry (relay)', { category: 'E2EE', data: { errorCode: (error as EncryptionError).code } });
            } else if (options?.forcePreKeyRotation) {
              rateLimitState.lastPreKeyRotationTime = now;
              await options.forcePreKeyRotation();
              rateLimitState.lastPreKeyRotationTime = Date.now();
              ctx.logger.info('Forced prekey rotation before retry (callback)', { category: 'E2EE', data: { errorCode: (error as EncryptionError).code } });
            } else {
              ctx.logger.warn('Cannot force prekey rotation: no relay or callback available', { category: 'E2EE', data: { errorCode: (error as EncryptionError).code } });
            }
          } catch (rotationError) {
            rateLimitState.lastPreKeyRotationTime = previousRotationTime;
            ctx.logger.warn('Failed to force prekey rotation before retry', { category: 'E2EE', data: { error: (rotationError as Error).message } });
          }
        } else {
          ctx.logger.debug('Skipping prekey rotation (debounced)', {
            category: 'E2EE',
            data: {
              timeSinceLastRotationMs: timeSinceLastRotation,
              debounceMs: config.keyRotationDebounceMs,
            },
          });
        }
      }

      // Create SesameMessage for sesameManager
      let failedCiphertext: Uint8Array<ArrayBufferLike> = new Uint8Array();
      try {
        // A seal that fails to open gives no ratchet key.
        if (envelope.messageType !== 'unidentified_sender') {
          failedCiphertext = base64ToBytes(envelope.ciphertext as Base64);
        }
      } catch {
        // Keep empty ciphertext for malformed envelopes. The retry request still proceeds.
      }

      const failedMessage: SesameMessage = {
        senderUserId: envelope.senderUserId,
        senderDeviceId: envelope.senderDeviceId,
        recipientUserId: ctx.userId,
        recipientDeviceId: ctx.deviceId,
        sessionId: `${envelope.senderUserId}:${envelope.senderDeviceId}`,
        // Used to extract sender ratchet key for SDK retry validation.
        ciphertext: failedCiphertext,
        isInitiating: envelope.messageType === 'prekey_bundle',
        initHeader: null,
        timestamp: envelope.timestamp,
      };

      // Create retry request via SesameManager
      return ctx.sesameManager.createRetryRequest(failedMessage, retryReason, { senderKey });
    };
    const outcome = await requestRetryInFamily(family, fingerprint, {
      storage: ctx.storage,
      logger: ctx.logger,
      hooks: ctx.hooks,
      local: { userId: ctx.userId, deviceId: ctx.deviceId },
      senderUserId: envelope.senderUserId,
      senderDeviceId: envelope.senderDeviceId,
      // Receiver-side rate limiting. A failed envelope with a request record
      // spends nothing, as `requestRetryInFamily` tells.
      allow: () => checkRetryRateLimit(rateLimitState, envelope.senderUserId),
      windowMs: RETRY_REQUEST_WINDOW_MS,
      send,
      failedEnvelope: await retryFailedEnvelope(ctx.storage, envelope),
      createRequest,
      schedule: ctx.scheduleRetryRequest,
      groupId: failedGroupOf(error),
      reset: ctx.retryTerminalReset?.(ctx),
    });
    if (outcome === 'posted' || outcome === 'pending') {
      ctx.logger.info('Sent retry request for failed decryption', {
        category: 'E2EE',
        data: {
          sender: `${envelope.senderUserId}:${envelope.senderDeviceId}`,
          timestamp: envelope.timestamp,
          reason: retryReason,
          outcome,
        },
      });
    }
    // The record of the failed envelope owns its request, so the envelope
    // is acknowledged. A member is acknowledged only when its request
    // attempt is posted, waiting (nothing to post), or ended: a deferred
    // member asks again on its redelivery after the rate limit window.
    if (!acknowledgesRetryRequest(outcome, family.member !== undefined)) return;

    // Mark failed message as delivered so it does not reappear
    if (ctx.relay?.markDelivered) {
      await ctx.relay.markDelivered(envelope.id).catch((err) => {
        ctx.logger.warn('Failed to mark message delivered after retry request (relay)', {
          category: 'E2EE',
          data: { messageId: envelope.id, error: (err as Error).message },
        });
      });
    } else if (options?.markDelivered) {
      await options.markDelivered(envelope.id).catch((err) => {
        ctx.logger.warn('Failed to mark message delivered after retry request (callback)', {
          category: 'E2EE',
          data: { messageId: envelope.id, error: (err as Error).message },
        });
      });
    }
  } catch (retryError) {
    rethrowSignalProtocolRelayWorkStopped(retryError);
    ctx.logger.warn('Failed to send retry request', {
      category: 'E2EE',
      data: { error: (retryError as Error).message },
    });
  }
}
