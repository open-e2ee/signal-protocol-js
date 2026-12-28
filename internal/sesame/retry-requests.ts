/**
 * SESAME retry request creation and lifecycle handling.
 *
 * Implements SESAME Specification Section 4.1 (retry validation) and
 * Signal DecryptionErrorMessage ratchet-key verification.
 */

import { utf8Decode } from '../platform';
import type { Logger } from '../../logger';
import type { MessageRecordStore } from '../../local/store';
import type { SessionState } from '../../types/session';
import { base64ToBytes, bytesToBase64 } from '../crypto/utils';
import type { Base64 } from '../../types/utils';
import { deserializePublicKey } from '../crypto/key-prefix';
import {
  parsePreKeySignalProtocolMessageEnvelope,
  decodePreKeySignalProtocolMessage,
  parseSignalProtocolMessageEnvelope,
  decodeSignalProtocolMessage,
} from '../encoding/proto';
import {
  type UserID,
  type DeviceID,
  type SesameMessage,
  type RetryRequest,
  RetryReason,
  type SesameConfig,
  SesameError,
  type RetryResult,
  type RetryHandlingOptions,
} from './types';

export interface SesameRetryContext {
  readonly config: SesameConfig;
  readonly localUserId: UserID | null;
  readonly localDeviceId: DeviceID | null;
  readonly messageRecordStore: MessageRecordStore | null;
  readonly logger: Required<Logger>;
  getActiveSession(userId: UserID, deviceId: DeviceID): Promise<SessionState | null>;
  archiveSessionForDevice(userId: UserID, deviceId: DeviceID): Promise<void>;
}

/**
 * Extract sender ratchet key from failed message ciphertext for retry requests.
 *
 * Retry metadata includes the sender ratchet key for one-to-one
 * SignalProtocolMessage/PreKeySignalProtocolMessage failures and omits it for
 * sender-key messages.
 *
 * The failed message holds the stored wire form of the ciphertext: the
 * UTF-8 bytes of the base64 text of the framed message. A sealed or
 * malformed ciphertext gives no key.
 */
export function extractRetryRatchetKey(wire: Uint8Array): string | undefined {
  if (wire.length < 2) {
    return undefined;
  }

  try {
    const ciphertext = base64ToBytes(utf8Decode(wire) as Base64);
    let signalMessageProtobuf: Uint8Array;
    const firstTag = ciphertext[1];
    const isPreKey = firstTag === 0x08 || firstTag === 0x12;

    if (isPreKey) {
      const { protobufBytes: outerProto } = parsePreKeySignalProtocolMessageEnvelope(ciphertext);
      const preKeyFields = decodePreKeySignalProtocolMessage(outerProto);
      const { protobufBytes: innerProto } = parseSignalProtocolMessageEnvelope(preKeyFields.message);
      signalMessageProtobuf = innerProto;
    } else {
      const { protobufBytes } = parseSignalProtocolMessageEnvelope(ciphertext);
      signalMessageProtobuf = protobufBytes;
    }

    const signalFields = decodeSignalProtocolMessage(signalMessageProtobuf);
    if (!signalFields.ratchetKey?.length) {
      return undefined;
    }

    const ratchetKeyRaw =
      signalFields.ratchetKey.length === 33
        ? deserializePublicKey(signalFields.ratchetKey)
        : signalFields.ratchetKey;

    return bytesToBase64(ratchetKeyRaw);
  } catch {
    return undefined;
  }
}

/**
 * Create a retry request for a failed message.
 */
export async function createSesameRetryRequest(
  ctx: SesameRetryContext,
  failedMessage: SesameMessage,
  reason: RetryReason,
  options?: { senderKey?: boolean }
): Promise<RetryRequest> {
  if (!ctx.config.enableRetryRequests) {
    throw new SesameError('Retry requests are disabled in configuration', 'RETRY_DISABLED');
  }

  if (!ctx.localUserId || !ctx.localDeviceId) {
    throw new SesameError('DefaultSesameManager not initialized', 'NOT_INITIALIZED');
  }

  // Require timestamp for retry request
  // Client timestamp is the primary identifier for message lookup
  if (failedMessage.timestamp === undefined) {
    throw new SesameError(
      'Cannot create retry request: message has no timestamp',
      'MISSING_TIMESTAMP'
    );
  }

  // A sender-key ciphertext has no ratchet key, and its bytes can parse as
  // one. A request without a ratchet key names a sender-key failure.
  const ratchetKey = options?.senderKey
    ? undefined
    : extractRetryRatchetKey(failedMessage.ciphertext);

  const retryRequest: RetryRequest = {
    requesterUserId: ctx.localUserId,
    requesterDeviceId: ctx.localDeviceId,
    originalSenderUserId: failedMessage.senderUserId,
    originalSenderDeviceId: failedMessage.senderDeviceId,
    // Primary identifier: client timestamp
    failedTimestamp: failedMessage.timestamp,
    timestamp: Date.now(),
    reason,
    ...(ratchetKey !== undefined && { ratchetKey }),
  };

  ctx.logger.debug('SESAME: Created retry request', {
    category: 'E2EE',
    data: {
      operation: 'sesame-retry-request',
      reason,
      failedTimestamp: failedMessage.timestamp,
      originalSender: `${failedMessage.senderUserId}:${failedMessage.senderDeviceId}`,
      hasRatchetKey: ratchetKey !== undefined,
    },
  });

  return retryRequest;
}

/**
 * Handle an incoming retry request from a recipient who failed to decrypt.
 */
export async function handleSesameRetryRequest(
  ctx: SesameRetryContext,
  retryRequest: RetryRequest,
  options?: RetryHandlingOptions
): Promise<RetryResult> {
  if (!ctx.config.enableRetryRequests) {
    throw new SesameError('Retry requests are disabled in configuration', 'RETRY_DISABLED');
  }

  if (!ctx.localUserId || !ctx.localDeviceId) {
    throw new SesameError('DefaultSesameManager not initialized', 'NOT_INITIALIZED');
  }

  // Validate retry request is addressed to this device
  if (
    retryRequest.originalSenderUserId !== ctx.localUserId ||
    retryRequest.originalSenderDeviceId !== ctx.localDeviceId
  ) {
    throw new SesameError('Retry request not addressed to this device', 'WRONG_RETRY_DEVICE');
  }

  const requesterUserId = retryRequest.requesterUserId;
  const requesterDeviceId = retryRequest.requesterDeviceId;

  const lifecycleOnly = options?.skipMessageRecordValidation === true;

  if (!lifecycleOnly) {
    // Validate the message corresponds to one we actually sent.
    // This prevents attackers from forging retry requests to force session renegotiation.
    // Per SESAME spec §4.1: message existence MUST be verified before processing retries.
    if (!ctx.messageRecordStore) {
      ctx.logger.warn('SESAME: Retry request rejected - no MessageRecordStore configured', {
        category: 'SECURITY',
        data: { requester: `${requesterUserId}:${requesterDeviceId}` },
      });
      return {
        action: 'NO_ACTION',
        requiresNewSession: false,
        requiresUserVerification: false,
        reason: 'MessageRecordStore not configured - cannot validate retry request.',
      };
    }

    // Scope the original-message lookup to the requesting device so one
    // device cannot trigger a resend intended for another.
    const requesterSessionId = `${requesterUserId}:${requesterDeviceId}`;
    const originalMessage = await ctx.messageRecordStore.getMessageRecord(
      requesterSessionId,
      retryRequest.failedTimestamp
    );

    if (!originalMessage) {
      ctx.logger.warn('SESAME: Retry request for unknown message', {
        category: 'SECURITY',
        data: {
          requester: `${requesterUserId}:${requesterDeviceId}`,
          failedTimestamp: retryRequest.failedTimestamp,
        },
      });
      return {
        action: 'NO_ACTION',
        requiresNewSession: false,
        requiresUserVerification: false,
        reason: 'No message found for the specified timestamp.',
      };
    }
  } else {
    if (retryRequest.reason === RetryReason.DECRYPTION_FAILED) {
      const activeSession = await ctx.getActiveSession(requesterUserId, requesterDeviceId);
      const currentRatchetKey = activeSession?.DHs?.publicKey as string | undefined;

      // Two Signal clients reset a session on retry only if the ratchet
      // key from DecryptionErrorMessage matches the current active session.
      if (
        !retryRequest.ratchetKey ||
        !currentRatchetKey ||
        currentRatchetKey !== retryRequest.ratchetKey
      ) {
        ctx.logger.warn('SESAME: Lifecycle-only retry rejected due to ratchet key mismatch', {
          category: 'SECURITY',
          data: {
            requester: `${requesterUserId}:${requesterDeviceId}`,
            hasRetryRatchetKey: retryRequest.ratchetKey !== undefined,
            hasActiveRatchetKey: currentRatchetKey !== undefined,
          },
        });
        return {
          action: 'NO_ACTION',
          requiresNewSession: false,
          requiresUserVerification: false,
          reason:
            'Retry ratchet key did not match active session; skipping lifecycle-only session reset.',
        };
      }
    }

    ctx.logger.info('SESAME: Handling retry request in lifecycle-only mode', {
      category: 'E2EE',
      data: {
        requester: `${requesterUserId}:${requesterDeviceId}`,
        failedTimestamp: retryRequest.failedTimestamp,
        reason: retryRequest.reason,
      },
    });
  }

  ctx.logger.info('SESAME: Handling retry request (lifecycle)', {
    category: 'E2EE',
    data: {
      operation: 'sesame-handle-retry',
      reason: retryRequest.reason,
      requester: `${requesterUserId}:${requesterDeviceId}`,
      failedTimestamp: retryRequest.failedTimestamp,
      localSender: `${ctx.localUserId}:${ctx.localDeviceId}`,
    },
  });

  // Based on the retry reason, take appropriate action
  switch (retryRequest.reason) {
    case RetryReason.NO_SESSION:
      // Requester has no session - archive our session and signal that a
      // new session is needed. The caller should establish a new session
      // and resend the message.
      await ctx.archiveSessionForDevice(requesterUserId, requesterDeviceId);
      ctx.logger.info('SESAME: Session archived due to NO_SESSION retry request', {
        category: 'E2EE',
        data: {
          requester: `${requesterUserId}:${requesterDeviceId}`,
          failedTimestamp: retryRequest.failedTimestamp,
        },
      });
      return {
        action: 'SESSION_ARCHIVED',
        requiresNewSession: true,
        requiresUserVerification: false,
        reason: 'Recipient has no session. Establish a new session and resend the message.',
      };

    case RetryReason.DECRYPTION_FAILED:
      // Requester could not decrypt - session is likely desynchronized
      // Archive our session so a new one will be established on next send
      await ctx.archiveSessionForDevice(requesterUserId, requesterDeviceId);
      ctx.logger.warn('SESAME: Session archived due to DECRYPTION_FAILED retry request', {
        category: 'E2EE',
        data: {
          requester: `${requesterUserId}:${requesterDeviceId}`,
          failedTimestamp: retryRequest.failedTimestamp,
        },
      });
      return {
        action: 'SESSION_ARCHIVED',
        requiresNewSession: true,
        requiresUserVerification: false,
        reason:
          'Decryption failed, session may be desynchronized. Establish a new session and resend.',
      };

    case RetryReason.SESSION_EXPIRED:
      // Requester's session is expired - same as NO_SESSION
      await ctx.archiveSessionForDevice(requesterUserId, requesterDeviceId);
      ctx.logger.info('SESAME: Session archived due to SESSION_EXPIRED retry request', {
        category: 'E2EE',
        data: {
          requester: `${requesterUserId}:${requesterDeviceId}`,
          failedTimestamp: retryRequest.failedTimestamp,
        },
      });
      return {
        action: 'SESSION_ARCHIVED',
        requiresNewSession: true,
        requiresUserVerification: false,
        reason: 'Recipient session expired. Establish a new session and resend the message.',
      };

    case RetryReason.STALE_DEVICE_LIST:
      // Requester has outdated device list - they should refresh
      // No local action needed on our side
      ctx.logger.debug('SESAME: STALE_DEVICE_LIST retry request - no local action needed', {
        category: 'E2EE',
        data: {
          requester: `${requesterUserId}:${requesterDeviceId}`,
        },
      });
      return {
        action: 'NO_ACTION',
        requiresNewSession: false,
        requiresUserVerification: false,
        reason: 'Recipient has stale device list. They should refresh and retry.',
      };

    case RetryReason.IDENTITY_KEY_MISMATCH:
      // Security issue - identity key changed
      // This requires user verification before proceeding
      ctx.logger.error('SESAME: IDENTITY_KEY_MISMATCH - potential security issue', {
        category: 'SECURITY',
        data: {
          requester: `${requesterUserId}:${requesterDeviceId}`,
          failedTimestamp: retryRequest.failedTimestamp,
        },
      });
      return {
        action: 'SECURITY_ALERT',
        requiresNewSession: false,
        requiresUserVerification: true,
        reason:
          'Identity key mismatch detected. User must verify safety numbers before proceeding.',
      };

    default:
      ctx.logger.warn('SESAME: Unknown retry reason', {
        category: 'E2EE',
        data: {
          reason: retryRequest.reason,
          requester: `${requesterUserId}:${requesterDeviceId}`,
        },
      });
      return {
        action: 'UNKNOWN',
        requiresNewSession: false,
        requiresUserVerification: false,
        reason: `Unknown retry reason: ${retryRequest.reason}`,
      };
  }
}
