/**
 * Retry Utility for Signal Protocol Operations
 *
 * Provides retry logic with exponential backoff for transient failures.
 * Distinguishes between retryable (network, timeout) and non-retryable (crypto) errors.
 *
 * This module is package-local on purpose. The Signal Protocol package must not
 * depend on the app retry layer.
 */

import { EncryptionErrorCode } from '../types';

/**
 * Signal Protocol retry configuration
 *
 * Uses the same parameter names as the unified retry module for consistency.
 */
export {};
export interface SignalProtocolRetryConfig {
  /** Maximum retries (not including initial attempt). Default: 2 (3 total attempts) */
  maxRetries?: number;
  /** Base delay in ms before first retry. Default: 1000 */
  baseDelay?: number;
  /** Enable jitter to prevent thundering herd. Default: true */
  enableJitter?: boolean;
  /** Maximum delay cap in ms. Default: 10000 */
  maxDelay?: number;
  /** Exponential backoff multiplier. Default: 2 */
  backoffMultiplier?: number;
  /** Operation name for logging */
  operationName?: string;
  /** Return false to end the retries at an error. Default: retry each retryable error */
  shouldRetry?: (error: Error) => boolean;
}

const SIGNAL_RETRY_CONFIG = {
  maxRetries: 2,
  baseDelay: 1000,
  maxDelay: 10000,
  backoffMultiplier: 2,
  enableJitter: true,
};

/**
 * Errors that should not be retried (terminal failures)
 *
 * The second group are session-establishment failures. They reach this
 * classifier because a failed device now surfaces its error from inside the
 * retry callback. A code that is permanent for the life of the request must be
 * listed here, or it is attempted three times for no benefit:
 *
 * - UNTRUSTED_IDENTITY and SIGNATURE_VERIFICATION_FAILED are security events.
 *   They want a safety-number check, not another attempt, and retrying only
 *   delays the signal reaching the caller.
 * - RECIPIENT_NOT_REGISTERED means the peer published no prekey bundle. That
 *   cannot become true between two attempts 500 ms apart.
 * - PREKEY_FETCH_RATE_LIMITED is the server defending against prekey drainage.
 *   Retrying into it is the one response guaranteed to make it worse.
 * - SESSION_LOCK_CONTENTION means that another writer holds an own session
 *   lock. Each attempt waits up to the lock timeout for that writer, so the
 *   caller decides when to try again.
 */
const NON_RETRYABLE_ERROR_CODES = new Set([
  EncryptionErrorCode.SESSION_CORRUPTED,
  EncryptionErrorCode.INVALID_PREKEY_BUNDLE,
  EncryptionErrorCode.INVALID_CIPHERTEXT,
  EncryptionErrorCode.DECRYPTION_FAILED,
  EncryptionErrorCode.ENCRYPTION_FAILED,
  EncryptionErrorCode.INVALID_SEND_TIMESTAMP,
  EncryptionErrorCode.SEND_ACCEPTANCE_UNKNOWN,
  EncryptionErrorCode.SEND_NEVER_ACCEPTED,
  EncryptionErrorCode.MESSAGE_DUPLICATE,
  EncryptionErrorCode.TOO_MANY_SKIPPED_MESSAGES,
  EncryptionErrorCode.REPLAY_DETECTED,
  EncryptionErrorCode.GROUP_MASTER_KEY_MISSING,
  EncryptionErrorCode.KEY_STORAGE_ERROR,
  EncryptionErrorCode.STORAGE_QUOTA_EXCEEDED,
  EncryptionErrorCode.SECRET_VAULT_REQUIRED,
  EncryptionErrorCode.LOCAL_STORE_KEY_LOST,
  EncryptionErrorCode.SECURE_RANDOM_UNAVAILABLE,
  EncryptionErrorCode.SIGNAL_PROTOCOL_RELAY_NAME_CONFLICT,

  EncryptionErrorCode.UNTRUSTED_IDENTITY,
  EncryptionErrorCode.IDENTITY_MISMATCH,
  EncryptionErrorCode.SIGNATURE_VERIFICATION_FAILED,
  EncryptionErrorCode.RECIPIENT_NOT_REGISTERED,
  EncryptionErrorCode.PREKEY_NOT_FOUND,
  EncryptionErrorCode.PREKEY_ROTATION_REQUIRED,
  EncryptionErrorCode.PREKEY_FETCH_RATE_LIMITED,
  EncryptionErrorCode.SESSION_LOCK_CONTENTION,
  EncryptionErrorCode.COUNTER_OVERFLOW,
  EncryptionErrorCode.INVALID_DH_KEY,
  EncryptionErrorCode.PQXDH_REQUIRED,
  EncryptionErrorCode.PQXDH_FAILED,
  EncryptionErrorCode.TRIPLE_RATCHET_REQUIRED,
  EncryptionErrorCode.SPQR_EPOCH_OUT_OF_RANGE,
  EncryptionErrorCode.SPQR_MESSAGE_JUMP_TOO_LARGE,
  EncryptionErrorCode.SPQR_COUNTER_OVERFLOW,
  EncryptionErrorCode.SPQR_INVALID_CIPHERTEXT,
  EncryptionErrorCode.SPQR_VERSION_MISMATCH,
  EncryptionErrorCode.SEALED_SENDER_AUTH_FAILED,
  EncryptionErrorCode.SEALED_SENDER_REQUIRED,
  EncryptionErrorCode.BINARY_BLOB_UNAVAILABLE,
  EncryptionErrorCode.SQLITE_ENGINE_UNAVAILABLE,
  EncryptionErrorCode.OPFS_UNAVAILABLE,
  EncryptionErrorCode.INVALID_STATE,
]);

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function calculateBackoffDelay(
  attempt: number,
  baseDelay: number,
  maxDelay: number,
  backoffMultiplier: number,
  enableJitter: boolean
): number {
  let delay = Math.min(baseDelay * Math.pow(backoffMultiplier, attempt), maxDelay);
  if (enableJitter) {
    delay -= Math.random() * delay * 0.25;
  }
  return Math.floor(delay);
}

function isNetworkError(error: unknown): boolean {
  if (!error) return false;
  const message = (error instanceof Error ? error.message : String(error)).toLowerCase();
  return [
    'network',
    'fetch',
    'connection',
    'timeout',
    'econnrefused',
    'enotfound',
    'enetunreach',
    'etimedout',
    'socket',
  ].some((pattern) => message.includes(pattern));
}

function isDatabaseLockError(error: unknown): boolean {
  if (!error) return false;
  const message = (error instanceof Error ? error.message : String(error)).toLowerCase();
  return (
    message.includes('lock') || message.includes('busy') || message.includes('database is locked')
  );
}

function isRaceConditionError(error: unknown): boolean {
  if (!error) return false;
  const message = (error instanceof Error ? error.message : String(error)).toLowerCase();
  return message.includes('race') || message.includes('concurrent') || message.includes('conflict');
}

/**
 * Check if an error is retryable for Signal Protocol operations
 *
 * Non-retryable:
 * - The eight codes in NON_RETRYABLE_ERROR_CODES (invalid prekey bundle,
 *   untrusted identity, and the rest)
 * - The Relay code UPGRADE_REQUIRED (HostedSignalProtocolRelayUpgradeRequiredError)
 * - The Relay code DEVICE_REVOKED (HostedSignalProtocolRelayDeviceRevokedError)
 * - An unknown device (HostedSignalProtocolRelayDeviceUnknownError)
 * - The Relay code DEVICE_LINK_REQUIRED: the account already has a device
 *
 * Retryable:
 * - Network/timeout errors
 * - Database lock errors
 * - Race condition errors
 * - Unknown errors (conservative approach)
 */
export function isRetryableError(error: Error): boolean {
  const code = 'code' in error ? (error as { code?: unknown }).code : undefined;

  // Check for encryption error codes
  if (typeof code === 'string' && NON_RETRYABLE_ERROR_CODES.has(code as EncryptionErrorCode)) {
    return false;
  }

  // The Relay no longer serves the protocol version of this SDK. Only a newer
  // SDK can send the request again.
  if (code === 'UPGRADE_REQUIRED') {
    return false;
  }

  // The Relay refuses this device for good. The error name identifies an
  // unknown device, because its code NOT_FOUND also names other failures.
  if (code === 'DEVICE_REVOKED' || error.name === 'HostedSignalProtocolRelayDeviceUnknownError') {
    return false;
  }

  // The account already has a device, so the Relay refuses each registration
  // of a new identity. The device must be linked from an active device, or
  // the account must be recovered.
  if (code === 'DEVICE_LINK_REQUIRED') {
    return false;
  }

  // Honor an explicit retryable: false flag on typed SDK/Relay errors.
  if ('retryable' in error && (error as { retryable?: unknown }).retryable === false) {
    return false;
  }

  // Network/timeout errors are retryable
  if (isNetworkError(error)) {
    return true;
  }

  // Database lock errors are retryable
  if (isDatabaseLockError(error)) {
    return true;
  }

  // Race condition errors are retryable
  if (isRaceConditionError(error)) {
    return true;
  }

  // Default: retry unknown errors (conservative approach)
  return true;
}

/**
 * Execute an operation with retry logic
 *
 * @param fn - Async function to execute
 * @param config - Retry configuration
 * @returns Result of the operation
 * @throws Last error if all retries fail
 *
 * @example
 * ```typescript
 * const result = await withRetry(
 *   async () => {
 *     return await fetchPreKeyBundle(userId);
 *   },
 *   { operationName: 'fetchPreKeyBundle', maxRetries: 2 }
 * );
 * ```
 */
export async function withRetry<T>(
  fn: () => Promise<T>,
  config: SignalProtocolRetryConfig = {}
): Promise<T> {
  const {
    maxRetries = SIGNAL_RETRY_CONFIG.maxRetries,
    baseDelay = SIGNAL_RETRY_CONFIG.baseDelay,
    enableJitter = SIGNAL_RETRY_CONFIG.enableJitter,
    maxDelay = SIGNAL_RETRY_CONFIG.maxDelay,
    backoffMultiplier = SIGNAL_RETRY_CONFIG.backoffMultiplier,
    operationName = 'unknown operation',
    shouldRetry = () => true,
  } = config;

  const clampedRetries =
    typeof maxRetries === 'number' && Number.isFinite(maxRetries)
      ? Math.max(0, Math.floor(maxRetries))
      : SIGNAL_RETRY_CONFIG.maxRetries;
  const clampedBaseDelay =
    typeof baseDelay === 'number' && Number.isFinite(baseDelay)
      ? Math.max(0, baseDelay)
      : SIGNAL_RETRY_CONFIG.baseDelay;
  const clampedMaxDelay =
    typeof maxDelay === 'number' && Number.isFinite(maxDelay)
      ? Math.max(clampedBaseDelay, maxDelay)
      : Math.max(clampedBaseDelay, SIGNAL_RETRY_CONFIG.maxDelay);
  const clampedMultiplier =
    typeof backoffMultiplier === 'number' &&
    Number.isFinite(backoffMultiplier) &&
    backoffMultiplier > 0
      ? backoffMultiplier
      : SIGNAL_RETRY_CONFIG.backoffMultiplier;

  const totalAttempts = clampedRetries + 1;
  let lastError: Error | null = null;

  for (let attempt = 0; attempt < totalAttempts; attempt++) {
    try {
      return await fn();
    } catch (error) {
      const normalizedError =
        error instanceof Error ? error : new Error(`${operationName} failed: ${String(error)}`);
      lastError = normalizedError;

      if (
        attempt === totalAttempts - 1 ||
        !isRetryableError(normalizedError) ||
        !shouldRetry(normalizedError)
      ) {
        break;
      }

      const delay = calculateBackoffDelay(
        attempt,
        clampedBaseDelay,
        clampedMaxDelay,
        clampedMultiplier,
        enableJitter
      );
      await sleep(delay);
    }
  }

  throw lastError ?? new Error(`${operationName} failed after retry exhaustion`);
}
