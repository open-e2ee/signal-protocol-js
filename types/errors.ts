/**
 * Error type definitions for Signal Protocol.
 *
 * Every error the SDK throws is an `EncryptionError` carrying an
 * `EncryptionErrorCode`. A subclass exists only where the caller needs typed
 * data off the error to recover. Examples are the peer's address and identity
 * to verify a safety number, and the counter and epoch of a duplicate. Each
 * subclass fixes its own code in its constructor.
 *
 * ```
 * Error
 *   └── EncryptionError            code + context, thrown directly for most failures
 *         ├── UntrustedIdentityError    address + identity, for safety-number verification
 *         ├── DuplicatedMessageError    counter + epoch of the replayed message
 *         ├── SealedSenderAuthError     the rejected sealed-sender credential
 *         ├── PQXDHRequiredError        which post-quantum key the peer is missing
 *         ├── StorageQuotaExceededError the store that ran out of room
 *         ├── SecureRandomUnavailableError the runtime has no secure random source
 *         ├── SignalProtocolRelayNameConflictError the two names of a stored value with different values
 *         ├── InvalidSendTimestampError the refused send timestamp and the accepted window
 *         ├── SendAcceptanceUnknownError the devices of an ended send whose acceptance is not known
 *         └── SendNeverAcceptedBySignalProtocolRelayError the devices of an ended send that the Relay never accepted and that have no refusal code
 * ```
 *
 * A code or a subclass belongs here only if production code can produce it. An
 * error-surface check in the engineering repository parses for the construction
 * sites that decide that. It fails the build when this module declares
 * something nothing throws. A `switch` arm or a non-retryable set only reads a
 * code. It does not produce one, so it does not keep a code alive.
 */

import type { ProtocolAddress } from './address';
import type { CompositeIdentityV1, PublicKey } from '../keys';

/**
 * Context information for encryption errors.
 *
 * Provides additional details about where and why an error occurred,
 * making debugging and user messaging easier.
 */
export {};
export interface EncryptionErrorContext {
  /** The protocol address involved in the error (if applicable) */
  address?: ProtocolAddress;

  /** The operation in progress when the error occurred */
  operation?: string;

  /** The identity key involved (for trust/verification errors) */
  identityKey?: PublicKey;
  identity?: CompositeIdentityV1;

  /** The underlying cause of the error */
  originalError?: Error;

  /** Additional context-specific data */
  [key: string]: unknown;
}

/**
 * Base encryption error class.
 *
 * Enhanced with context support for better error handling and debugging.
 * Provides error patterns.
 *
 * @example
 * ```typescript
 * throw new EncryptionError(
 *   'Session not found',
 *   EncryptionErrorCode.SESSION_NOT_FOUND,
 *   { address, operation: 'encryptMessage' }
 * );
 * ```
 */
export class EncryptionError extends Error {
  constructor(
    message: string,
    public code: EncryptionErrorCode,
    public context?: EncryptionErrorContext
  ) {
    super(
      message,
      context?.originalError !== undefined ? { cause: context.originalError } : undefined
    );
    this.name = 'EncryptionError';

    // Maintain Error's stack trace for debugging, omitting the concrete error subclass constructor
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, new.target ?? this.constructor);
    }
  }

  /** Get the protocol address from context if available */
  get address(): ProtocolAddress | undefined {
    return this.context?.address;
  }

  /** Get the operation from context if available */
  get operation(): string | undefined {
    return this.context?.operation;
  }

  /** Get the underlying error from context if available */
  get originalError(): Error | undefined {
    return this.context?.originalError;
  }
}

/**
 * Stable encryption error codes for programmatic handling.
 *
 * Organized by category for better error handling and user messaging.
 * Provides extensive error code set.
 *
 */
export enum EncryptionErrorCode {
  // ===== Session Errors =====

  /** Session not found for the given address */
  SESSION_NOT_FOUND = 'SESSION_NOT_FOUND',

  /** Damaged or invalid session data */
  SESSION_CORRUPTED = 'SESSION_CORRUPTED',

  /**
   * Recipient has not registered encryption keys.
   *
   * The target user has no prekey bundle available on the server.
   * Their encryption setup may be incomplete.
   */
  RECIPIENT_NOT_REGISTERED = 'RECIPIENT_NOT_REGISTERED',

  /**
   * Rate limited - too many prekey bundle fetches.
   *
   * Server enforces rate limits to prevent prekey drainage attacks.
   */
  PREKEY_FETCH_RATE_LIMITED = 'PREKEY_FETCH_RATE_LIMITED',

  /**
   * Session establishment failed after retries.
   *
   * Could not establish a session with the recipient after
   * multiple attempts. May indicate network issues.
   */
  SESSION_ESTABLISHMENT_FAILED = 'SESSION_ESTABLISHMENT_FAILED',

  /**
   * A transient failure: the SDK could not take a session lock of an own
   * device in time.
   *
   * A session start, a send, or a receive that must replace a stale identity
   * of an own device deletes the sessions of the other own devices. It waits
   * for the session lock of each, and gets this code when a lock wait times
   * out, when the lock refuses the wait, or when the sessions changed after
   * the call read them. The repair then leaves the own pin, the sessions of
   * the own devices, and the envelope state unchanged. A send that fails with
   * this code stores no outgoing intent and posts no message, so the
   * application can send it again. An earlier encryption in the same send
   * can advance a session and keep a retry record. A receive keeps the
   * message pending, so a later receive processes it.
   */
  SESSION_LOCK_CONTENTION = 'SESSION_LOCK_CONTENTION',

  // ===== Message Errors =====

  /** Message ciphertext is invalid or malformed */
  INVALID_CIPHERTEXT = 'INVALID_CIPHERTEXT',

  /** Message decryption failed */
  DECRYPTION_FAILED = 'DECRYPTION_FAILED',

  /** Message encryption failed */
  ENCRYPTION_FAILED = 'ENCRYPTION_FAILED',

  /**
   * A new send cannot get a valid unique timestamp, either the
   * application-supplied `timestamp` or the value that the SDK moved to, or a
   * sync to linked devices carries an application-supplied time that the SDK
   * refuses.
   *
   * The SDK accepts a safe positive integer at most 5 minutes ahead of its
   * clock and at most 24 hours behind it. A new send also refuses a timestamp
   * that a different send of the device used. The SDK throws
   * `InvalidSendTimestampError` before it stores or posts anything for the
   * send.
   */
  INVALID_SEND_TIMESTAMP = 'INVALID_SEND_TIMESTAMP',

  /**
   * The posting deadline of a direct or group send ended, and the Relay
   * acceptance of one or more devices is not known. The message might have arrived. The SDK
   * throws `SendAcceptanceUnknownError` and posts nothing more for the send.
   */
  SEND_ACCEPTANCE_UNKNOWN = 'SEND_ACCEPTANCE_UNKNOWN',

  /**
   * The posting deadline of a send ended, the call raised no refusal (a
   * thrown refusal or a refusal in the receipt of a shared body), and no
   * refused device has a stored refusal code. The SDK throws
   * `SendNeverAcceptedBySignalProtocolRelayError` and posts nothing more for the send.
   */
  SEND_NEVER_ACCEPTED = 'SEND_NEVER_ACCEPTED',

  /**
   * Duplicate message detected (replay attack).
   *
   * The session already processed this message number.
   */
  MESSAGE_DUPLICATE = 'MESSAGE_DUPLICATE',

  /**
   * Too many messages skipped (DoS protection).
   *
   * Prevents attackers from forcing storage of excessive message keys.
   * Signal Protocol Section 8.4 recommends limiting skipped messages.
   */
  TOO_MANY_SKIPPED_MESSAGES = 'TOO_MANY_SKIPPED_MESSAGES',

  /**
   * Replay attack detected: envelope.timestamp does not match dataMessage.timestamp.
   *
   * After decryption, the envelope timestamp must match the timestamp inside the encrypted
   * content. A mismatch indicates an attacker may have re-sent old encrypted content
   * with manipulated envelope metadata.
   *
   */
  REPLAY_DETECTED = 'REPLAY_DETECTED',

  /**
   * The sender key expired under the time-based rotation policy.
   *
   * The default policy rotates sender keys every two weeks.
   * The caller should auto-rotate the sender key and redistribute to group members.
   */
  SENDER_KEY_EXPIRED = 'SENDER_KEY_EXPIRED',

  /**
   * The client has no group master key for a managed group that it sends to.
   *
   * Receivers deny managed group content with no group context, so the send
   * posts nothing. Store the group master key through the link or sync path,
   * then send again.
   */
  GROUP_MASTER_KEY_MISSING = 'GROUP_MASTER_KEY_MISSING',

  // ===== Identity & Trust Errors =====

  /**
   * Identity key is not trusted.
   *
   * The user did not verify the identity, or the identity changed without
   * confirmation.
   */
  UNTRUSTED_IDENTITY = 'UNTRUSTED_IDENTITY',

  /**
   * Sender identity mismatch.
   *
   * The sender address in the message does not match the expected address.
   * This indicates a session hijacking attempt where an attacker tries to
   * inject their messages under a different identity.
   */
  IDENTITY_MISMATCH = 'IDENTITY_MISMATCH',

  /** Signature verification failed */
  SIGNATURE_VERIFICATION_FAILED = 'SIGNATURE_VERIFICATION_FAILED',

  // ===== PreKey & Session Establishment Errors =====

  /** PreKey bundle is invalid or malformed */
  INVALID_PREKEY_BUNDLE = 'INVALID_PREKEY_BUNDLE',

  /** PreKey not found */
  PREKEY_NOT_FOUND = 'PREKEY_NOT_FOUND',

  /**
   * PreKey rotation required before sending.
   *
   * Signed prekeys or Kyber prekeys are past the maximum allowed age
   * (14 days by default). The client blocks message sending until rotation
   * succeeds, which maintains the forward-secrecy guarantees.
   *
   * @see https://signal.org/docs/specifications/pqxdh/#publishing-keys
   */
  PREKEY_ROTATION_REQUIRED = 'PREKEY_ROTATION_REQUIRED',

  // ===== Ratchet Errors =====

  /**
   * Message counter overflow.
   *
   * The counter reached MAX_SAFE_INTEGER, so the caller must rotate the session.
   * This is a safety check to prevent cryptographic issues from counter wrap-around.
   */
  COUNTER_OVERFLOW = 'COUNTER_OVERFLOW',

  /**
   * Invalid DH public key.
   *
   * A malformed DH public key, or one that fails validation.
   */
  INVALID_DH_KEY = 'INVALID_DH_KEY',

  // ===== Storage Errors =====

  /** Key storage operation failed */
  KEY_STORAGE_ERROR = 'KEY_STORAGE_ERROR',

  /**
   * The storage backend rejected a write because the origin ran out of
   * storage quota.
   *
   * The rejected write did not persist. Storage adapters commit each
   * write in an atomic transaction, so quota exhaustion rolls the whole
   * transaction back instead of leaving a subset. The application should
   * free space or request more from the platform, then retry.
   */
  STORAGE_QUOTA_EXCEEDED = 'STORAGE_QUOTA_EXCEEDED',

  /**
   * An operation that keeps a local secret ran without a
   * `SignalProtocolLocalSecretVault`.
   *
   * The SDK keeps the device ID, the device lifecycle state, and the own
   * profile key only in the vault that the application passes. It has no
   * fallback store. Pass a vault, such as
   * `ExpoSecureStoreSignalProtocolSecretVault`, or the application's own.
   */
  SECRET_VAULT_REQUIRED = 'SECRET_VAULT_REQUIRED',

  /**
   * A local store holds data, but its secret vault holds no key for it.
   *
   * The data cannot be decrypted, and the store does not replace the key on
   * its own, because a replacement key would silently orphan that data. The
   * application decides: restore the vault entry, or reset the store, which
   * deletes the data and then creates a new key.
   */
  LOCAL_STORE_KEY_LOST = 'LOCAL_STORE_KEY_LOST',

  // ===== Initialization Errors =====

  /** Signal Protocol initialization failed */
  INITIALIZATION_FAILED = 'INITIALIZATION_FAILED',

  /**
   * The runtime has no cryptographically secure random source.
   *
   * On React Native, the app must install a global `crypto.getRandomValues`
   * provider: react-native-get-random-values 2.x or react-native-quick-crypto.
   */
  SECURE_RANDOM_UNAVAILABLE = 'SECURE_RANDOM_UNAVAILABLE',

  /**
   * A stored receive record holds its Relay receipt decision under the role
   * name `relayOwnsReceipt` and under `signalProtocolRelayOwnsReceipt`, with
   * different values.
   */
  SIGNAL_PROTOCOL_RELAY_NAME_CONFLICT = 'SIGNAL_PROTOCOL_RELAY_NAME_CONFLICT',

  // ===== Protocol Strategy Errors =====

  /**
   * PQXDH (post-quantum key exchange) applies, but the partner lacks Kyber keys.
   *
   * Thrown when partner does not support the required PQXDH handshake.
   * Application can catch this to notify user or queue message for retry.
   */
  PQXDH_REQUIRED = 'PQXDH_REQUIRED',

  /**
   * PQXDH key exchange failed during handshake.
   *
   * The post-quantum key exchange encountered an error. The SDK aborts the
   * session setup. No classical key agreement exists.
   */
  PQXDH_FAILED = 'PQXDH_FAILED',

  /**
   * Triple Ratchet applies, but the session did not use PQXDH.
   *
   * Triple Ratchet requires post-quantum material from PQXDH. The SDK
   * refuses a session that has no PQXDH result.
   */
  TRIPLE_RATCHET_REQUIRED = 'TRIPLE_RATCHET_REQUIRED',

  // ===== SPQR (Sparse Post-Quantum Ratchet) Errors =====

  /**
   * SPQR epoch is out of valid range.
   *
   * Either requesting a future epoch (not yet established) or
   * an epoch too old (chains already cleaned up).
   */
  SPQR_EPOCH_OUT_OF_RANGE = 'SPQR_EPOCH_OUT_OF_RANGE',

  /**
   * Message number jump too large (DoS protection).
   *
   * Prevents attackers from forcing storage of excessive skipped keys.
   * `SPQR`'s the profile uses `max_jump` of 25,000.
   */
  SPQR_MESSAGE_JUMP_TOO_LARGE = 'SPQR_MESSAGE_JUMP_TOO_LARGE',

  /**
   * SPQR message counter overflow.
   *
   * The counter reached its maximum value, so the caller must rotate the epoch.
   */
  SPQR_COUNTER_OVERFLOW = 'SPQR_COUNTER_OVERFLOW',

  /**
   * Invalid Kyber ciphertext in SPQR context.
   *
   * Ciphertext has wrong size or format for ML-KEM-1024.
   */
  SPQR_INVALID_CIPHERTEXT = 'SPQR_INVALID_CIPHERTEXT',

  /**
   * SPQR version negotiation failed.
   *
   * Peer's maximum supported version is below our minimum required version.
   * For example, peer only supports V0 but we require V1.
   */
  SPQR_VERSION_MISMATCH = 'SPQR_VERSION_MISMATCH',

  // ===== Sealed Sender Errors =====

  /**
   * Sealed sender authentication failed.
   *
   * The server rejected the unidentified access key. This may trigger
   * fallback to identified sender delivery.
   */
  SEALED_SENDER_AUTH_FAILED = 'SEALED_SENDER_AUTH_FAILED',

  /** Required anonymous delivery is unavailable or its authorization was rejected. */
  SEALED_SENDER_REQUIRED = 'SEALED_SENDER_REQUIRED',

  // ===== Runtime Errors =====

  /**
   * The runtime's `Blob` cannot hold binary data.
   *
   * React Native's `Blob` rejects `ArrayBuffer` and typed array parts and has
   * no `arrayBuffer()` or `text()`, so `encryptFile` and `decryptFile` cannot
   * work there. Encrypt and decrypt bytes with `streamingEncrypt` and
   * `streamingDecrypt` from `@open-e2ee/signal-protocol-sdk/files` instead.
   */
  BINARY_BLOB_UNAVAILABLE = 'BINARY_BLOB_UNAVAILABLE',

  /**
   * The SQLite Wasm engine did not load in its web worker.
   *
   * The usual cause is a Content Security Policy on the worker script that
   * does not allow `'wasm-unsafe-eval'` in `script-src`. A dedicated worker
   * takes its policy from its own response headers, so the header on the
   * worker script must allow it. Other causes: the runtime has no module
   * `Worker`, the Wasm file did not download, or the server sent it with a
   * type other than `application/wasm`.
   */
  SQLITE_ENGINE_UNAVAILABLE = 'SQLITE_ENGINE_UNAVAILABLE',

  /**
   * The browser cannot keep a SQLite database in the origin private file
   * system (OPFS).
   *
   * The runtime has no OPFS synchronous access handles, no Web Locks, or no
   * `BroadcastChannel`, or it refused the OPFS storage, as a private or
   * ephemeral browsing context can. The condition holds for the life of the
   * browsing context. Use the IndexedDB store in this runtime.
   */
  OPFS_UNAVAILABLE = 'OPFS_UNAVAILABLE',

  /**
   * The web SQLite store could not open its database file in the origin
   * private file system (OPFS) this time.
   *
   * The usual cause is another tab or worker of the origin that still holds
   * the file's access handles, for example a tab that is closing. The database
   * file is unchanged. Retry the operation later. Do not change to another
   * store: the data stays in this one.
   */
  OPFS_FILE_BUSY = 'OPFS_FILE_BUSY',

  // ===== Generic Errors =====

  /** Invalid operation or state */
  INVALID_STATE = 'INVALID_STATE',
}

// ===== Specialized Error Classes =====

/**
 * Error thrown when an identity key is not trusted.
 *
 * This is a security-critical error that requires user intervention.
 * The user must verify the safety number before continuing communication.
 *
 * @example
 * ```typescript
 * throw new UntrustedIdentityError(address, identityKey);
 * ```
 */
export class UntrustedIdentityError extends EncryptionError {
  override readonly name = 'UntrustedIdentityError';

  public readonly untrustedAddress: ProtocolAddress;
  public readonly identity: CompositeIdentityV1;

  constructor(address: ProtocolAddress, identity: CompositeIdentityV1) {
    super(
      `Untrusted identity for ${address.userId}.${address.deviceId}`,
      EncryptionErrorCode.UNTRUSTED_IDENTITY,
      { address, identity }
    );
    this.untrustedAddress = address;
    this.identity = identity;
  }
}

/**
 * Error thrown when the session detects a duplicate message (replay attack).
 *
 * This is a security-critical error indicating:
 * - Network replay (attacker re-sent a captured message)
 * - Client bug (accidentally decrypting same message twice)
 * - Storage corruption (a damaged message key index)
 *
 * Metadata should support diagnostics without exposing secret material.
 *
 * @example
 * ```typescript
 * throw new DuplicatedMessageError(address, { counter: 5, epoch: 0 });
 * ```
 */
export class DuplicatedMessageError extends EncryptionError {
  override readonly name = 'DuplicatedMessageError';

  public readonly duplicatedAddress: ProtocolAddress;
  /** The duplicate message counter (if known) - matches the reference implementation's proto field name */
  public readonly counter?: number;
  /** Epoch (for Triple Ratchet) of the duplicate */
  public readonly epoch?: number;
  /** Fingerprint of the duplicate ciphertext (truncated for logging) */
  public readonly fingerprintPreview?: string;

  constructor(
    address: ProtocolAddress,
    metadata?: {
      counter?: number;
      epoch?: number;
      fingerprintPreview?: string;
    }
  ) {
    super(
      `Duplicate message detected for ${address.userId}.${address.deviceId}${
        metadata?.counter !== undefined ? ` (msg #${metadata.counter})` : ''
      }`,
      EncryptionErrorCode.MESSAGE_DUPLICATE,
      {
        address,
        counter: metadata?.counter,
        epoch: metadata?.epoch,
      }
    );
    this.duplicatedAddress = address;
    this.counter = metadata?.counter;
    this.epoch = metadata?.epoch;
    this.fingerprintPreview = metadata?.fingerprintPreview;
  }
}

/**
 * Type guard to check if an error is a DuplicatedMessageError.
 *
 * @param error - Error to check
 * @returns true if error is DuplicatedMessageError
 */
export function isDuplicatedMessageError(error: unknown): error is DuplicatedMessageError {
  return error instanceof DuplicatedMessageError;
}

/**
 * Error thrown when sealed sender (anonymous delivery) authentication fails.
 *
 * The server rejected the unidentified access key, for one of these reasons:
 * - The access key does not match the recipient's stored key
 * - The recipient's account was not found
 * - The recipient disabled unrestricted unidentified access
 *
 * This error triggers automatic fallback to identified sender delivery.
 *
 * @example
 * ```typescript
 * try {
 *   await relay.sendMultiRecipientUnidentified(
 *     message,
 *     accessKey,
 *     timestamp,
 *     'user-visible'
 *   );
 * } catch (error) {
 *   if (isSealedSenderAuthError(error)) {
 *     // Fall back to identified delivery
 *     await relay.send(envelope);
 *   }
 * }
 * ```
 */
export class SealedSenderAuthError extends EncryptionError {
  override readonly name = 'SealedSenderAuthError';
  constructor(cause?: Error) {
    super('Sealed sender authentication failed', EncryptionErrorCode.SEALED_SENDER_AUTH_FAILED, {
      operation: 'sendMultiRecipientUnidentified',
      originalError: cause,
    });
  }
}

/**
 * Type guard to check if an error is a SealedSenderAuthError.
 *
 * @param error - Error to check
 * @returns true if error is SealedSenderAuthError
 */
export function isSealedSenderAuthError(error: unknown): error is SealedSenderAuthError {
  return error instanceof SealedSenderAuthError;
}

/**
 * Options for PQXDHRequiredError constructor.
 */
export interface PQXDHRequiredErrorOptions {
  /** Whether the caller can retry the operation (e.g., after partner updates keys) */
  retryable?: boolean;
  /** Suggested delay before retry in milliseconds */
  suggestedRetryDelay?: number;
  /** The underlying error that caused the failure */
  originalError?: Error;
}

/**
 * Error thrown when PQXDH applies, but the partner lacks Kyber keys.
 *
 * Every new session requires PQXDH. The SDK has no classical key agreement,
 * so this error does not offer a downgrade. Applications can:
 * - Notify the user that the partner must publish ML-KEM prekeys
 * - Queue the message for retry when the partner uploads Kyber prekeys
 *
 * Recovery metadata:
 * - `reason`: `no_kyber_prekey` when the partner bundle has no KEM material,
 *   `pqxdh_failed` when the post-quantum key exchange failed
 * - `retryable`: Whether the caller can retry the operation
 * - `suggestedRetryDelay`: Recommended delay before retry (ms)
 *
 * @example Handling in application
 * ```typescript
 * try {
 *   await signal.encryptMessage(sessionId, message);
 * } catch (error) {
 *   if (isPQXDHRequiredError(error)) {
 *     if (error.retryable) {
 *       // The partner has not published ML-KEM prekeys yet. Retry later.
 *       setTimeout(() => retryEncryption(), error.suggestedRetryDelay ?? 30000);
 *     } else {
 *       // The PQXDH exchange failed. Abort and inspect error.originalError.
 *       reportFailure(error);
 *     }
 *   }
 * }
 * ```
 */
export class PQXDHRequiredError extends EncryptionError {
  override readonly name = 'PQXDHRequiredError';

  public readonly remoteAddress: string;
  public readonly reason: 'no_kyber_prekey' | 'pqxdh_failed';
  /** Whether the caller can retry the operation */
  public readonly retryable: boolean;
  /** Suggested delay before retry in milliseconds */
  public readonly suggestedRetryDelay?: number;

  constructor(
    remoteAddress: string,
    reason: 'no_kyber_prekey' | 'pqxdh_failed',
    options?: PQXDHRequiredErrorOptions
  ) {
    const opts: PQXDHRequiredErrorOptions = options ?? {};

    const message =
      reason === 'no_kyber_prekey'
        ? `Partner ${remoteAddress} does not have Kyber prekeys - post-quantum encryption unavailable`
        : `PQXDH key exchange failed with ${remoteAddress} - post-quantum encryption unavailable`;

    super(
      message,
      reason === 'no_kyber_prekey'
        ? EncryptionErrorCode.PQXDH_REQUIRED
        : EncryptionErrorCode.PQXDH_FAILED,
      { operation: 'keyAgreement', originalError: opts.originalError }
    );
    this.remoteAddress = remoteAddress;
    this.reason = reason;

    // Set recovery metadata with sensible defaults
    this.retryable = opts.retryable ?? reason === 'no_kyber_prekey'; // The caller can retry missing keys after partner updates
    this.suggestedRetryDelay = opts.suggestedRetryDelay ?? (this.retryable ? 30000 : undefined); // 30s default for retryable
  }
}

/**
 * Error thrown when the storage backend rejects a write because the origin
 * ran out of storage quota.
 *
 * The rejected write did not persist. Storage adapters commit each write
 * in an atomic transaction, so quota exhaustion rolls the whole
 * transaction back instead of leaving a subset. The application should
 * free space or request more from the platform, then retry the write.
 *
 * @example
 * ```typescript
 * try {
 *   await store.storeSessionRecord(address, record);
 * } catch (error) {
 *   if (error instanceof StorageQuotaExceededError) {
 *     await promptUserToFreeSpace();
 *   }
 * }
 * ```
 */
export class StorageQuotaExceededError extends EncryptionError {
  override readonly name = 'StorageQuotaExceededError';
  constructor(operation: string, originalError?: Error) {
    super(
      `Storage quota exceeded during ${operation}`,
      EncryptionErrorCode.STORAGE_QUOTA_EXCEEDED,
      { operation, originalError }
    );
  }
}

/**
 * Error thrown when the runtime has no cryptographically secure random source.
 *
 * The SDK never falls back to a weaker source. The message names the fix for
 * the runtime. On React Native, the app must install a global
 * `crypto.getRandomValues` provider before the first SDK call:
 * react-native-get-random-values 2.x or react-native-quick-crypto.
 *
 * @example
 * ```typescript
 * try {
 *   signal = await createSignalProtocolClient(config);
 * } catch (error) {
 *   if (isSecureRandomUnavailableError(error)) {
 *     reportSetupError(error.message);
 *   }
 * }
 * ```
 */
export class SecureRandomUnavailableError extends EncryptionError {
  override readonly name = 'SecureRandomUnavailableError';
  constructor(message: string) {
    super(message, EncryptionErrorCode.SECURE_RANDOM_UNAVAILABLE, {
      operation: 'generateRandomBytes',
    });
  }
}

/**
 * Error thrown when a stored receive record holds its Relay receipt decision
 * under two names with different values.
 *
 * A store that SDK 14.3.0 or earlier wrote holds the role name
 * `relayOwnsReceipt`, and a later store also holds
 * `signalProtocolRelayOwnsReceipt`. The SDK reads both names and uses the
 * value only if the two values are the same.
 *
 * SDK 15.0.0 removed the `signalProtocolRelay*` names of members and options,
 * so an option or a member no longer causes this error.
 *
 * @example
 * ```typescript
 * try {
 *   await signal.listPendingReceives();
 * } catch (error) {
 *   if (isSignalProtocolRelayNameConflictError(error)) {
 *     reportStoreError(`A stored record holds ${error.earlierName} and ${error.newName}`);
 *   }
 * }
 * ```
 */
export class SignalProtocolRelayNameConflictError extends EncryptionError {
  override readonly name = 'SignalProtocolRelayNameConflictError';

  /** The `signalProtocolRelay*` name, such as `signalProtocolRelayOwnsReceipt`. */
  public readonly newName: string;
  /** The role name, such as `relayOwnsReceipt`. */
  public readonly earlierName: string;

  constructor(newName: string, earlierName: string, operation: string) {
    super(
      `A stored record holds ${earlierName} and ${newName} with different values. The two names hold one value.`,
      EncryptionErrorCode.SIGNAL_PROTOCOL_RELAY_NAME_CONFLICT,
      { operation }
    );
    this.newName = newName;
    this.earlierName = earlierName;
  }
}

/**
 * Why a new send cannot get a valid unique timestamp, either the
 * application-supplied value or the value that the SDK moved to.
 */
export type InvalidSendTimestampReason =
  | 'not_safe_positive_integer'
  | 'too_far_ahead'
  | 'too_old'
  | 'already_used';

/**
 * Error thrown when a new send cannot get a valid unique timestamp, either
 * the application-supplied `timestamp` or the value that the SDK moved to.
 *
 * The timestamp of a send is its operation epoch, and each retry of the send
 * keeps it. The SDK accepts a safe positive integer at most 5 minutes ahead
 * of its clock and at most 24 hours behind it. From the Relay release that
 * follows v2026.10.25, the Relay admits a mailbox delivery epoch and a new
 * group fan-out operation in the same window. Earlier Relay releases admit a
 * new operation only within 5 minutes of its epoch. On an earlier Relay
 * release, a time 5 minutes to 24 hours old passes the SDK check but gets
 * `OPERATION_EXPIRED`. The SDK check uses the same bounds, so the SDK refuses
 * an application-supplied time before it stores the send or posts anything.
 * A sync to linked devices whose epoch is an application-supplied time, such
 * as `deletedAt`, gets the same check before it posts.
 *
 * Each send timestamp is unique per sender device. A new send with a
 * timestamp that a different send of the device used gets the reason
 * `already_used`, and the error has no `earliest` and no `latest`. When a
 * different send used the timestamp that the SDK reads from its own clock,
 * the SDK moves it to the next free millisecond. The SDK's own sends, the
 * profile key offer and the sender key distribution, reserve from the same
 * index of the device, so an application-supplied `Date.now()` can get
 * `already_used` when the application did not use the value again. A send
 * that holds its reservation for more than 5 minutes before the SDK stores
 * it can lose its timestamp to another send, and then gets `already_used`
 * with either origin of the timestamp.
 *
 * The SDK stored nothing for the refused send. The application can send the
 * content again with a timestamp in the window that no other send used, or
 * with no timestamp, and the SDK then uses its clock. A send that repeats a
 * stored `clientMessageId` with its stored timestamp keeps that timestamp,
 * and the SDK does not check it again. With another timestamp, the SDK
 * refuses the send.
 *
 * @example
 * ```typescript
 * try {
 *   await signal.send(recipientId, { body, timestamp });
 * } catch (error) {
 *   if (isInvalidSendTimestampError(error)) {
 *     await signal.send(recipientId, { body });
 *   }
 * }
 * ```
 */
export class InvalidSendTimestampError extends EncryptionError {
  override readonly name = 'InvalidSendTimestampError';

  /** The refused timestamp. */
  public readonly timestamp: number;
  /** Why the SDK refused the timestamp. */
  public readonly reason: InvalidSendTimestampReason;
  /**
   * The earliest timestamp that the check accepted, in milliseconds since the
   * epoch. Absent for `already_used`.
   */
  public readonly earliest?: number;
  /**
   * The latest timestamp that the check accepted, in milliseconds since the
   * epoch. Absent for `already_used`.
   */
  public readonly latest?: number;

  constructor(timestamp: number, reason: 'already_used');
  constructor(
    timestamp: number,
    reason: Exclude<InvalidSendTimestampReason, 'already_used'>,
    window: { earliest: number; latest: number }
  );
  constructor(
    timestamp: number,
    reason: InvalidSendTimestampReason,
    window?: { earliest: number; latest: number }
  ) {
    const problem =
      reason === 'not_safe_positive_integer'
        ? 'is not a safe positive integer'
        : reason === 'too_far_ahead'
          ? 'is more than 5 minutes ahead of the SDK clock'
          : reason === 'too_old'
            ? 'is more than 24 hours behind the SDK clock'
            : 'is the timestamp of a different send of this device';
    super(
      window
        ? `The send timestamp ${String(timestamp)} ${problem}. A new send accepts ${window.earliest} through ${window.latest}`
        : `The send timestamp ${String(timestamp)} ${problem}. Give each new send its own timestamp`,
      EncryptionErrorCode.INVALID_SEND_TIMESTAMP,
      {
        operation: 'send',
        timestamp,
        reason,
        ...(window && { earliest: window.earliest, latest: window.latest }),
      }
    );
    this.timestamp = timestamp;
    this.reason = reason;
    if (window) {
      this.earliest = window.earliest;
      this.latest = window.latest;
    }
  }
}

/**
 * Type guard to check if an error is an InvalidSendTimestampError.
 *
 * @param error - Error to check
 * @returns true if error is InvalidSendTimestampError
 */
export function isInvalidSendTimestampError(error: unknown): error is InvalidSendTimestampError {
  return error instanceof InvalidSendTimestampError;
}

/** One device of a send: an account and one of its devices. */
export interface SendErrorDevice {
  readonly userId: string;
  readonly deviceId: number;
}

/**
 * Error thrown when the posting deadline of a direct or group send ends and
 * the Relay acceptance of one or more devices is not known.
 *
 * The posting deadline, `deadlineAt`, is the earlier of 24 hours after the
 * SDK first stored the send and 24 hours after its timestamp. At or after it,
 * the SDK starts no request for the send. The message might have arrived on
 * each device in `unknownDevices`, so `mayHaveArrived` is true. The devices in
 * `acceptedDevices` have the message. The devices in `refusedDevices` do not.
 * `retryable` is false, because the SDK posts nothing more for the send.
 *
 * The outbox keeps the end of the send. A call of `send()` with the same
 * `clientMessageId`, content and timestamp throws this error again and posts
 * nothing. Such an error has no `cause`, because the outbox keeps no error.
 * Otherwise `cause` is the last error of the send.
 *
 * A replay or a resend after this error can add one charged unit within 24
 * hours, when the Relay no longer holds the first acceptance. The SDK does not
 * promise that a retry is free of charge.
 *
 * `isOutgoingMessageError` is true for this error.
 *
 * @example
 * ```typescript
 * try {
 *   await signal.send(recipientId, { body }, { clientMessageId });
 * } catch (error) {
 *   if (isSendAcceptanceUnknownError(error)) {
 *     showMightHaveArrived(error.clientMessageId);
 *   }
 * }
 * ```
 */
export class SendAcceptanceUnknownError extends EncryptionError {
  override readonly name = 'SendAcceptanceUnknownError';

  /** The logical-send identifier of the send. */
  public readonly clientMessageId: string;
  /** The posting deadline of the send, in milliseconds since the epoch. */
  public readonly deadlineAt: number;
  /** The devices whose Relay acceptance the SDK holds. */
  public readonly acceptedDevices: readonly SendErrorDevice[];
  /** The devices whose Relay acceptance is not known. */
  public readonly unknownDevices: readonly SendErrorDevice[];
  /** The devices that the Relay never accepted the send for. */
  public readonly refusedDevices: readonly SendErrorDevice[];
  /** Always true: the message might have arrived on each unknown device. */
  public readonly mayHaveArrived = true as const;
  /** Always false: the SDK posts nothing more for the send. */
  public readonly retryable = false as const;

  constructor(details: {
    readonly clientMessageId: string;
    readonly deadlineAt: number;
    readonly acceptedDevices: readonly SendErrorDevice[];
    readonly unknownDevices: readonly SendErrorDevice[];
    readonly refusedDevices: readonly SendErrorDevice[];
    readonly cause?: unknown;
  }) {
    super(
      `The posting deadline of send ${details.clientMessageId} ended, and the Relay acceptance of ${String(details.unknownDevices.length)} devices is not known`,
      EncryptionErrorCode.SEND_ACCEPTANCE_UNKNOWN,
      { operation: 'send', clientMessageId: details.clientMessageId, deadlineAt: details.deadlineAt }
    );
    this.clientMessageId = details.clientMessageId;
    this.deadlineAt = details.deadlineAt;
    this.acceptedDevices = details.acceptedDevices;
    this.unknownDevices = details.unknownDevices;
    this.refusedDevices = details.refusedDevices;
    if (details.cause !== undefined) this.cause = details.cause;
  }
}

/**
 * Type guard to check if an error is a SendAcceptanceUnknownError.
 *
 * @param error - Error to check
 * @returns true if error is SendAcceptanceUnknownError
 */
export function isSendAcceptanceUnknownError(error: unknown): error is SendAcceptanceUnknownError {
  return error instanceof SendAcceptanceUnknownError;
}

/**
 * Error thrown when the posting deadline of a send ends, the call raised no
 * refusal (a thrown refusal or a refusal in the receipt of a shared body), and
 * no refused device has a stored refusal code.
 *
 * The Relay never stored the send for the devices in `refusedDevices`, so
 * they do not have the message. The devices in `acceptedDevices` have it.
 * `retryable` is false, because the SDK posts nothing more for the send. A
 * send whose timestamp is 24 hours old gets this error at once.
 *
 * The outbox keeps the end of the send. A call of `send()` with the same
 * `clientMessageId`, content and timestamp throws this error again and posts
 * nothing. When the call that ends the send raised a refusal, the SDK throws
 * the first such refusal with the same fields in place of this error. A
 * thrown refusal keeps its class, and a refusal in a receipt is an `Error`
 * with its code. Otherwise, when a refused device has a stored refusal code,
 * the SDK throws an `Error` with the code of the first such device in the
 * order of the destinations.
 *
 * `isOutgoingMessageError` is true for this error.
 *
 * @example
 * ```typescript
 * try {
 *   await signal.send(recipientId, { body }, { clientMessageId });
 * } catch (error) {
 *   if (isSendNeverAcceptedBySignalProtocolRelayError(error)) {
 *     showNotDelivered(error.refusedDevices);
 *   }
 * }
 * ```
 */
export class SendNeverAcceptedBySignalProtocolRelayError extends EncryptionError {
  override readonly name = 'SendNeverAcceptedBySignalProtocolRelayError';

  /** The logical-send identifier of the send. */
  public readonly clientMessageId: string;
  /** The posting deadline of the send, in milliseconds since the epoch. */
  public readonly deadlineAt: number;
  /** The devices whose Relay acceptance the SDK holds. */
  public readonly acceptedDevices: readonly SendErrorDevice[];
  /** The devices that the Relay never accepted the send for. */
  public readonly refusedDevices: readonly SendErrorDevice[];
  /** Always false: the SDK posts nothing more for the send. */
  public readonly retryable = false as const;

  constructor(details: {
    readonly clientMessageId: string;
    readonly deadlineAt: number;
    readonly acceptedDevices: readonly SendErrorDevice[];
    readonly refusedDevices: readonly SendErrorDevice[];
  }) {
    super(
      `The posting deadline of send ${details.clientMessageId} ended before the Relay accepted it for ${String(details.refusedDevices.length)} devices`,
      EncryptionErrorCode.SEND_NEVER_ACCEPTED,
      { operation: 'send', clientMessageId: details.clientMessageId, deadlineAt: details.deadlineAt }
    );
    this.clientMessageId = details.clientMessageId;
    this.deadlineAt = details.deadlineAt;
    this.acceptedDevices = details.acceptedDevices;
    this.refusedDevices = details.refusedDevices;
  }
}

/**
 * Type guard to check if an error is a SendNeverAcceptedBySignalProtocolRelayError.
 *
 * @param error - Error to check
 * @returns true if error is SendNeverAcceptedBySignalProtocolRelayError
 */
export function isSendNeverAcceptedBySignalProtocolRelayError(
  error: unknown
): error is SendNeverAcceptedBySignalProtocolRelayError {
  return error instanceof SendNeverAcceptedBySignalProtocolRelayError;
}

/**
 * Type guard to check if an error is a SignalProtocolRelayNameConflictError.
 *
 * @param error - Error to check
 * @returns true if error is SignalProtocolRelayNameConflictError
 */
export function isSignalProtocolRelayNameConflictError(
  error: unknown
): error is SignalProtocolRelayNameConflictError {
  return error instanceof SignalProtocolRelayNameConflictError;
}

/**
 * Type guard to check if an error is a SecureRandomUnavailableError.
 *
 * @param error - Error to check
 * @returns true if error is SecureRandomUnavailableError
 */
export function isSecureRandomUnavailableError(error: unknown): error is SecureRandomUnavailableError {
  return error instanceof SecureRandomUnavailableError;
}

/**
 * Type guard to check if an error is a StorageQuotaExceededError.
 *
 * @param error - Error to check
 * @returns true if error is StorageQuotaExceededError
 */
export function isStorageQuotaExceededError(error: unknown): error is StorageQuotaExceededError {
  return error instanceof StorageQuotaExceededError;
}

/**
 * Type guard to check if an error is a PQXDHRequiredError.
 *
 * @param error - Error to check
 * @returns true if error is PQXDHRequiredError
 */
export function isPQXDHRequiredError(error: unknown): error is PQXDHRequiredError {
  return error instanceof PQXDHRequiredError;
}

/**
 * Type guard to check if an error is an UntrustedIdentityError.
 *
 * @param error - Error to check
 * @returns true if error is UntrustedIdentityError
 */
export function isUntrustedIdentityError(error: unknown): error is UntrustedIdentityError {
  return error instanceof UntrustedIdentityError;
}

/**
 * Type guard to check if an error is any Signal Protocol error.
 */
export function isEncryptionError(error: unknown): error is EncryptionError {
  return error instanceof EncryptionError;
}
