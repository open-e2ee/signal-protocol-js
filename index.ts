/**
 * OpenE2EE Signal Protocol SDK - Public Root Entry Point
 *
 * Core factory initialization (`createSignalProtocolClient`), namespaced
 * utilities (`safety`, `keys`, `encoding`), primary protocol contracts, and
 * error types.
 *
 * For OpenE2EE Signal Protocol Relay clients, facets, helpers, and errors,
 * import from `@open-e2ee/signal-protocol-sdk/relay`.
 * For encrypted attachments and streaming file helpers, import from
 * `@open-e2ee/signal-protocol-sdk/attachments`.
 *
 * ## Relay Client: createRelayClient()
 *
 * ```typescript
 * import { createRelayClient } from '@open-e2ee/signal-protocol-sdk/relay';
 *
 * const signalRelayUrl = process.env.OPEN_E2EE_SIGNAL_RELAY_URL!;
 * const signal = await createRelayClient({
 *   storage,
 *   relay: { url: signalRelayUrl, getIdentityAssertion },
 * });
 *
 * await signal.send(recipientUserId, 'Hello!');
 * ```
 *
 * ## Namespaced Utilities
 *
 * ```typescript
 * import { safety, keys, encoding } from '@open-e2ee/signal-protocol-sdk';
 *
 * const keyPair = await keys.generateIdentityKeyPair();
 * const safetyNum = await signal.verify('bob');
 * await signal.confirmSafetyNumber(safetyNum.confirmation);
 * const b64 = encoding.bytesToBase64(keyPair.publicKey);
 * ```
 *
 * See ARCHITECTURE.md for package boundaries and naming conventions.
 */

// ============================================================================
// PRIMARY API: createSignalProtocolClient()
// ============================================================================

export {
  BraidPolicy,
  GroupReceiveRefusedError,
  type GroupReceiveDenial,
  GroupReceiveUnavailableError,
  type GroupReceiveUnavailability,
  GroupResendDeferredError,
  createSignalProtocolClient,
  createSignalProtocolClientConfig,
  PostQuantumPolicy,
} from "./client";

export type {
  SignalProtocolClientAdapterConfig,
  SignalProtocolClientCompositionOptions,
  SignalProtocolClientIdentityConfig,
  GetIdentityAssertion,
  IdentityAssertionAssurance,
  IdentityAssertionProviderRole,
  IdentityAssertionPurpose,
  IdentityAssertionRequest,
  SignalProtocolConfig,
} from "./client";

export type {
  ContentRecoveryDisabledReason,
  ContentRecoveryMode,
  ContentRecoveryPolicy,
  ContentRecoveryStatus,
  GroupMembershipSource,
  ReceiveQueuePolicy,
  StorageProtectionLevel,
  SignalProtocolClientConfig,
  ProgressCallback,
  Logger,
  DoubleRatchetConfig,
  PreKeyMaintenanceStore,
  ProtocolStrategyConfig,
  SCKAMode,
  SealedSenderConfig,
  SelfHostedSealedSenderConfig,
  SenderKeysConfig,
  // SPQR limits configuration types
  SPQRLimits,
  ResolvedSPQRLimits,
} from "./client/config";

export {
  SPQR_LIMITS_DEFAULTS,
  resolveSPQRLimits,
  // Key rotation timing constants (profile defaults)
  KEY_REFRESH_INTERVAL_MS_DEFAULT,
  MAX_PREKEY_AGE_MS_DEFAULT,
} from "./client/config";

export type {
  AttachmentTransferOptions,
  DownloadedAttachment,
  OutgoingMessageError,
  PreparedAttachmentUpload,
  SendOptions,
  SendResult,
  SafetyNumber,
  SafetyNumberConfirmation,
  DataMessageInput,
  IncomingEnvelope,
  PendingReceive,
  ProcessEnvelopeOptions,
  ProcessedReceive,
  ReceiveOutcome,
  SessionHealthResult,
  TypingAction,
} from "./client/contracts/types";
export { isOutgoingMessageError } from "./client/contracts/types";

export {
  DeviceSetReconciliationError,
  type DeviceSetDevice,
  type DeviceSetLastRefusal,
  type DeviceSetPhase,
  type DeviceSetRefusalAccount,
  type DeviceSetUnresolved,
  type DeviceSetUnresolvedReason,
} from "./client/send/device-set-reconciliation";

export type {
  BlockedRecipientsSyncInput,
  FirstSyncInput,
  GroupContentContext,
  GroupKeySyncInput,
  InspectedSignalProtocolContent,
  ParsedReceiptContent,
  ParsedSyncContent,
  ParsedTypingContent,
  ConfigurationSyncInput,
  ReadSyncEntryInput,
  RecipientUsernameSyncInput,
  SentSyncTranscriptInput,
  TaskNotificationAckSyncInput,
  UsernameStateSyncInput,
  VerificationStateSyncInput,
  ViewOnceOpenSyncInput,
  SignalProtocolContentAdapter,
} from "./client/contracts/content-adapter";

export type { ForceKeyResetResult, PreKeyStatusResult } from "./client/prekeys/prekeys";
export { EndorsementManager } from "./client/groups/endorsement-manager";
export { createDefaultSignalProtocolContentAdapter } from "./client/contracts/content-adapter";

/**
 * Protocol Address for type-safe device addressing
 *
 * ProtocolAddress represents a unique device in the Signal Protocol.
 * Format: userId:deviceId (e.g., "bob:1" for Bob's first device)
 *
 * @example
 * ```typescript
 * import { ProtocolAddress } from '@open-e2ee/signal-protocol-sdk';
 *
 * const bob = ProtocolAddress.create('bob', 1);
 * const parsed = ProtocolAddress.parse('alice:2');
 * const str = ProtocolAddress.toString(bob); // "bob:1"
 * ```
 */
export { ProtocolAddress } from "./types/address";

/**
 * The bounds applied to `SenderKeysConfig.maxSenderKeyAge`.
 *
 * Exported so a host that configures a rotation interval can read the range
 * its value is clamped into. The alternative is discovering it from a log
 * line.
 */
export {
  SENDER_KEY_AGE_CEILING,
  SENDER_KEY_AGE_FLOOR,
} from "./types/protocol-config";

// ============================================================================
// LOGGER UTILITIES
// ============================================================================

/**
 * Logging utilities for app composition
 *
 * Pass a logger into `createSignalProtocolClient()` to route Signal Protocol logs through
 * your app logger or custom diagnostics pipeline.
 */
export {
  createDefaultSignalProtocolLogger,
  defaultSignalProtocolLogger,
  resolveSignalProtocolLogger,
} from "./logger";

// ============================================================================
// NAMESPACED UTILITIES
// ============================================================================

import * as safety from "./safety";
/**
 * Safety number utilities
 *
 * Import directly from sub-path for cleaner imports:
 * ```typescript
 * import { generateCompositeSafetyNumber, compareSafetyNumbers } from '@open-e2ee/signal-protocol-sdk/safety';
 * ```
 */
export { safety };

import * as keys from "./keys";
/**
 * Key generation utilities namespace
 *
 * @example
 * ```typescript
 * import { keys } from '@open-e2ee/signal-protocol-sdk';
 * const identityKey = await keys.generateIdentityKeyPair();
 * const signedPreKey = await keys.generateEcSignedPreKey(signingKey);
 * ```
 */
export { keys };

import * as encoding from "./encoding";
/**
 * Encoding utilities namespace (base64, hex, byte conversions)
 *
 * @example
 * ```typescript
 * import { encoding } from '@open-e2ee/signal-protocol-sdk';
 * const b64 = encoding.bytesToBase64(data);
 * const hex = encoding.bytesToHex(data);
 * ```
 */
export { encoding };

/**
 * Remote infrastructure interfaces (DI contracts)
 *
 * - **SignalProtocolRelayServer**: Envelope delivery, device registry, and prekeys
 * - **SignalProtocolRemoteObjectStore**: Brokered remote storage for encrypted objects
 *
 * @see docs/INTERFACES.md for full documentation
 */
export type {
  SignalProtocolRelayGroupServer,
  SignalProtocolRelayServer,
  ContentKind,
  DeliveryClass,
  Envelope,
  DeviceInfo,
  DeviceType,
  DeviceRegistration,
  PreKeyUpload,
  PreKeyInventory,
  PreKeyMetadata,
  AccountIdentityProvisioning,
  AccountIdentityRotation,
  GroupChangeEntry,
  GroupMemberDevice,
  PreKeyPublicationPlan,
  SignalProtocolRelayConnectionReason,
  SignalProtocolRelayConnectionState,
  SealedSenderAuth,
  Unsubscribe,
} from "./remote/signal-relay/types";

export type {
  RemoteObjectCompleteUploadRequest,
  RemoteObjectDeleteRequest,
  RemoteObjectDownload,
  RemoteObjectDownloadRequest,
  RemoteObjectUpload,
  RemoteObjectUploadReceipt,
  RemoteObjectUploadRequest,
  SignalProtocolRemoteObjectStore,
} from "./remote/object-store";
export {
  RemoteObjectUploadError,
  RemoteObjectUploadFailureCode,
} from "./remote/object-store";
export type { RemoteObjectUploadFailure } from "./remote/object-store";

// ============================================================================
// TYPE EXPORTS
// ============================================================================

// Key types - from canonical keys module
export type {
  PublicKey,
  PrivateKey,
  Signature,
  Ciphertext,
  KeyPair,
  IdentityKeyPair,
  EcSignedPreKey,
  EcOneTimePreKey,
  KyberPreKey,
  PreKeyBundle,
} from "./keys";

// Other types - from types/
export type {
  // Session types
  SessionState,
  SessionRecord,
  SessionRecordMetadata,
  ReceiverChain,
  TripleRatchetState,
  SPQRState,
  SCKAState,
  KDFChain,

  // Message types
  MessageHeader,
  RatchetMessage,
  PreKeyMessage,

  // API types
  SignalProtocolClient,
  SignalProtocolManager,
  SignalProtocolLocalStore,
  SignalProtocolLocalSecretVault,
  MessageRecord,
  PreKeyRotationResult,
  SkippedSenderMessageKey,

  // Focused store interfaces with independently replaceable responsibilities.
  IdentityKeyStore,
  EcOneTimePreKeyStore,
  EcSignedPreKeyStore,
  KyberLastResortPreKeyStore,
  KemPreKeyStore,
  SessionStore,
  SesameStore,
  SenderKeyStore,
  SenderKeyHandoffDevice,
  SenderKeyHandoffRecord,
  SenderKeyHandoffStore,
  SenderKeyRecordWriteOptions,
  SetDeviceRecordOptions,
  ProtocolStore,
  SessionTrustCommit,

  // Error context
  EncryptionErrorContext,

  // Utility types
  Base64,
  Hex,
  Bytes,
} from "./types";

// Event hooks (callbacks for SignalProtocolClient) - from client/
export type {
  SignalProtocolClientHooks,
  HookName,
  DecryptedEnvelope,
  DeliveredEvent,
  DeliveryErrorCause,
  DeliveryErrorEvent,
  DeliveryRecoveredEvent,
  DeliverySource,
  ReceiveExpiredEvent,
  RetryTerminalClass,
  RetryTerminalEvent,
  RetryTerminalRecoveryEvent,
  SendOutcomeEvent,
} from "./client/contracts/event-hooks";
export type { GroupInitStatus } from "./client/groups/group-init-status";
export type { IdentityChangedEvent } from "./client/core/identity-change";
export type { KeyTransparencyFailureEvent } from "./client/key-transparency/event";
export type {
  KeyTransparencyCheckOutcome,
  KeyTransparencyUnavailableReason,
} from "./client/key-transparency/verified-search";

// Error types, message types, and enums
export {
  EncryptionError,
  EncryptionErrorCode,
  MessageType,
  ContentHint,
  IdentityKeyChange,
  TrustDirection,
} from "./types";

/*
 * Errors an application is expected to catch and branch on, each beside its
 * type guard.
 *
 * The rule this list follows has two clauses. An error reaches the barrel when
 * the SDK throws it, and when handling it is a decision the application has to
 * make. Verifying a safety number and re-authorizing a sealed send are two such
 * decisions. Errors that only report a failure the application cannot act on
 * differently stay on `/types`, which re-exports every one of them.
 *
 * The first clause is not decoration. Two of the errors this list originally
 * named are thrown nowhere in the SDK. Promoting them would have advertised a
 * branch that can never be taken. An error-surface check in the engineering
 * repository decides that question by parsing for construction sites, and holds
 * this list to its answer. It is one of the checks `docs/ASSURANCE.md` describes,
 * and like the rest of them it is not part of the published export.
 */
export {
  SealedSenderAuthError,
  isSealedSenderAuthError,
  UntrustedIdentityError,
  isUntrustedIdentityError,
} from "./types/errors";

// Protocol constants (device IDs, limits) - co-located with types
export {
  DEFAULT_DEVICE_ID,
  MIN_REGISTRATION_ID,
  MAX_REGISTRATION_ID,
  ONE_TIME_PREKEY_BATCH_SIZE,
} from "./types/protocol-constants";

// Version constants - spec versions and wire format versions
export {
  // Signal Protocol specification versions
  PQXDH_SPEC,
  DOUBLE_RATCHET_SPEC,
  SENDER_KEY_SPEC,
  SESAME_SPEC,
  ML_KEM_BRAID_SPEC,

  // Wire format versions (our serialization format)
  MESSAGE_FORMAT,
  SESSION_FORMAT,
  SENDER_KEY_FORMAT,
} from "./versions";
