/**
 * OpenE2EE Signal Protocol SDK - Modern Public API
 *
 * This is the main entry point for the OpenE2EE Signal Protocol SDK's protocol implementation.
 * It follows modern TypeScript/JavaScript SDK patterns with factory-based initialization,
 * namespaced utilities, and clean exports.
 *
 * ## Hosted client: createHostedSignalProtocolClient()
 *
 * ```typescript
 * import { createHostedSignalProtocolClient } from '@open-e2ee/signal-protocol-sdk';
 *
 * // Supply a device-local store and the configured identity-provider callback.
 * const signalRelayUrl = process.env.OPEN_E2EE_SIGNAL_RELAY_URL!;
 * const signal = await createHostedSignalProtocolClient({
 *   adapters: { storage },
 *   hosted: { relayUrl: signalRelayUrl, getIdentityAssertion },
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
 * ## Architecture
 *
 * - **DefaultSignalProtocolClient**: Primary API (factory pattern, type-safe initialization)
 * - **Namespaces**: Organized utilities (safety, keys, encoding)
 * - **Types**: TypeScript definitions
 * - **Internal Protocol**: SCREAMING_SNAKE_CASE matching Signal Protocol notation
 *
 * See ARCHITECTURE.md for package boundaries and naming conventions.
 */

// ============================================================================
// PRIMARY API: createSignalProtocolClient() and DefaultSignalProtocolClient
// ============================================================================

/**
 * Modern Signal Protocol client.
 *
 * @deprecated Direct `DefaultSignalProtocolClient` root export is removed in v16.0.0.
 * Use `createSignalProtocolClient()` from `@open-e2ee/signal-protocol-sdk` (or
 * `createRelayClient()` from `@open-e2ee/signal-protocol-sdk/relay`).
 */
export { DefaultSignalProtocolClient } from "./client";

/**
 * @deprecated Import `bindRelayLifecycle`, `RelayLifecycleAppState`, and
 * `RelayLifecycleOptions` from `@open-e2ee/signal-protocol-sdk/relay`.
 * Removed from root in v16.0.0.
 */
export {
  bindSignalProtocolRelayLifecycle,
  type SignalProtocolRelayLifecycleAppState,
  type SignalProtocolRelayLifecycleOptions,
} from "./client/signal-relay-wire/signal-relay-lifecycle";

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

/**
 * @deprecated Import canonical Relay factories, helpers, client facets, and errors
 * from `@open-e2ee/signal-protocol-sdk/relay`. Removed from root in v16.0.0.
 */
export {
  HostedSignalProtocolRelayDeviceLinkError,
  HostedSignalProtocolRelayDeviceLinkRequiredError,
  HostedSignalProtocolRelayDeviceProvisioningError,
  HostedSignalProtocolRelayDeviceRevokedError,
  HostedSignalProtocolRelayDeviceUnknownError,
  HostedSignalProtocolRelayHttpError,
  HostedSignalProtocolRelayPresenceError,
  HostedSignalProtocolRelayUpgradeRequiredError,
  advanceHostedSignalProtocolRelayIdentityMigration,
  approveHostedSignalProtocolRelayDeviceLink,
  createHostedSignalProtocolClient,
  hostedSignalProtocolRelayDeviceOwnedIdentity,
  hostedSignalProtocolRelayMemberIdentity,
  hostedSignalProtocolRelayPresence,
  hostedSignalProtocolRelaySandboxIdentity,
  hostedSignalProtocolRelayWakePresence,
  joinHostedSignalProtocolRelayAccount,
  linkHostedSignalProtocolRelayDevice,
  listHostedSignalProtocolRelayDevices,
  pullHostedSignalProtocolRelayAfterWake,
  registerHostedSignalProtocolRelayPush,
  removeHostedSignalProtocolRelayDevice,
  renameHostedSignalProtocolRelayDevice,
  removeHostedSignalProtocolRelayPush,
  resetRemovedHostedSignalProtocolRelayDevice,
  sendHostedSignalProtocolRelayFirstSync,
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

/**
 * @deprecated Import canonical Relay types from `@open-e2ee/signal-protocol-sdk/relay`.
 * Removed from root in v16.0.0.
 */
export type {
  HostedSignalProtocolRelayBootstrapAdapter,
  HostedSignalProtocolRelayBootstrapRequest,
  HostedSignalProtocolRelayBootstrapResult,
  HostedSignalProtocolRelayDeviceAuthentication,
  HostedSignalProtocolRelayDeviceLinkApprovalOptions,
  HostedSignalProtocolRelayDeviceProvisioningErrorCode,
  HostedSignalProtocolRelayDeviceResetOptions,
  HostedSignalProtocolRelayIdentityMigrationAction,
  HostedSignalProtocolRelayIdentityMigrationAdapter,
  HostedSignalProtocolRelayIdentityMigrationOptions,
  HostedSignalProtocolRelayIdentityMigrationRequest,
  HostedSignalProtocolRelayIdentityMigrationSnapshot,
  HostedSignalProtocolRelayIdentityMigrationState,
  HostedSignalProtocolRelayIdentityProgress,
  HostedSignalProtocolRelayIdentityProgressCallback,
  HostedSignalProtocolRelayJoinOptions,
  HostedSignalProtocolRelayJoinResult,
  HostedSignalProtocolRelayManagedDeviceLinkAdapter,
  HostedSignalProtocolRelayManagedDeviceLinkOptions,
  HostedSignalProtocolRelayManagedDeviceLinkRequest,
  HostedSignalProtocolRelayManagedDeviceLinkResult,
  HostedSignalProtocolRelayMemberIdentity,
  HostedSignalProtocolRelayMemberStatement,
  HostedSignalProtocolRelayMemberStatementOptions,
  ExternalMemberIdentityMode,
  MemberIdentityEcho,
  MemberResolveResult,
  HostedSignalProtocolRelayOwnDevice,
  HostedSignalProtocolRelayOwnDevicesChangedCallback,
  HostedSignalProtocolRelayFirstSyncBundle,
  HostedSignalProtocolRelayFirstSyncCallback,
  HostedSignalProtocolRelayFirstSyncContact,
  HostedSignalProtocolRelayFirstSyncOptions,
  HostedSignalProtocolRelayPresence,
  HostedSignalProtocolRelayPresenceAccount,
  HostedSignalProtocolRelayPresenceApproximateLastSeen,
  HostedSignalProtocolRelayPresenceAudience,
  HostedSignalProtocolRelayPresenceErrorCode,
  HostedSignalProtocolRelayPresenceLastSeenPolicy,
  HostedSignalProtocolRelayPresenceMode,
  HostedSignalProtocolRelayPresencePolicy,
  HostedSignalProtocolRelayPresenceSetting,
  HostedSignalProtocolRelayPresenceStatus,
  HostedSignalProtocolRelayPresenceVisibility,
  HostedSignalProtocolRelayProfileKeys,
  HostedSignalProtocolRelayPushRegistration,
  HostedSignalProtocolRelayRegistrationPreKey,
  HostedSignalProtocolRelayRegistrationPreKeys,
  HostedSignalProtocolRelayTokenPushRegistration,
  HostedSignalProtocolRelayWakeClient,
  HostedSignalProtocolRelayWakeOptions,
  HostedSignalProtocolRelayWakePresence,
  HostedSignalProtocolRelayWakeResult,
  HostedSignalProtocolRelayWebPushRegistration,
  HostedSignalProtocolClientOptions,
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

/**
 * @deprecated Import `RelaySealedSenderConfig` from `@open-e2ee/signal-protocol-sdk/relay`.
 * Removed from root in v16.0.0.
 */
export type { HostedSealedSenderConfig } from "./client/config";

/**
 * @deprecated Import canonical client attachment types from
 * `@open-e2ee/signal-protocol-sdk/attachments` or `@open-e2ee/signal-protocol-sdk/client`.
 * Removed from root in v16.0.0.
 */
export type {
  SignalProtocolClientDeleteLocalAttachmentInput,
  SignalProtocolClientLoadedLocalAttachment,
  SignalProtocolClientLoadLocalAttachmentInput,
  SignalProtocolClientMedia,
  SignalProtocolClientMediaAbandonmentResult,
  SignalProtocolClientMediaCompletedResult,
  SignalProtocolClientMediaCleanupInput,
  SignalProtocolClientMediaCleanupResult,
  SignalProtocolClientMediaConfig,
  SignalProtocolClientMediaDownloadCompletedResult,
  SignalProtocolClientMediaDownloadInput,
  SignalProtocolClientMediaDownloadNotNeededResult,
  SignalProtocolClientMediaDownloadResult,
  SignalProtocolClientMediaFailedResult,
  SignalProtocolClientMediaOperationOptions,
  SignalProtocolClientMediaOperationResult,
  SignalProtocolClientMediaPendingResult,
  SignalProtocolClientMediaProcessResult,
  SignalProtocolClientMediaSkippedResult,
  SignalProtocolClientMediaUploadCompletedResult,
  SignalProtocolClientMediaUploadInput,
  SignalProtocolClientMediaUploadResult,
  SignalProtocolClientProcessPendingMediaOptions,
  SignalProtocolClientSaveDownloadedAttachmentInput,
  SignalProtocolClientSaveUploadedAttachmentInput,
  SignalProtocolClientSyncDeleteInput,
} from "./client";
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
/**
 * @deprecated Import `RelayProtocolError`, `RelayProtocolErrorCode`, and
 * `RelayProtocolRoute` from `@open-e2ee/signal-protocol-sdk/relay`.
 * Removed from root in v16.0.0.
 */
export {
  SignalProtocolRelayProtocolError,
  type SignalProtocolRelayProtocolErrorCode,
  type SignalProtocolRelayProtocolRoute,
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
/**
 * @deprecated Import `AttachmentDeleteSyncInput` from `@open-e2ee/signal-protocol-sdk/attachments`.
 * Removed from root in v16.0.0.
 */
export type { MediaAttachmentDeleteSyncInput } from "./client/contracts/content-adapter";
export type { ForceKeyResetResult, PreKeyStatusResult } from "./client/prekeys/prekeys";
export { EndorsementManager } from "./client/groups/endorsement-manager";
export { createDefaultSignalProtocolContentAdapter } from "./client/contracts/content-adapter";
/**
 * @deprecated Import blocking APIs from `@open-e2ee/signal-protocol-sdk/blocking`.
 * Removed from root in v16.0.0.
 */
export {
  SignalProtocolBlockingManager,
  type SignalProtocolBlockingManagerOptions,
  type BlockedRecipientEntry,
  type SignalProtocolBlockingStore,
  type SignalProtocolBlockingMirror,
  type SignalProtocolBlockingHooks,
} from "./blocking";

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
 *
 * @example Using custom logger with DefaultSignalProtocolClient
 * ```typescript
 * import { createSignalProtocolClient } from '@open-e2ee/signal-protocol-sdk';
 *
 * const signal = await createSignalProtocolClient({
 *   identity: { userId },
 *   adapters: { storage },
 *   logger: {
 *     info: (msg, data) => myLogger.log('info', msg, data),
 *     error: (msg, err) => myLogger.log('error', msg, err),
 *     warn: (msg, data) => myLogger.log('warn', msg, data)
 *   }
 * });
 * ```
 */
export {
  createDefaultSignalProtocolLogger,
  defaultSignalProtocolLogger,
  resolveSignalProtocolLogger,
} from "./logger";

// ============================================================================
// NAMESPACED UTILITIES
// ============================================================================

// NOTE: crypto is internal-only. For app-owned attachment download/cache flows,
// use the stable `@open-e2ee/signal-protocol-sdk/files` subpath instead of reaching into
// internal crypto modules.

import * as safety from "./safety";
/**
 * Safety number utilities
 *
 * Import directly from sub-path for cleaner imports:
 * ```typescript
 * import { generateCompositeSafetyNumber, compareSafetyNumbers } from '@open-e2ee/signal-protocol-sdk/safety';
 * ```
 *
 * Or use namespace import:
 * ```typescript
 * import { safety } from '@open-e2ee/signal-protocol-sdk';
 * safety.generateCompositeSafetyNumber(...);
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
import * as blocking from "./blocking";
import * as media from "./media";
/**
 * @deprecated Import from `@open-e2ee/signal-protocol-sdk/blocking`.
 * Removed from root in v16.0.0.
 */
export { blocking };
/**
 * @deprecated Import canonical attachment APIs from `@open-e2ee/signal-protocol-sdk/attachments`.
 * Removed from root in v16.0.0.
 */
export { media };
/**
 * @deprecated Import canonical `Attachment*` APIs from `@open-e2ee/signal-protocol-sdk/attachments`.
 * Removed from root in v16.0.0.
 */
export {
  MediaAttachmentFlag,
  MediaAttachmentJobOperation,
  MediaAttachmentJobPriority,
  MediaAttachmentJobSource,
  MediaAttachmentJobExecutionStatus,
  MediaAttachmentMessageType,
  MediaAttachmentError,
  MediaAttachmentErrorCode,
  createMediaAttachmentMessage,
  createMediaAttachmentDeliveryId,
  createMediaAttachmentId,
  createMediaAttachmentPointer,
  createByteRangeMediaAttachmentTransfer,
  createTusMediaAttachmentTransfer,
  deleteMediaAttachment,
  downloadMediaAttachment,
  executeMediaAttachmentJob,
  MediaAttachmentCleanupReason,
  MEDIA_ATTACHMENT_POLICY_DEFAULTS,
  MEDIA_ATTACHMENT_POLICY_PRESETS,
  parseMediaAttachmentMessage,
  planMediaAttachmentCleanup,
  planMediaAttachmentCleanupJobs,
  planMediaAttachmentDownloadJob,
  planMediaAttachmentDeleteSync,
  planMediaAttachmentOpen,
  planMediaAttachmentProcessing,
  planMediaAttachmentUploadJob,
  prepareMediaAttachmentUpload,
  prepareMediaAttachmentUploadData,
  uploadPreparedMediaAttachment,
  resolveMediaAttachment,
  serializeMediaAttachmentMessage,
  validateMediaAttachmentPolicy,
} from "./media";
/**
 * @deprecated Import canonical `Attachment*` types from `@open-e2ee/signal-protocol-sdk/attachments`.
 * Removed from root in v16.0.0.
 */
export type {
  CreateMediaAttachmentPointerInput,
  DeleteMediaAttachmentOptions,
  DeleteMediaAttachmentResult,
  ByteRangeMediaAttachmentPartialStore,
  ByteRangeMediaAttachmentTransferOptions,
  MediaAttachmentBackgroundJob,
  MediaAttachmentCheckpointCallback,
  MediaAttachmentCleanupPlan,
  MediaAttachmentCleanupReason as MediaAttachmentCleanupReasonValue,
  MediaAttachmentErrorCode as MediaAttachmentErrorCodeValue,
  MediaAttachmentFlag as MediaAttachmentFlagValue,
  MediaAttachmentJobOperation as MediaAttachmentJobOperationValue,
  MediaAttachmentJobPriority as MediaAttachmentJobPriorityValue,
  MediaAttachmentJobSource as MediaAttachmentJobSourceValue,
  MediaAttachmentJobExecutionStatus as MediaAttachmentJobExecutionStatusValue,
  MediaAttachmentJobExecutionResult,
  MediaAttachmentJobSkipReason,
  MediaAttachmentMessage,
  MediaAttachmentMessageType as MediaAttachmentMessageTypeValue,
  MediaAttachmentPointer,
  MediaAttachmentProcessingPlan,
  MediaAttachmentPolicy,
  MediaAttachmentProgress,
  MediaAttachmentProgressCallback,
  MediaAttachmentRetryOptions,
  MediaAttachmentResumeState,
  MediaAttachmentTransfer,
  MediaAttachmentTransferCheckpoint,
  MediaAttachmentTransferOptions,
  MediaAttachmentUploadResponse,
  MediaAttachmentUploadJobData,
  MediaAttachmentKnownIds,
  MediaAttachmentOpenDecision,
  ExecuteMediaAttachmentJobOptions,
  PlanMediaAttachmentCleanupJobsInput,
  PlanMediaAttachmentDeleteSyncInput,
  PlanMediaAttachmentDownloadJobInput,
  PlanMediaAttachmentOpenInput,
  PlanMediaAttachmentProcessingInput,
  PlanMediaAttachmentUploadJobInput,
  PrepareMediaAttachmentUploadOptions,
  PreparedMediaAttachmentUpload,
  MediaAttachmentPreparedUploadStore,
  ResolveMediaAttachmentOptions,
  ResolvedMediaAttachment,
  TusMediaAttachmentTransferOptions,
} from "./media";

// Group ID utilities (package-owned prefix format)
//
// Full group contracts and managers live on `@open-e2ee/signal-protocol-sdk/groups`.
/**
 * @deprecated Import group ID utilities from `@open-e2ee/signal-protocol-sdk/groups`.
 * Removed from root in v16.0.0.
 */
export {
  GROUP_ID_PREFIX,
  createGroupId,
  extractGroupId,
  isGroupId,
} from "./internal/groups/group-id";

/**
 * @deprecated Import `GroupId` from `@open-e2ee/signal-protocol-sdk/groups`.
 * Removed from root in v16.0.0.
 */
export type { GroupId } from "./internal/groups/group-id";

/**
 * @deprecated Import group trust-root utilities from `@open-e2ee/signal-protocol-sdk/groups`.
 * Removed from root in v16.0.0.
 */
export {
  GROUP_TRUST_ROOT_VERSION,
  decodeGroupTrustRoot,
  encodeGroupTrustRoot,
} from "./internal/groups/trust-root";

/**
 * @deprecated Import `GroupTrustRoot` from `@open-e2ee/signal-protocol-sdk/groups`.
 * Removed from root in v16.0.0.
 */
export type { GroupTrustRoot } from "./internal/groups/trust-root";

/**
 * Remote infrastructure interfaces (DI contracts)
 *
 * - **SignalProtocolRelayServer**: Envelope delivery, device registry, and prekeys
 * - **SignalProtocolRemoteObjectStore**: Brokered remote storage for encrypted objects
 *
 * @see docs/INTERFACES.md for full documentation
 *
 * @example
 * ```typescript
 * import {
 *   createSignalProtocolClient,
 *   type SignalProtocolLocalStore,
 *   type SignalProtocolRelayServer,
 *   type SignalProtocolRemoteObjectStore,
 * } from '@open-e2ee/signal-protocol-sdk';
 *
 * // Supply the application's authenticated adapters.
 * function createClient(
 *   userId: string,
 *   storage: SignalProtocolLocalStore,
 *   relay: SignalProtocolRelayServer,
 *   remoteObjectStore: SignalProtocolRemoteObjectStore,
 * ) {
 *   return createSignalProtocolClient({
 *     identity: { userId },
 *     adapters: { storage, relay, remoteObjectStore },
 *   });
 * }
 * ```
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

  // Address types (ProtocolAddress exported as value above for namespace functions)

  // Message types
  MessageHeader,
  RatchetMessage,
  PreKeyMessage,

  // NOTE: EncryptedFile, FileEncryptionKey, EncryptedPhoto, and
  // PhotoEncryptionKey are not exported. These are app-domain types that
  // belong in the app layer, alongside whatever encryption wrappers the
  // application needs.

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

// Supporting types referenced by public client, store, relay, and group APIs.
/**
 * @deprecated Import SESAME types from `@open-e2ee/signal-protocol-sdk/types`.
 * Removed from root in v16.0.0.
 */
export type {
  DeviceRecord,
  RetryRequest,
  SesameMessage,
  SesameStats,
  UserRecord,
} from "./internal/sesame/types";
/**
 * @deprecated Import group contracts from `@open-e2ee/signal-protocol-sdk/groups`.
 * Removed from root in v16.0.0.
 */
export type {
  GroupAuthorization,
  GroupServer,
  GroupStateStore,
  GroupSnapshot,
  GroupMemberInput,
  PresentedGroupMemberInput,
  InvitedGroupMemberInput,
} from "./internal/groups/manager";
/**
 * @deprecated Import `DecryptedGroup` from `@open-e2ee/signal-protocol-sdk/groups`.
 * Removed from root in v16.0.0.
 */
export type { DecryptedGroup } from "./internal/groups/types";
/**
 * @deprecated Import group receive types from `@open-e2ee/signal-protocol-sdk/groups`.
 * Removed from root in v16.0.0.
 */
export type {
  GroupReceiveRecord,
  GroupFetchState,
  GroupFetchDenial,
  GroupRecordSource,
  GroupUnverifiedOrigin,
} from "./internal/groups/receive-record";
/**
 * @deprecated Import `SenderKeyState` from `@open-e2ee/signal-protocol-sdk/types`.
 * Removed from root in v16.0.0.
 */
export type { SenderKeyState } from "./internal/protocol/sender-keys/manager";
/**
 * @deprecated Internal protocol state types are removed from the public root in v16.0.0.
 */
export type {
  MLKEMBraidAgentState,
  MLKEMBraidMessage,
} from "./internal/protocol/spqr/ml-kem-braid/types";
/**
 * @deprecated Internal HKDF info string type is removed from the public root in v16.0.0.
 */
export type { ResolvedSPQRInfoStrings } from "./internal/crypto/kdf/hkdf";
/**
 * @deprecated Internal protocol version negotiation type is removed from the public root in v16.0.0.
 */
export type { VersionNegotiationState } from "./internal/protocol/version";
/**
 * @deprecated Import `ServiceId` from `@open-e2ee/signal-protocol-sdk/zk/groups`.
 * Removed from root in v16.0.0.
 */
export type { ServiceId } from "./internal/protocol/zk/groups/uid-struct";
/**
 * @deprecated Import `CredentialPublicKey` from `@open-e2ee/signal-protocol-sdk/zk/credentials`.
 * Removed from root in v16.0.0.
 */
export type { CredentialPublicKey } from "./internal/protocol/zk/credentials/credentials";
/**
 * @deprecated Import `VerificationFailure` from `@open-e2ee/signal-protocol-sdk/zk/credentials`.
 * Removed from root in v16.0.0.
 */
export { VerificationFailure } from "./internal/protocol/zk/credentials/issuance";
/**
 * @deprecated Import endorsement public keys from `@open-e2ee/signal-protocol-sdk/zk/credentials`.
 * Removed from root in v16.0.0.
 */
export { ServerDerivedPublicKey, ServerRootPublicKey } from "./internal/protocol/zk/credentials/endorsements";


// Event hooks (callbacks for DefaultSignalProtocolClient) - from client/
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
/**
 * @deprecated Import `KeyTransparencyVerificationError` and `KeyTransparencyFailureCode`
 * from `@open-e2ee/signal-protocol-sdk/client`. Removed from root in v16.0.0.
 */
export {
  KeyTransparencyVerificationError,
  type KeyTransparencyFailureCode,
} from "./internal/protocol/key-transparency/errors";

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

// NOTE: Cryptographic constants moved to internal. Import from './internal/crypto' if needed.

// Protocol constants (device IDs, limits) - co-located with types
export {
  DEFAULT_DEVICE_ID,
  MIN_REGISTRATION_ID,
  MAX_REGISTRATION_ID,
  ONE_TIME_PREKEY_BATCH_SIZE,
} from "./types/protocol-constants";

// Protocol limits
/**
 * @deprecated Internal Double Ratchet limit constants are removed from the public root in v16.0.0.
 */
export {
  MAX_MESSAGE_KEYS,
  MAX_SKIP,
  MAX_RECEIVER_CHAINS,
} from "./internal/protocol/double-ratchet";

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

/**
 * @deprecated Removed in v16.0.0. Use `PQXDH_SPEC` and the exported format constants directly.
 */
export {
  X3DH_SPEC,
  parseVersion,
  isCompatible,
  formatVersion,
} from "./versions";

// NOTE: Protocol state types (DoubleRatchetState, SenderKeyState, etc.) moved to internal.
// Internal crypto remains outside the supported public surface.

// Sender-key type re-export for boundary-safe composition
/**
 * @deprecated Import `SenderKeyDistributionMessage` from `@open-e2ee/signal-protocol-sdk/client`.
 * Removed from root in v16.0.0.
 */
export type { SenderKeyDistributionMessage } from "./internal/protocol/sender-keys";

/**
 * @deprecated Import `resumeRelayClient` and `RelayResumeError` from
 * `@open-e2ee/signal-protocol-sdk/relay`. Removed from root in v16.0.0.
 */
export { resumeHostedSignalProtocolClient, HostedSignalProtocolRelayResumeError } from './client';
/**
 * @deprecated Import `RelayResumeOptions`, `RelayResumeErrorCode`, `RelayResumePhase`,
 * `RelayResumeProgress`, and `RelayResumeProgressCallback` from
 * `@open-e2ee/signal-protocol-sdk/relay`. Removed from root in v16.0.0.
 */
export type { HostedSignalProtocolResumeOptions, HostedSignalProtocolRelayResumeErrorCode, HostedSignalProtocolRelayResumePhase,
  HostedSignalProtocolRelayResumeProgress,
  HostedSignalProtocolRelayResumeProgressCallback } from './client';

/**
 * @deprecated Import `deleteAccount`, `readAccountDeletion`, `AccountDeletionError`,
 * `AccountDeletionOptions`, `AccountDeletionReceipt`, and `AccountDeletionErrorCode` from
 * `@open-e2ee/signal-protocol-sdk/relay`. Removed from root in v16.0.0.
 */
export {
  deleteHostedSignalProtocolRelayAccount,
  readHostedSignalProtocolRelayAccountDeletion,
  HostedSignalProtocolRelayAccountDeletionError,
  type HostedSignalProtocolRelayAccountDeletionOptions,
  type HostedSignalProtocolRelayAccountDeletionReceipt,
  type HostedSignalProtocolRelayAccountDeletionErrorCode,
} from './client/signal-relay/hosted-account-deletion';
