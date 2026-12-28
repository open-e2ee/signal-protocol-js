/**
 * Signal Protocol client module (`@open-e2ee/signal-protocol-sdk/client`).
 *
 * Exposes `createSignalProtocolClient()`, client configuration, retry helpers,
 * headless prekey rotation, endorsement caching, and client attachment/event contracts.
 *
 * For OpenE2EE Signal Protocol Relay clients, facets, helpers, and errors,
 * import from `@open-e2ee/signal-protocol-sdk/relay`.
 */
export {
  createSignalProtocolClient,
  createSignalProtocolClientConfig,
  type SignalProtocolClientAdapterConfig,
  type SignalProtocolClientAdapterConfig as ClientAdapterConfig,
  type SignalProtocolClientCompositionOptions,
  type SignalProtocolClientCompositionOptions as ClientCompositionOptions,
  type SignalProtocolClientIdentityConfig,
  type SignalProtocolClientIdentityConfig as ClientIdentityConfig,
} from "./compose";
export type {
  GetIdentityAssertion,
  ExternalMemberIdentityMode,
  MemberIdentityEcho,
  MemberResolveResult,
  IdentityAssertionAssurance,
  IdentityAssertionProviderRole,
  IdentityAssertionPurpose,
  IdentityAssertionRequest,
} from "./signal-relay/bootstrap";
export {
  BraidPolicy,
  PostQuantumPolicy,
  getActiveIdentityTypes,
  SEALED_SENDER_CERTIFICATE_JITTER_MS,
  SEALED_SENDER_CERTIFICATE_MARGIN_MS,
  SEALED_SENDER_RESEAL_SKEW_MS,
} from "./config";
export type {
  ContentRecoveryDisabledReason,
  ContentRecoveryMode,
  ContentRecoveryPolicy,
  ContentRecoveryStatus,
  GroupMembershipSource,
  ReceiveQueuePolicy,
  SealedSenderAccessMode,
  SealedSenderConfig,
  SealedSenderDeliveryMode,
  SealedSenderIdentifiedFallbackEvent,
  SelfHostedSealedSenderConfig,
  SignalProtocolConfig,
  SignalProtocolClientConfig,
  SignalProtocolClientConfig as ClientConfig,
  StorageProtectionLevel,
} from "./config";
export {
  isImplicitContentType,
  MAX_RECEIVE_WORK_AGE_MS,
  MAX_RESENDABLE_CONTENT_RETENTION_MS,
  MAX_RETRY_RESPONSES_PER_MESSAGE,
  MESSAGE_RECORD_TTL_MS,
  RECEIVE_QUEUE_DEFAULT_BLOCKED_GROUP_SHARE,
  RECEIVE_QUEUE_DEFAULT_MAX_BYTES,
  RECEIVE_QUEUE_DEFAULT_MAX_ITEMS,
  RESENDABLE_CONTENT_RETENTION_MS,
  RETRY_PLACEHOLDER_DEADLINE_MS,
  SEND_LOG_RESEND_JOB_TTL_MS,
} from "./constants";
export type {
  CachedMemberEndorsement,
  EndorsementCacheStore,
} from "./endorsement-manager";
export {
  checkRotationNeeded,
  rotateKeysHeadless,
  type HeadlessRotationOptions,
} from "./headless";
export {
  isRetryableError,
  withRetry,
  type SignalProtocolRetryConfig,
} from "../internal/retry";
export type {
  AttachmentTransferOptions,
  SignalProtocolClientContext,
  SignalProtocolClientContext as ClientContext,
  DataMessageInput,
  DeliveryReceipt,
  DownloadedAttachment,
  OutgoingMessageError,
  PreparedAttachmentUpload,
  ReceiptType,
  SendOptions,
  SendResult,
  SafetyNumber,
  SafetyNumberConfirmation,
  SessionHealthIssue,
  SessionHealthStatus,
  TypingIndicator,
} from "./contracts/types";
export { isOutgoingMessageError } from "./contracts/types";
export {
  DeviceSetReconciliationError,
  type DeviceSetDevice,
  type DeviceSetLastRefusal,
  type DeviceSetPhase,
  type DeviceSetRefusalAccount,
  type DeviceSetUnresolved,
  type DeviceSetUnresolvedReason,
} from "./send/device-set-reconciliation";
export {
  GroupReceiveRefusedError,
  type GroupReceiveDenial,
  GroupReceiveUnavailableError,
  type GroupReceiveUnavailability,
  GroupResendDeferredError,
} from "./groups/group-receive-authorization";
export type {
  BlockedRecipientsSyncInput,
  FirstSyncInput,
  GroupContentContext,
  GroupKeySyncInput,
  InspectedSignalProtocolContent,
  ParsedReceiptContent,
  ParsedTypingContent,
  ParsedSyncContent,
  ConfigurationSyncInput,
  ReadSyncEntryInput,
  RecipientUsernameSyncInput,
  SentSyncTranscriptInput,
  TaskNotificationAckSyncInput,
  UsernameStateSyncInput,
  VerificationStateSyncInput,
  ViewOnceOpenSyncInput,
  SignalProtocolContentAdapter,
} from "./contracts/content-adapter";
export {
  createDefaultSignalProtocolContentAdapter,
  createDefaultSignalProtocolContentAdapter as createContentAdapter,
} from "./contracts/content-adapter";
export type {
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
  SignalProtocolClientHooks,
  SignalProtocolClientHooks as ClientHooks,
} from "./contracts/event-hooks";
export type { GroupInitStatus } from "./groups/group-init-status";
export type { IdentityChangedEvent } from "./core/identity-change";
export type { KeyTransparencyFailureEvent } from "./key-transparency/event";
export type {
  KeyTransparencyCheckOutcome,
  KeyTransparencyUnavailableReason,
} from "./key-transparency/verified-search";
export {
  KeyTransparencyVerificationError,
  type KeyTransparencyFailureCode,
} from "../internal/protocol/key-transparency/errors";
export type {
  SignalProtocolClientDeleteLocalAttachmentInput as DeleteLocalAttachmentInput,
  SignalProtocolClientLoadedLocalAttachment as LoadedLocalAttachment,
  SignalProtocolClientLoadLocalAttachmentInput as LoadLocalAttachmentInput,
  SignalProtocolClientMedia as ClientAttachments,
  SignalProtocolClientMediaAbandonmentResult as ClientAttachmentAbandonmentResult,
  SignalProtocolClientMediaCompletedResult as ClientAttachmentCompletedResult,
  SignalProtocolClientMediaCleanupInput as ClientAttachmentCleanupInput,
  SignalProtocolClientMediaCleanupResult as ClientAttachmentCleanupResult,
  SignalProtocolClientMediaConfig as ClientAttachmentsConfig,
  SignalProtocolClientMediaDownloadCompletedResult as ClientAttachmentDownloadCompletedResult,
  SignalProtocolClientMediaDownloadInput as ClientAttachmentDownloadInput,
  SignalProtocolClientMediaDownloadNotNeededResult as ClientAttachmentDownloadNotNeededResult,
  SignalProtocolClientMediaDownloadResult as ClientAttachmentDownloadResult,
  SignalProtocolClientMediaFailedResult as ClientAttachmentFailedResult,
  SignalProtocolClientMediaOperationOptions as ClientAttachmentOperationOptions,
  SignalProtocolClientMediaOperationResult as ClientAttachmentOperationResult,
  SignalProtocolClientMediaPendingResult as ClientAttachmentPendingResult,
  SignalProtocolClientMediaProcessResult as ClientAttachmentProcessResult,
  SignalProtocolClientMediaSkippedResult as ClientAttachmentSkippedResult,
  SignalProtocolClientMediaUploadCompletedResult as ClientAttachmentUploadCompletedResult,
  SignalProtocolClientMediaUploadInput as ClientAttachmentUploadInput,
  SignalProtocolClientMediaUploadResult as ClientAttachmentUploadResult,
  SignalProtocolClientProcessPendingMediaOptions as ClientProcessPendingAttachmentsOptions,
  SignalProtocolClientSaveDownloadedAttachmentInput as SaveDownloadedAttachmentInput,
  SignalProtocolClientSaveUploadedAttachmentInput as SaveUploadedAttachmentInput,
  SignalProtocolClientSyncDeleteInput as ClientSyncDeleteInput,
} from "./media/media-queue";

// Re-export ProtocolAddress for type-safe API usage
export { ProtocolAddress } from "../types/address";
export type { ProtocolAddress as ProtocolAddressType } from "../types/address";

// Group messaging types (Sender Keys)
export type { SenderKeyDistributionMessage } from "../internal/protocol/sender-keys";
