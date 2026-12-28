/**
 * Signal Protocol client module.
 *
 * This module exposes the app-facing composition helper and the low-level
 * DefaultSignalProtocolClient class for encrypted messaging.
 *
 * @example
 * ```typescript
 * import { createSignalProtocolClient } from '@open-e2ee/signal-protocol-sdk/client';
 * import { inMemoryStore } from '@open-e2ee/signal-protocol-sdk/local/store/memory';
 *
 * const signal = await createSignalProtocolClient({
 *   identity: { userId: 'alice' },
 *   adapters: { storage: inMemoryStore() },
 * });
 *
 * await signal.send('bob', 'Hello!');
 * ```
 */
export { DefaultSignalProtocolClient } from "./client";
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
export {
  HostedSignalProtocolRelayDeviceLinkError,
  HostedSignalProtocolRelayDeviceRevokedError,
  HostedSignalProtocolRelayDeviceUnknownError,
  HostedSignalProtocolRelayHttpError,
  HostedSignalProtocolRelayPresenceError,
  HostedSignalProtocolRelayUpgradeRequiredError,
  advanceHostedSignalProtocolRelayIdentityMigration,
  createHostedSignalProtocolClient,
  hostedSignalProtocolRelayDeviceOwnedIdentity,
  hostedSignalProtocolRelayMemberIdentity,
  hostedSignalProtocolRelayPresence,
  hostedSignalProtocolRelaySandboxIdentity,
  hostedSignalProtocolRelayWakePresence,
  linkHostedSignalProtocolRelayDevice,
  pullHostedSignalProtocolRelayAfterWake,
  registerHostedSignalProtocolRelayPush,
  removeHostedSignalProtocolRelayPush,
  type GetIdentityAssertion,
  type HostedSignalProtocolRelayBootstrapAdapter,
  type HostedSignalProtocolRelayBootstrapRequest,
  type HostedSignalProtocolRelayBootstrapResult,
  type HostedSignalProtocolRelayDeviceAuthentication,
  type HostedSignalProtocolRelayIdentityMigrationAction,
  type HostedSignalProtocolRelayIdentityMigrationAdapter,
  type HostedSignalProtocolRelayIdentityMigrationOptions,
  type HostedSignalProtocolRelayIdentityMigrationRequest,
  type HostedSignalProtocolRelayIdentityMigrationSnapshot,
  type HostedSignalProtocolRelayIdentityMigrationState,
  type HostedSignalProtocolRelayIdentityProgress,
  type HostedSignalProtocolRelayIdentityProgressCallback,
  type HostedSignalProtocolRelayManagedDeviceLinkAdapter,
  type HostedSignalProtocolRelayManagedDeviceLinkOptions,
  type HostedSignalProtocolRelayManagedDeviceLinkRequest,
  type HostedSignalProtocolRelayManagedDeviceLinkResult,
  type HostedSignalProtocolRelayMemberIdentity,
  type HostedSignalProtocolRelayMemberStatement,
  type HostedSignalProtocolRelayMemberStatementOptions,
  type ExternalMemberIdentityMode,
  type MemberIdentityEcho,
  type MemberResolveResult,
  type HostedSignalProtocolRelayPresence,
  type HostedSignalProtocolRelayPresenceAccount,
  type HostedSignalProtocolRelayPresenceApproximateLastSeen,
  type HostedSignalProtocolRelayPresenceAudience,
  type HostedSignalProtocolRelayPresenceErrorCode,
  type HostedSignalProtocolRelayPresenceLastSeenPolicy,
  type HostedSignalProtocolRelayPresenceMode,
  type HostedSignalProtocolRelayPresencePolicy,
  type HostedSignalProtocolRelayPresenceSetting,
  type HostedSignalProtocolRelayPresenceStatus,
  type HostedSignalProtocolRelayPresenceVisibility,
  type HostedSignalProtocolRelayProfileKeys,
  type HostedSignalProtocolRelayPushPlatform,
  type HostedSignalProtocolRelayPushProfile,
  type HostedSignalProtocolRelayPushRegistration,
  type HostedSignalProtocolRelayRegistrationPreKey,
  type HostedSignalProtocolRelayRegistrationPreKeys,
  type HostedSignalProtocolRelayTokenPushRegistration,
  type HostedSignalProtocolRelayWakeClient,
  type HostedSignalProtocolRelayWakeOptions,
  type HostedSignalProtocolRelayWakePresence,
  type HostedSignalProtocolRelayWakeResult,
  type HostedSignalProtocolRelayWebPushRegistration,
  type HostedSignalProtocolClientOptions,
  type IdentityAssertionAssurance,
  type IdentityAssertionProviderRole,
  type IdentityAssertionPurpose,
  type IdentityAssertionRequest,
} from "./signal-relay/bootstrap";
export {
  joinHostedSignalProtocolRelayAccount,
  type HostedSignalProtocolRelayJoinOptions,
  type HostedSignalProtocolRelayJoinResult,
} from "./signal-relay/provisioning/hosted-device-join";
export {
  approveHostedSignalProtocolRelayDeviceLink,
  listHostedSignalProtocolRelayDevices,
  removeHostedSignalProtocolRelayDevice,
  renameHostedSignalProtocolRelayDevice,
  type HostedSignalProtocolRelayDeviceLinkApprovalOptions,
  type HostedSignalProtocolRelayOwnDevice,
  type HostedSignalProtocolRelayOwnDevicesChangedCallback,
} from "./signal-relay/provisioning/hosted-device-management";
export {
  sendHostedSignalProtocolRelayFirstSync,
  type HostedSignalProtocolRelayFirstSyncBundle,
  type HostedSignalProtocolRelayFirstSyncCallback,
  type HostedSignalProtocolRelayFirstSyncContact,
  type HostedSignalProtocolRelayFirstSyncOptions,
} from "./signal-relay/provisioning/hosted-device-first-sync";
export {
  resetRemovedHostedSignalProtocolRelayDevice,
  type HostedSignalProtocolRelayDeviceResetOptions,
} from "./signal-relay/provisioning/hosted-device-reset";
export { HostedSignalProtocolRelayDeviceLinkRequiredError } from "./signal-relay/hosted-device-link-required-error";
export {
  HostedSignalProtocolRelayDeviceProvisioningError,
  type HostedSignalProtocolRelayDeviceProvisioningErrorCode,
} from "./signal-relay/hosted-device-provisioning-error";
export {
  bindSignalProtocolRelayLifecycle,
  type SignalProtocolRelayLifecycleAppState,
  type SignalProtocolRelayLifecycleOptions,
} from "./signal-relay-wire/signal-relay-lifecycle";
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
  HostedSealedSenderConfig,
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
} from "../utils/retry";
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
  SignalProtocolRelayProtocolError,
  type DeviceSetDevice,
  type DeviceSetLastRefusal,
  type DeviceSetPhase,
  type DeviceSetRefusalAccount,
  type DeviceSetUnresolved,
  type DeviceSetUnresolvedReason,
  type SignalProtocolRelayProtocolErrorCode,
  type SignalProtocolRelayProtocolRoute,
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
  MediaAttachmentDeleteSyncInput,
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
  SignalProtocolClientDeleteLocalAttachmentInput,
  SignalProtocolClientDeleteLocalAttachmentInput as DeleteLocalAttachmentInput,
  SignalProtocolClientLoadedLocalAttachment,
  SignalProtocolClientLoadedLocalAttachment as LoadedLocalAttachment,
  SignalProtocolClientLoadLocalAttachmentInput,
  SignalProtocolClientLoadLocalAttachmentInput as LoadLocalAttachmentInput,
  SignalProtocolClientMedia,
  SignalProtocolClientMedia as ClientAttachments,
  SignalProtocolClientMediaAbandonmentResult,
  SignalProtocolClientMediaAbandonmentResult as ClientAttachmentAbandonmentResult,
  SignalProtocolClientMediaCompletedResult,
  SignalProtocolClientMediaCompletedResult as ClientAttachmentCompletedResult,
  SignalProtocolClientMediaCleanupInput,
  SignalProtocolClientMediaCleanupInput as ClientAttachmentCleanupInput,
  SignalProtocolClientMediaCleanupResult,
  SignalProtocolClientMediaCleanupResult as ClientAttachmentCleanupResult,
  SignalProtocolClientMediaConfig,
  SignalProtocolClientMediaConfig as ClientAttachmentsConfig,
  SignalProtocolClientMediaDownloadCompletedResult,
  SignalProtocolClientMediaDownloadCompletedResult as ClientAttachmentDownloadCompletedResult,
  SignalProtocolClientMediaDownloadInput,
  SignalProtocolClientMediaDownloadInput as ClientAttachmentDownloadInput,
  SignalProtocolClientMediaDownloadNotNeededResult,
  SignalProtocolClientMediaDownloadNotNeededResult as ClientAttachmentDownloadNotNeededResult,
  SignalProtocolClientMediaDownloadResult,
  SignalProtocolClientMediaDownloadResult as ClientAttachmentDownloadResult,
  SignalProtocolClientMediaFailedResult,
  SignalProtocolClientMediaFailedResult as ClientAttachmentFailedResult,
  SignalProtocolClientMediaOperationOptions,
  SignalProtocolClientMediaOperationOptions as ClientAttachmentOperationOptions,
  SignalProtocolClientMediaOperationResult,
  SignalProtocolClientMediaOperationResult as ClientAttachmentOperationResult,
  SignalProtocolClientMediaPendingResult,
  SignalProtocolClientMediaPendingResult as ClientAttachmentPendingResult,
  SignalProtocolClientMediaProcessResult,
  SignalProtocolClientMediaProcessResult as ClientAttachmentProcessResult,
  SignalProtocolClientMediaSkippedResult,
  SignalProtocolClientMediaSkippedResult as ClientAttachmentSkippedResult,
  SignalProtocolClientMediaUploadCompletedResult,
  SignalProtocolClientMediaUploadCompletedResult as ClientAttachmentUploadCompletedResult,
  SignalProtocolClientMediaUploadInput,
  SignalProtocolClientMediaUploadInput as ClientAttachmentUploadInput,
  SignalProtocolClientMediaUploadResult,
  SignalProtocolClientMediaUploadResult as ClientAttachmentUploadResult,
  SignalProtocolClientProcessPendingMediaOptions,
  SignalProtocolClientProcessPendingMediaOptions as ClientProcessPendingAttachmentsOptions,
  SignalProtocolClientSaveDownloadedAttachmentInput,
  SignalProtocolClientSaveDownloadedAttachmentInput as SaveDownloadedAttachmentInput,
  SignalProtocolClientSaveUploadedAttachmentInput,
  SignalProtocolClientSaveUploadedAttachmentInput as SaveUploadedAttachmentInput,
  SignalProtocolClientSyncDeleteInput,
  SignalProtocolClientSyncDeleteInput as ClientSyncDeleteInput,
} from "./media/media-queue";

// Re-export ProtocolAddress for type-safe API usage
export { ProtocolAddress } from "../types/address";
export type { ProtocolAddress as ProtocolAddressType } from "../types/address";

// Group messaging types (Sender Keys)
export type { SenderKeyDistributionMessage } from "../internal/protocol/sender-keys";

export { resumeHostedSignalProtocolClient, type HostedSignalProtocolResumeOptions } from './signal-relay/hosted-resume';
export { HostedSignalProtocolRelayResumeError, type HostedSignalProtocolRelayResumeErrorCode, type HostedSignalProtocolRelayResumePhase,
  type HostedSignalProtocolRelayResumeProgress,
  type HostedSignalProtocolRelayResumeProgressCallback } from './signal-relay/hosted-resume-error';

export {
  deleteHostedSignalProtocolRelayAccount,
  readHostedSignalProtocolRelayAccountDeletion,
  HostedSignalProtocolRelayAccountDeletionError,
  type HostedSignalProtocolRelayAccountDeletionOptions,
  type HostedSignalProtocolRelayAccountDeletionReceipt,
  type HostedSignalProtocolRelayAccountDeletionErrorCode,
} from './signal-relay/hosted-account-deletion';
