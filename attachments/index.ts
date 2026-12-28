/**
 * Encrypted attachment contracts, streaming AEAD file primitives, resumable
 * transfers, job planning, and client attachment queue types
 * (`@open-e2ee/signal-protocol-sdk/attachments`).
 *
 * Attachments use two-layer encryption: ciphertext lives in a remote object
 * store while the pointer, key, and integrity metadata travel inside an
 * end-to-end encrypted application message.
 */

export {
  streamingEncrypt,
  streamingDecrypt,
  DEFAULT_SEGMENT_SIZE,
  secureZeroBytes,
} from "../internal/crypto";

export {
  MediaAttachmentErrorCode as AttachmentErrorCode,
  MediaAttachmentError as AttachmentError,
} from "./errors";

export {
  MediaAttachmentMessageType as AttachmentMessageType,
  MediaAttachmentFlag as AttachmentFlag,
  isMediaAttachmentFlagSet as isAttachmentFlagSet,
  MEDIA_ATTACHMENT_POLICY_DEFAULTS as ATTACHMENT_POLICY_DEFAULTS,
  MEDIA_ATTACHMENT_POLICY_PRESETS as ATTACHMENT_POLICY_PRESETS,
  MediaAttachmentCleanupReason as AttachmentCleanupReason,
  MediaAttachmentJobOperation as AttachmentJobOperation,
  MediaAttachmentJobSource as AttachmentJobSource,
  MediaAttachmentJobPriority as AttachmentJobPriority,
  MediaAttachmentJobExecutionStatus as AttachmentJobExecutionStatus,
  type PreparedMediaAttachmentUpload as PreparedAttachmentUpload,
  type MediaAttachmentPreparedUploadStore as AttachmentPreparedUploadStore,
  type MediaAttachmentPointer as AttachmentPointer,
  type MediaAttachmentMessage as AttachmentMessage,
  type CreateMediaAttachmentPointerInput as CreateAttachmentPointerInput,
  type MediaAttachmentUploadResponse as AttachmentUploadResponse,
  type MediaAttachmentProgress as AttachmentProgress,
  type MediaAttachmentProgressCallback as AttachmentProgressCallback,
  type MediaAttachmentResumeState as AttachmentResumeState,
  type MediaAttachmentTransferCheckpoint as AttachmentTransferCheckpoint,
  type MediaAttachmentCheckpointCallback as AttachmentCheckpointCallback,
  type MediaAttachmentTransferOptions as AttachmentTransferOptions,
  type MediaAttachmentTransfer as AttachmentTransfer,
  type TusMediaAttachmentTransferOptions as TusTransferOptions,
  type ByteRangeMediaAttachmentPartialStore as ByteRangePartialStore,
  type ByteRangeMediaAttachmentTransferOptions as ByteRangeTransferOptions,
  type MediaAttachmentRetryOptions as AttachmentRetryOptions,
  type MediaAttachmentPolicy as AttachmentPolicy,
  type PrepareMediaAttachmentUploadOptions as PrepareAttachmentUploadOptions,
  type ResolveMediaAttachmentOptions as ResolveAttachmentOptions,
  type ResolvedMediaAttachment as ResolvedAttachment,
  type MediaAttachmentCleanupPlan as AttachmentCleanupPlan,
  type MediaAttachmentOpenDecision as AttachmentOpenDecision,
  type PlanMediaAttachmentOpenInput as PlanAttachmentOpenInput,
  type MediaAttachmentKnownIds as AttachmentKnownIds,
  type PlanMediaAttachmentProcessingInput as PlanAttachmentProcessingInput,
  type MediaAttachmentProcessingPlan as AttachmentProcessingPlan,
  type MediaAttachmentDeleteSyncInput as AttachmentDeleteSyncInput,
  type PlanMediaAttachmentDeleteSyncInput as PlanAttachmentDeleteSyncInput,
  type MediaAttachmentBackgroundJob as AttachmentBackgroundJob,
  type PlanMediaAttachmentUploadJobInput as PlanAttachmentUploadJobInput,
  type PlanMediaAttachmentDownloadJobInput as PlanAttachmentDownloadJobInput,
  type PlanMediaAttachmentCleanupJobsInput as PlanAttachmentCleanupJobsInput,
  type MediaAttachmentJobSkipReason as AttachmentJobSkipReason,
  type MediaAttachmentUploadJobData as AttachmentUploadJobData,
  type ExecuteMediaAttachmentJobOptions as ExecuteAttachmentJobOptions,
  type MediaAttachmentJobExecutionResult as AttachmentJobExecutionResult,
  type DeleteMediaAttachmentOptions as DeleteAttachmentOptions,
  type DeleteMediaAttachmentResult as DeleteAttachmentResult,
} from "./types";

export {
  validateMediaAttachmentPolicy as validateAttachmentPolicy,
  createMediaAttachmentPointer as createAttachmentPointer,
  createMediaAttachmentId as createAttachmentId,
  createMediaAttachmentDeliveryId as createAttachmentDeliveryId,
  createMediaAttachmentMessage as createAttachmentMessage,
  serializeMediaAttachmentMessage as serializeAttachmentMessage,
  parseMediaAttachmentMessage as parseAttachmentMessage,
} from "./pointer";

export {
  createTusMediaAttachmentTransfer as createTusAttachmentTransfer,
  createByteRangeMediaAttachmentTransfer as createByteRangeAttachmentTransfer,
} from "./resumable-transfer";

export {
  prepareMediaAttachmentUpload as prepareAttachmentUpload,
  prepareMediaAttachmentUploadData as prepareAttachmentUploadData,
  uploadPreparedMediaAttachment as uploadPreparedAttachment,
  resolveMediaAttachment as resolveAttachment,
  deleteMediaAttachment as deleteAttachment,
  downloadMediaAttachment as downloadAttachment,
} from "./lifecycle";

export {
  planMediaAttachmentUploadJob as planAttachmentUploadJob,
  planMediaAttachmentCleanup as planAttachmentCleanup,
  planMediaAttachmentCleanupJobs as planAttachmentCleanupJobs,
  planMediaAttachmentOpen as planAttachmentOpen,
  planMediaAttachmentProcessing as planAttachmentProcessing,
  planMediaAttachmentDownloadJob as planAttachmentDownloadJob,
  planMediaAttachmentDeleteSync as planAttachmentDeleteSync,
  executeMediaAttachmentJob as executeAttachmentJob,
} from "./jobs";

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
} from "../client/media/media-queue";
