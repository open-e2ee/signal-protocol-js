/**
 * Encrypted-media message contracts.
 *
 * @deprecated Import canonical attachment APIs from
 * `@open-e2ee/signal-protocol-sdk/attachments`. This subpath is removed in v16.0.0.
 */

export {
  MediaAttachmentErrorCode,
  MediaAttachmentError,
} from "../attachments/errors";

export {
  MediaAttachmentMessageType,
  MediaAttachmentFlag,
  isMediaAttachmentFlagSet,
  MEDIA_ATTACHMENT_POLICY_DEFAULTS,
  MEDIA_ATTACHMENT_POLICY_PRESETS,
  MediaAttachmentCleanupReason,
  MediaAttachmentJobOperation,
  MediaAttachmentJobSource,
  MediaAttachmentJobPriority,
  MediaAttachmentJobExecutionStatus,
  type PreparedMediaAttachmentUpload,
  type MediaAttachmentPreparedUploadStore,
  type MediaAttachmentPointer,
  type MediaAttachmentMessage,
  type CreateMediaAttachmentPointerInput,
  type MediaAttachmentUploadResponse,
  type MediaAttachmentProgress,
  type MediaAttachmentProgressCallback,
  type MediaAttachmentResumeState,
  type MediaAttachmentTransferCheckpoint,
  type MediaAttachmentCheckpointCallback,
  type MediaAttachmentTransferOptions,
  type MediaAttachmentTransfer,
  type TusMediaAttachmentTransferOptions,
  type ByteRangeMediaAttachmentPartialStore,
  type ByteRangeMediaAttachmentTransferOptions,
  type MediaAttachmentRetryOptions,
  type MediaAttachmentPolicy,
  type PrepareMediaAttachmentUploadOptions,
  type ResolveMediaAttachmentOptions,
  type ResolvedMediaAttachment,
  type MediaAttachmentCleanupPlan,
  type MediaAttachmentOpenDecision,
  type PlanMediaAttachmentOpenInput,
  type MediaAttachmentKnownIds,
  type PlanMediaAttachmentProcessingInput,
  type MediaAttachmentProcessingPlan,
  type MediaAttachmentDeleteSyncInput,
  type PlanMediaAttachmentDeleteSyncInput,
  type MediaAttachmentBackgroundJob,
  type PlanMediaAttachmentUploadJobInput,
  type PlanMediaAttachmentDownloadJobInput,
  type PlanMediaAttachmentCleanupJobsInput,
  type MediaAttachmentJobSkipReason,
  type MediaAttachmentUploadJobData,
  type ExecuteMediaAttachmentJobOptions,
  type MediaAttachmentJobExecutionResult,
  type DeleteMediaAttachmentOptions,
  type DeleteMediaAttachmentResult,
} from "../attachments/types";

export {
  validateMediaAttachmentPolicy,
  createMediaAttachmentPointer,
  createMediaAttachmentId,
  createMediaAttachmentDeliveryId,
  createMediaAttachmentMessage,
  serializeMediaAttachmentMessage,
  parseMediaAttachmentMessage,
} from "../attachments/pointer";

export {
  createTusMediaAttachmentTransfer,
  createByteRangeMediaAttachmentTransfer,
} from "../attachments/resumable-transfer";

export {
  prepareMediaAttachmentUpload,
  prepareMediaAttachmentUploadData,
  uploadPreparedMediaAttachment,
  resolveMediaAttachment,
  deleteMediaAttachment,
  downloadMediaAttachment,
} from "../attachments/lifecycle";

export {
  planMediaAttachmentUploadJob,
  planMediaAttachmentCleanup,
  planMediaAttachmentCleanupJobs,
  planMediaAttachmentOpen,
  planMediaAttachmentProcessing,
  planMediaAttachmentDownloadJob,
  planMediaAttachmentDeleteSync,
  executeMediaAttachmentJob,
} from "../attachments/jobs";
