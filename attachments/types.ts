/**
 * Attachment types, constants, and policy defaults.
 */

import type { SignalProtocolRemoteObjectStore } from "../remote/object-store";
import type { PreparedMediaAttachmentUpload } from "./prepared-upload";

export type {
  PreparedMediaAttachmentUpload,
  MediaAttachmentPreparedUploadStore,
} from "./prepared-upload";

export const MediaAttachmentMessageType = {
  Attachment: "attachment",
} as const;

export type MediaAttachmentMessageType =
  (typeof MediaAttachmentMessageType)[keyof typeof MediaAttachmentMessageType];

export const MediaAttachmentFlag = {
  VoiceMessage: 1,
  Borderless: 2,
  Gif: 8,
} as const;

export type MediaAttachmentFlag =
  (typeof MediaAttachmentFlag)[keyof typeof MediaAttachmentFlag];


const KNOWN_MEDIA_ATTACHMENT_FLAG_VALUES = new Set<number>([
  0,
  MediaAttachmentFlag.VoiceMessage,
  MediaAttachmentFlag.Borderless,
  MediaAttachmentFlag.Gif,
  MediaAttachmentFlag.VoiceMessage + MediaAttachmentFlag.Borderless,
  MediaAttachmentFlag.VoiceMessage + MediaAttachmentFlag.Gif,
  MediaAttachmentFlag.Borderless + MediaAttachmentFlag.Gif,
  MediaAttachmentFlag.VoiceMessage +
    MediaAttachmentFlag.Borderless +
    MediaAttachmentFlag.Gif,
]);

export function isMediaAttachmentFlagSet(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    KNOWN_MEDIA_ATTACHMENT_FLAG_VALUES.has(value)
  );
}

export interface MediaAttachmentPointer {
  version: 1;
  storageId: string;
  /** Independent broker read authority. Never use the attachment encryption key. */
  readCapability?: string;
  key: string;
  digest: string;
  segmentSize: number;
  ciphertextSize: number;
  contentType: string;
  size: number;
  uploadTimestamp: number;
  clientUuid?: string;
  cdnNumber?: number;
  blurHash?: string;
  thumbnail?: string;
  width?: number;
  height?: number;
  durationMs?: number;
  waveform?: number[];
  fileName?: string;
  caption?: string;
  isViewOnce?: boolean;
  flags?: number;
}

export interface MediaAttachmentMessage {
  type: typeof MediaAttachmentMessageType.Attachment;
  version: 1;
  timestamp: number;
  attachment: MediaAttachmentPointer;
}

export type CreateMediaAttachmentPointerInput = Omit<
  MediaAttachmentPointer,
  "version"
> & {
  version?: 1;
};

export interface MediaAttachmentUploadResponse {
  ok: boolean;
  status: number;
  statusText: string;
}

export interface MediaAttachmentProgress {
  operation: "upload" | "download" | "delete";
  phase:
    | "encrypt"
    | "request-url"
    | "transfer"
    | "retry"
    | "verify"
    | "decrypt"
    | "complete"
    | "delete";
  attempt?: number;
  /** Stable idempotency key for one logical upload. */
  requestId?: string;
  storageId?: string;
  bytesTransferred?: number;
  totalBytes?: number;
  status?: number;
  retryInMs?: number;
  reason?:
    "expired-url" | "invalid-resume" | "retryable-status" | "transient-failure";
}

export type MediaAttachmentProgressCallback = (
  progress: MediaAttachmentProgress,
) => void;

export interface MediaAttachmentResumeState {
  operation: "upload" | "download";
  offsetBytes?: number;
  resumeToken?: string;
  updatedAt: number;
  expiresAt?: number;
}

export interface MediaAttachmentTransferCheckpoint {
  operation: "upload" | "download";
  phase: "request-url" | "transfer" | "retry" | "complete";
  attempt?: number;
  /** Stable idempotency key for one logical upload. */
  requestId?: string;
  storageId?: string;
  attachmentId?: string;
  bytesTransferred?: number;
  totalBytes?: number;
  resumeToken?: string;
  updatedAt: number;
}

export type MediaAttachmentCheckpointCallback = (
  checkpoint: MediaAttachmentTransferCheckpoint,
) => void;

export interface MediaAttachmentTransferOptions {
  headers?: Record<string, string>;
  signal?: AbortSignal;
  onProgress?: MediaAttachmentProgressCallback;
  onCheckpoint?: MediaAttachmentCheckpointCallback;
  resume?: MediaAttachmentResumeState;
  attempt?: number;
  totalBytes?: number;
  requestId?: string;
  storageId?: string;
  attachmentId?: string;
}

export interface MediaAttachmentTransfer {
  upload?(
    url: string,
    data: Uint8Array,
    options?: MediaAttachmentTransferOptions,
  ): Promise<MediaAttachmentUploadResponse>;
  download?(
    url: string,
    options?: MediaAttachmentTransferOptions,
  ): Promise<Uint8Array>;
}

export interface TusMediaAttachmentTransferOptions {
  fetch?: typeof fetch;
  chunkSizeBytes?: number;
  tusVersion?: string;
}

export interface ByteRangeMediaAttachmentPartialStore {
  /**
   * Load the ciphertext prefix for a non-zero download resume state.
   */
  load(resume: MediaAttachmentResumeState): Promise<Uint8Array | null>;
  /**
   * Persist the ciphertext prefix that matches the supplied resume offset.
   */
  save(resume: MediaAttachmentResumeState, bytes: Uint8Array): Promise<void>;
  /**
   * Remove a persisted ciphertext prefix. Implementations should make this
   * idempotent and non-throwing where possible because the transfer treats
   * cleanup as best-effort after stale prefixes, terminal failures, and
   * completed downloads.
   */
  clear?(resume: MediaAttachmentResumeState): Promise<void>;
}

export interface ByteRangeMediaAttachmentTransferOptions {
  fetch?: typeof fetch;
  chunkSizeBytes?: number;
  partialStore?: ByteRangeMediaAttachmentPartialStore;
  resumeToken?:
    string | ((url: string, options: MediaAttachmentTransferOptions) => string);
}

export interface MediaAttachmentRetryOptions {
  maxRetries?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  enableJitter?: boolean;
}

export interface MediaAttachmentPolicy {
  maxPlaintextSizeBytes?: number;
  maxCiphertextSizeBytes?: number;
  allowedContentTypes?: readonly string[];
  maxFileNameLength?: number;
  maxCaptionLength?: number;
  maxWidth?: number;
  maxHeight?: number;
  maxDurationMs?: number;
  maxThumbnailBytes?: number;
  maxWaveformSamples?: number;
}

export const MEDIA_ATTACHMENT_POLICY_DEFAULTS = {
  maxPlaintextSizeBytes: 50 * 1024 * 1024,
  maxCiphertextSizeBytes: 64 * 1024 * 1024,
  maxFileNameLength: 255,
  maxCaptionLength: 4_096,
  maxWidth: 65_535,
  maxHeight: 65_535,
  maxDurationMs: 24 * 60 * 60 * 1_000,
  maxThumbnailBytes: 256 * 1024,
  maxWaveformSamples: 4_096,
} as const satisfies Required<
  Omit<MediaAttachmentPolicy, "allowedContentTypes">
>;

export const MEDIA_ATTACHMENT_POLICY_PRESETS = {
  Image: {
    allowedContentTypes: ["image/*"],
    maxPlaintextSizeBytes: 25 * 1024 * 1024,
    maxCiphertextSizeBytes: 32 * 1024 * 1024,
    maxThumbnailBytes: 256 * 1024,
  },
  Video: {
    allowedContentTypes: ["video/*"],
    maxPlaintextSizeBytes: 100 * 1024 * 1024,
    maxCiphertextSizeBytes: 128 * 1024 * 1024,
    maxDurationMs: 4 * 60 * 60 * 1_000,
    maxThumbnailBytes: 512 * 1024,
  },
  Audio: {
    allowedContentTypes: ["audio/*"],
    maxPlaintextSizeBytes: 100 * 1024 * 1024,
    maxCiphertextSizeBytes: 128 * 1024 * 1024,
    maxDurationMs: 4 * 60 * 60 * 1_000,
    maxWaveformSamples: 4_096,
  },
  Document: {
    allowedContentTypes: ["application/pdf", "text/*"],
    maxPlaintextSizeBytes: 50 * 1024 * 1024,
    maxCiphertextSizeBytes: 64 * 1024 * 1024,
  },
} as const satisfies Record<string, MediaAttachmentPolicy>;

export interface PrepareMediaAttachmentUploadOptions {
  remoteObjectStore: SignalProtocolRemoteObjectStore;
  /**
   * Stable idempotency key for this logical upload.
   *
   * Restarted uploads must reuse both this ID and their prepared encrypted bytes.
   * The client generates a random value when you omit it.
   */
  requestId?: string;
  transfer?: MediaAttachmentTransfer;
  retry?: MediaAttachmentRetryOptions;
  policy?: MediaAttachmentPolicy;
  signal?: AbortSignal;
  onProgress?: MediaAttachmentProgressCallback;
  onCheckpoint?: MediaAttachmentCheckpointCallback;
  resume?: MediaAttachmentResumeState;
  contentType?: string;
  blurHash?: string;
  thumbnail?: string;
  width?: number;
  height?: number;
  durationMs?: number;
  waveform?: number[];
  fileName?: string;
  caption?: string;
  isViewOnce?: boolean;
  flags?: number;
  clientUuid?: string;
  cdnNumber?: number;
}

export interface ResolveMediaAttachmentOptions {
  remoteObjectStore: SignalProtocolRemoteObjectStore;
  transfer?: MediaAttachmentTransfer;
  retry?: MediaAttachmentRetryOptions;
  policy?: MediaAttachmentPolicy;
  signal?: AbortSignal;
  onProgress?: MediaAttachmentProgressCallback;
  onCheckpoint?: MediaAttachmentCheckpointCallback;
  resume?: MediaAttachmentResumeState;
}

export interface ResolvedMediaAttachment {
  data: Uint8Array;
  attachment: MediaAttachmentPointer;
  contentType: string;
  size: number;
  fileName?: string;
  caption?: string;
  width?: number;
  height?: number;
  blurHash?: string;
  thumbnail?: string;
  durationMs?: number;
  waveform?: number[];
  isViewOnce?: boolean;
  flags?: number;
  storageId: string;
  digest: string;
  ciphertextSize: number;
}

export const MediaAttachmentCleanupReason = {
  ViewOnceOpened: "view-once-opened",
  MessageDeleted: "message-deleted",
  MessageExpired: "message-expired",
  OrphanedUpload: "orphaned-upload",
} as const;

export type MediaAttachmentCleanupReason =
  (typeof MediaAttachmentCleanupReason)[keyof typeof MediaAttachmentCleanupReason];

export interface MediaAttachmentCleanupPlan {
  storageId: string;
  attachmentId: string;
  reason: MediaAttachmentCleanupReason;
  deleteLocalCache: boolean;
  deleteRemoteBlob: boolean;
}

export interface MediaAttachmentOpenDecision {
  attachment: MediaAttachmentPointer;
  isViewOnce: boolean;
  cleanup: MediaAttachmentCleanupPlan | null;
  viewOnceOpenSync: { senderUserId: string; timestamp: number } | null;
}

export interface PlanMediaAttachmentOpenInput {
  attachment: CreateMediaAttachmentPointerInput;
  senderUserId: string;
  timestamp: number;
}

export type MediaAttachmentKnownIds = ReadonlySet<string> | readonly string[];

export interface PlanMediaAttachmentProcessingInput {
  attachment: CreateMediaAttachmentPointerInput;
  senderUserId: string;
  timestamp: number;
  processedDeliveryIds?: MediaAttachmentKnownIds;
  cachedAttachmentIds?: MediaAttachmentKnownIds;
  openedViewOnceDeliveryIds?: MediaAttachmentKnownIds;
  jobSource?: MediaAttachmentJobSource;
  jobPriority?: MediaAttachmentJobPriority;
  jobCreatedAt?: number;
  jobNotBefore?: number;
  jobAttempt?: number;
  resume?: MediaAttachmentResumeState;
}

export interface MediaAttachmentProcessingPlan {
  attachment: MediaAttachmentPointer;
  attachmentId: string;
  deliveryId: string;
  isDuplicateDelivery: boolean;
  hasLocalCopy: boolean;
  isViewOnceOpened: boolean;
  shouldPersistMessage: boolean;
  shouldDownload: boolean;
  downloadReason: "new-delivery" | "duplicate-missing-local-copy" | null;
  downloadJob: MediaAttachmentBackgroundJob | null;
  cleanup: MediaAttachmentCleanupPlan | null;
}

export interface MediaAttachmentDeleteSyncInput {
  storageId: string;
  attachmentId: string;
  reason: MediaAttachmentCleanupReason;
  deletedAt: number;
}

export interface PlanMediaAttachmentDeleteSyncInput {
  attachment: CreateMediaAttachmentPointerInput;
  reason: MediaAttachmentCleanupReason;
  deletedAt: number;
}

export const MediaAttachmentJobOperation = {
  Upload: "upload",
  Download: "download",
  DeleteLocal: "delete-local",
  DeleteRemote: "delete-remote",
  SyncDelete: "sync-delete",
} as const;

export type MediaAttachmentJobOperation =
  (typeof MediaAttachmentJobOperation)[keyof typeof MediaAttachmentJobOperation];

export const MediaAttachmentJobSource = {
  ComposePreUpload: "compose-pre-upload",
  IncomingMessage: "incoming-message",
  SentSync: "sent-sync",
  UserAction: "user-action",
  Retry: "retry",
  BackgroundRecovery: "background-recovery",
  MessageDeleted: "message-deleted",
  MessageExpired: "message-expired",
  OrphanCleanup: "orphan-cleanup",
  LinkedDeviceSync: "linked-device-sync",
} as const;

export type MediaAttachmentJobSource =
  (typeof MediaAttachmentJobSource)[keyof typeof MediaAttachmentJobSource];

export const MediaAttachmentJobPriority = {
  High: "high",
  Normal: "normal",
  Low: "low",
} as const;

export type MediaAttachmentJobPriority =
  (typeof MediaAttachmentJobPriority)[keyof typeof MediaAttachmentJobPriority];

export interface MediaAttachmentBackgroundJob {
  jobId: string;
  operation: MediaAttachmentJobOperation;
  source: MediaAttachmentJobSource;
  priority: MediaAttachmentJobPriority;
  requiresNetwork: boolean;
  attachmentId: string;
  storageId?: string;
  deliveryId?: string;
  reason?: string;
  attempt: number;
  createdAt: number;
  notBefore: number;
  resume?: MediaAttachmentResumeState;
}

export interface PlanMediaAttachmentUploadJobInput {
  localMediaId: string;
  /** Optional app-provided idempotency key for this logical upload. */
  requestId?: string;
  contentType: string;
  size: number;
  policy?: MediaAttachmentPolicy;
  source?: MediaAttachmentJobSource;
  priority?: MediaAttachmentJobPriority;
  createdAt?: number;
  notBefore?: number;
  attempt?: number;
  resume?: MediaAttachmentResumeState;
  fileName?: string;
  caption?: string;
  blurHash?: string;
  width?: number;
  height?: number;
  durationMs?: number;
  thumbnail?: string;
  waveform?: number[];
  isViewOnce?: boolean;
  flags?: number;
  clientUuid?: string;
  cdnNumber?: number;
}

export interface PlanMediaAttachmentDownloadJobInput extends PlanMediaAttachmentProcessingInput {
  source?: MediaAttachmentJobSource;
  priority?: MediaAttachmentJobPriority;
  createdAt?: number;
  notBefore?: number;
  attempt?: number;
  resume?: MediaAttachmentResumeState;
}

export interface PlanMediaAttachmentCleanupJobsInput {
  cleanup: MediaAttachmentCleanupPlan;
  source?: MediaAttachmentJobSource;
  priority?: MediaAttachmentJobPriority;
  createdAt?: number;
  notBefore?: number;
  attempt?: number;
  includeLocal?: boolean;
  includeRemote?: boolean;
  includeSync?: boolean;
}

export const MediaAttachmentJobExecutionStatus = {
  Completed: "completed",
  Skipped: "skipped",
} as const;

export type MediaAttachmentJobExecutionStatus =
  (typeof MediaAttachmentJobExecutionStatus)[keyof typeof MediaAttachmentJobExecutionStatus];

export type MediaAttachmentJobSkipReason =
  | "missing-upload-data"
  | "missing-attachment-pointer"
  | "sync-delete-not-configured";

export type MediaAttachmentUploadJobData = (
  | { data: Uint8Array; prepared?: never }
  | { prepared: PreparedMediaAttachmentUpload; data?: never }
) & {
  options?: Omit<PrepareMediaAttachmentUploadOptions, "remoteObjectStore">;
};

export interface ExecuteMediaAttachmentJobOptions {
  remoteObjectStore: SignalProtocolRemoteObjectStore;
  transfer?: MediaAttachmentTransfer;
  retry?: MediaAttachmentRetryOptions;
  policy?: MediaAttachmentPolicy;
  signal?: AbortSignal;
  onProgress?: MediaAttachmentProgressCallback;
  onCheckpoint?: MediaAttachmentCheckpointCallback;
  loadUploadData?: (
    job: MediaAttachmentBackgroundJob,
  ) => Promise<MediaAttachmentUploadJobData | null>;
  loadUploadedAttachment?: (
    job: MediaAttachmentBackgroundJob,
  ) => Promise<MediaAttachmentPointer | null>;
  loadAttachmentPointer?: (
    job: MediaAttachmentBackgroundJob,
  ) => Promise<CreateMediaAttachmentPointerInput | null>;
  saveUploadedAttachment?: (
    job: MediaAttachmentBackgroundJob,
    attachment: MediaAttachmentPointer,
  ) => Promise<void>;
  saveDownloadedAttachment?: (
    job: MediaAttachmentBackgroundJob,
    attachment: ResolvedMediaAttachment,
  ) => Promise<void>;
  deleteLocalAttachment?: (job: MediaAttachmentBackgroundJob) => Promise<void>;
  syncDelete?: (
    job: MediaAttachmentBackgroundJob,
    deleteSync: MediaAttachmentDeleteSyncInput,
  ) => Promise<void>;
}

export interface MediaAttachmentJobExecutionResult {
  job: MediaAttachmentBackgroundJob;
  status: MediaAttachmentJobExecutionStatus;
  skipReason?: MediaAttachmentJobSkipReason;
  uploadedAttachment?: MediaAttachmentPointer;
  downloadedAttachment?: ResolvedMediaAttachment;
  deleteSync?: MediaAttachmentDeleteSyncInput;
  deletedLocalCache?: boolean;
  deletedRemoteObject?: boolean;
}

export interface DeleteMediaAttachmentOptions {
  remoteObjectStore: SignalProtocolRemoteObjectStore;
  signal?: AbortSignal;
  onProgress?: MediaAttachmentProgressCallback;
}

export interface DeleteMediaAttachmentResult {
  storageId: string;
  deletedRemoteObject: boolean;
}
