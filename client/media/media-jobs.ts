import type { SignalProtocolRemoteObjectStore } from '../../remote/object-store';
import { isRemoteObjectUploadFailureCode, type RemoteObjectUploadFailure, type RemoteObjectUploadFailureCode } from '../../remote/object-store/upload-error';
import type { SignalProtocolLocalStore } from '../../types/api';
import { createMediaAttachmentPointer } from '../../attachments/pointer';
import {
  MediaAttachmentJobOperation,
  MediaAttachmentJobPriority,
  MediaAttachmentJobSource,
  type MediaAttachmentBackgroundJob,
  type MediaAttachmentCheckpointCallback,
  type MediaAttachmentDeleteSyncInput,
  type MediaAttachmentJobExecutionResult,
  type MediaAttachmentJobPriority as MediaAttachmentJobPriorityType,
  type MediaAttachmentPointer,
  type MediaAttachmentPreparedUploadStore,
  type PreparedMediaAttachmentUpload,
  type MediaAttachmentPolicy,
  type MediaAttachmentProgressCallback,
  type MediaAttachmentRetryOptions,
  type MediaAttachmentTransfer,
  type PlanMediaAttachmentCleanupJobsInput,
  type PlanMediaAttachmentDownloadJobInput,
  type PlanMediaAttachmentUploadJobInput,
  type PrepareMediaAttachmentUploadOptions,
  type ResolvedMediaAttachment,
} from '../../attachments/types';
import { preparedUploadCiphertextSize } from '../../attachments/prepared-upload';

export const SIGNAL_PROTOCOL_CLIENT_MEDIA_QUEUE_METADATA_KEY = "signal:mediaQueue:v1";

export const SIGNAL_PROTOCOL_CLIENT_MEDIA_QUEUE_MAX_JOBS_DEFAULT = 200;

export const SIGNAL_PROTOCOL_CLIENT_MEDIA_QUEUE_MAX_ATTEMPTS_DEFAULT = 5;

const SIGNAL_PROTOCOL_CLIENT_MEDIA_QUEUE_BASE_RETRY_DELAY_MS_DEFAULT = 30_000;

const SIGNAL_PROTOCOL_CLIENT_MEDIA_QUEUE_MAX_RETRY_DELAY_MS_DEFAULT =
  60 * 60 * 1000;


export interface StoredSignalProtocolClientMediaQueue {
  version: 1;
  jobs: MediaAttachmentBackgroundJob[];
  uploads?: Record<string, StoredSignalProtocolClientMediaUpload>;
  pointers?: Record<string, MediaAttachmentPointer>;
}


export interface SignalProtocolClientMediaQueueState {
  jobs: MediaAttachmentBackgroundJob[];
  uploads: Map<string, StoredSignalProtocolClientMediaUpload>;
  pointers: Map<string, MediaAttachmentPointer>;
  activeJobId?: string;
}


export interface StoredSignalProtocolClientMediaUpload {
  localMediaId: string;
  requestId: string;
  contentType: string;
  size: number;
  policy?: MediaAttachmentPolicy;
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
  preparedFingerprint?: string;
  preparationStarted?: true;
  preparedAt?: number;
  abandonment?: "requested" | "confirmed";
  remoteObjectId?: string;
  transferCompletedAt?: number;
  callbackDelivered?: boolean;
  failureCode?: RemoteObjectUploadFailureCode;
}


export interface SignalProtocolClientLoadLocalAttachmentInput extends Omit<
  StoredSignalProtocolClientMediaUpload,
  | "preparedFingerprint"
  | "preparationStarted"
  | "preparedAt"
  | "abandonment"
  | "remoteObjectId"
  | "transferCompletedAt"
  | "callbackDelivered"
  | "failureCode"
> {
  job: MediaAttachmentBackgroundJob;
}


export interface SignalProtocolClientLoadedLocalAttachment {
  data: Uint8Array;
  options?: Omit<PrepareMediaAttachmentUploadOptions, "remoteObjectStore">;
}


export interface SignalProtocolClientSaveUploadedAttachmentInput {
  job: MediaAttachmentBackgroundJob;
  localMediaId: string;
  attachment: MediaAttachmentPointer;
}


export interface SignalProtocolClientSaveDownloadedAttachmentInput {
  job: MediaAttachmentBackgroundJob;
  attachmentId: string;
  downloaded: ResolvedMediaAttachment;
}


export interface SignalProtocolClientDeleteLocalAttachmentInput {
  job: MediaAttachmentBackgroundJob;
  attachmentId: string;
  storageId?: string;
}


export interface SignalProtocolClientSyncDeleteInput {
  job: MediaAttachmentBackgroundJob;
  deleteSync: MediaAttachmentDeleteSyncInput;
}


export interface SignalProtocolClientMediaConfig {
  /** Required for upload execution. Persist exact ciphertext and private pointer material atomically. */
  preparedUploads?: MediaAttachmentPreparedUploadStore;
  /**
   * Required to queue uploads. Bound total ciphertext bytes for queued uploads.
   * Reserve each upload at enqueue, before loading its draft. Keep the reservation
   * through uncertain outcomes until the queue removes that upload after cleanup.
   *
   * Select this device-local budget in the application. No default applies.
   * Allow separate physical space for metadata, file commits, and encryption memory.
   */
  maxPreparedUploadBytes?: number;
  /**
   * Load app-owned local bytes for a queued upload.
   *
   * The Signal Protocol package owns encryption and upload execution. The app owns draft
   * files, cache paths, and file permissions, so bytes enter the queue through
   * this callback instead of hidden package storage.
   */
  loadLocalAttachment?: (
    input: SignalProtocolClientLoadLocalAttachmentInput,
  ) => Promise<Uint8Array | SignalProtocolClientLoadedLocalAttachment | null>;

  /**
   * Persist the encrypted attachment pointer produced by a queued upload.
   */
  saveUploadedAttachment?: (
    input: SignalProtocolClientSaveUploadedAttachmentInput,
  ) => Promise<void>;

  /**
   * Persist plaintext bytes returned by a queued download.
   */
  saveDownloadedAttachment?: (
    input: SignalProtocolClientSaveDownloadedAttachmentInput,
  ) => Promise<void>;

  /**
   * Delete app-owned local cache state for a cleanup job.
   */
  deleteLocalAttachment?: (
    input: SignalProtocolClientDeleteLocalAttachmentInput,
  ) => Promise<void>;

  /**
   * Optional linked-device cleanup sync sender.
   */
  syncDelete?: (input: SignalProtocolClientSyncDeleteInput) => Promise<void>;

  /**
   * Bound the queue kept in the Signal Protocol local store metadata.
   *
   * @default 200
   */
  maxJobs?: number;

  /**
   * Maximum automatic attempts. Uploads retain their identity after this limit.
   *
   * @default 5
   */
  maxAttempts?: number;

  /**
   * First retry delay for transient job failures.
   *
   * @default 30000
   */
  baseRetryDelayMs?: number;

  /**
   * Maximum retry delay for transient job failures.
   *
   * @default 3600000
   */
  maxRetryDelayMs?: number;
}


export interface SignalProtocolClientMediaOperationOptions {
  now?: number;
  transfer?: MediaAttachmentTransfer;
  retry?: MediaAttachmentRetryOptions;
  policy?: MediaAttachmentPolicy;
  signal?: AbortSignal;
  onProgress?: MediaAttachmentProgressCallback;
  onCheckpoint?: MediaAttachmentCheckpointCallback;
}


export interface SignalProtocolClientProcessPendingMediaOptions extends SignalProtocolClientMediaOperationOptions {
  limit?: number;
}


export interface SignalProtocolClientMediaProcessResult {
  attempted: number;
  abandoned: number;
  completed: number;
  skipped: number;
  failed: number;
  expired: number;
  /** Broker refusals that require explicit recovery with the original preparation. */
  uploadFailures: Array<{ jobId: string; failure: RemoteObjectUploadFailure }>;
  results: MediaAttachmentJobExecutionResult[];
}


export interface StorageBackedSignalProtocolClientMediaOptions {
  storage: SignalProtocolLocalStore;
  remoteObjectStore?: SignalProtocolRemoteObjectStore;
  config?: SignalProtocolClientMediaConfig;
}


export type SignalProtocolClientMediaUploadInput =
  PlanMediaAttachmentUploadJobInput;

export type SignalProtocolClientMediaDownloadInput =
  PlanMediaAttachmentDownloadJobInput;

export type SignalProtocolClientMediaCleanupInput =
  PlanMediaAttachmentCleanupJobsInput;


export interface SignalProtocolClientMediaCompletedResult {
  status: "completed";
  jobId: string;
  execution: MediaAttachmentJobExecutionResult;
}


export interface SignalProtocolClientMediaPendingResult {
  status: "pending";
  jobId: string;
}


export interface SignalProtocolClientMediaSkippedResult {
  status: "skipped";
  jobId: string;
  execution: MediaAttachmentJobExecutionResult;
}


export interface SignalProtocolClientMediaFailedResult {
  status: "failed";
  jobId: string;
  failure?: RemoteObjectUploadFailure;
}


export type SignalProtocolClientMediaOperationResult =
  | SignalProtocolClientMediaCompletedResult
  | SignalProtocolClientMediaPendingResult
  | SignalProtocolClientMediaSkippedResult
  | SignalProtocolClientMediaFailedResult;


export interface SignalProtocolClientMediaUploadCompletedResult {
  status: "completed";
  jobId: string;
  attachment: MediaAttachmentPointer;
  execution: MediaAttachmentJobExecutionResult;
}


export type SignalProtocolClientMediaUploadResult =
  | SignalProtocolClientMediaUploadCompletedResult
  | SignalProtocolClientMediaPendingResult
  | SignalProtocolClientMediaSkippedResult
  | SignalProtocolClientMediaFailedResult;


export interface SignalProtocolClientMediaDownloadNotNeededResult {
  status: "skipped";
  reason: "not-needed";
  attachmentId: string;
}


export interface SignalProtocolClientMediaDownloadCompletedResult {
  status: "completed";
  jobId: string;
  attachmentId: string;
  downloaded: ResolvedMediaAttachment;
  execution: MediaAttachmentJobExecutionResult;
}


export type SignalProtocolClientMediaDownloadResult =
  | SignalProtocolClientMediaDownloadNotNeededResult
  | SignalProtocolClientMediaDownloadCompletedResult
  | SignalProtocolClientMediaPendingResult
  | SignalProtocolClientMediaSkippedResult
  | SignalProtocolClientMediaFailedResult;


export type SignalProtocolClientMediaCleanupResult =
  | {
      status: "completed";
      jobs: SignalProtocolClientMediaOperationResult[];
    }
  | {
      status: "pending";
      jobs: SignalProtocolClientMediaOperationResult[];
    };


export interface SignalProtocolClientMedia {
  abandonUpload(
    jobId: string,
  ): Promise<SignalProtocolClientMediaAbandonmentResult>;

  upload(
    input: SignalProtocolClientMediaUploadInput,
    options?: SignalProtocolClientMediaOperationOptions,
  ): Promise<SignalProtocolClientMediaUploadResult>;

  download(
    input: SignalProtocolClientMediaDownloadInput,
    options?: SignalProtocolClientMediaOperationOptions,
  ): Promise<SignalProtocolClientMediaDownloadResult>;

  cleanup(
    input: SignalProtocolClientMediaCleanupInput,
    options?: SignalProtocolClientMediaOperationOptions,
  ): Promise<SignalProtocolClientMediaCleanupResult>;

  processPending(
    options?: SignalProtocolClientProcessPendingMediaOptions,
  ): Promise<SignalProtocolClientMediaProcessResult>;
}


export type SignalProtocolClientMediaAbandonmentResult =
  | {
      status: "abandoned" | "pending" | "not-found";
      jobId: string;
    }
  | {
      status: "completed";
      jobId: string;
      attachment: MediaAttachmentPointer;
    };


export const localOnlyObjectStore: SignalProtocolRemoteObjectStore = {
  async createUpload() {
    throw new Error(
      "Signal Protocol media operation requires remoteObjectStore for upload",
    );
  },
  async createDownload() {
    throw new Error(
      "Signal Protocol media operation requires remoteObjectStore for download",
    );
  },
  async deleteObject() {
    throw new Error(
      "Signal Protocol media operation requires remoteObjectStore for remote delete",
    );
  },
};


export function priorityRank(priority: MediaAttachmentJobPriorityType): number {
  switch (priority) {
    case MediaAttachmentJobPriority.High:
      return 3;
    case MediaAttachmentJobPriority.Normal:
      return 2;
    case MediaAttachmentJobPriority.Low:
      return 1;
  }
}


export function compareMediaAttachmentJobs(
  left: MediaAttachmentBackgroundJob,
  right: MediaAttachmentBackgroundJob,
): number {
  const priorityDelta =
    priorityRank(right.priority) - priorityRank(left.priority);
  if (priorityDelta !== 0) {
    return priorityDelta;
  }

  return (
    left.notBefore - right.notBefore ||
    left.createdAt - right.createdAt ||
    left.jobId.localeCompare(right.jobId)
  );
}


export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}


export function isInteger(value: unknown): value is number {
  return Number.isSafeInteger(value);
}


export function isMediaAttachmentJob(
  value: unknown,
): value is MediaAttachmentBackgroundJob {
  if (!isRecord(value)) {
    return false;
  }

  return (
    typeof value.jobId === "string" &&
    Object.values(MediaAttachmentJobOperation).includes(
      value.operation as never,
    ) &&
    Object.values(MediaAttachmentJobSource).includes(value.source as never) &&
    Object.values(MediaAttachmentJobPriority).includes(
      value.priority as never,
    ) &&
    typeof value.requiresNetwork === "boolean" &&
    typeof value.attachmentId === "string" &&
    isInteger(value.attempt) &&
    isInteger(value.createdAt) &&
    isInteger(value.notBefore) &&
    (value.storageId === undefined || typeof value.storageId === "string") &&
    (value.deliveryId === undefined || typeof value.deliveryId === "string") &&
    (value.reason === undefined || typeof value.reason === "string")
  );
}


export function normalizePointer(value: unknown): MediaAttachmentPointer | null {
  try {
    return createMediaAttachmentPointer(value as never);
  } catch {
    return null;
  }
}


export function isStoredUpload(
  value: unknown,
): value is StoredSignalProtocolClientMediaUpload {
  return (
    isRecord(value) &&
    typeof value.localMediaId === "string" &&
    value.localMediaId.length > 0 &&
    typeof value.requestId === "string" &&
    value.requestId.length > 0 &&
    typeof value.contentType === "string" &&
    value.contentType.length > 0 &&
    isInteger(value.size) &&
    value.size >= 0 &&
    (value.preparedFingerprint === undefined ||
      typeof value.preparedFingerprint === "string") &&
    (value.preparationStarted === undefined ||
      value.preparationStarted === true) &&
    (value.preparedAt === undefined ||
      (isInteger(value.preparedAt) && value.preparedAt > 0)) &&
    (value.abandonment === undefined ||
      value.abandonment === "requested" ||
      value.abandonment === "confirmed") &&
    (value.remoteObjectId === undefined ||
      (typeof value.remoteObjectId === "string" &&
        value.remoteObjectId.length > 0)) &&
    (value.transferCompletedAt === undefined ||
      (isInteger(value.transferCompletedAt) &&
        value.transferCompletedAt >= 0)) &&
    (value.callbackDelivered === undefined ||
      typeof value.callbackDelivered === "boolean") &&
    (value.failureCode === undefined ||
      isRemoteObjectUploadFailureCode(value.failureCode))
  );
}


export function mergeJob(
  existing: MediaAttachmentBackgroundJob,
  incoming: MediaAttachmentBackgroundJob,
): MediaAttachmentBackgroundJob {
  if (priorityRank(incoming.priority) <= priorityRank(existing.priority)) {
    return {
      ...existing,
      resume: incoming.resume ?? existing.resume,
      notBefore: Math.min(existing.notBefore, incoming.notBefore),
    };
  }

  return {
    ...existing,
    source: incoming.source,
    priority: incoming.priority,
    requiresNetwork: incoming.requiresNetwork,
    attempt: Math.max(existing.attempt, incoming.attempt),
    notBefore: Math.min(existing.notBefore, incoming.notBefore),
    resume: incoming.resume ?? existing.resume,
  };
}


export function normalizeJobs(
  jobs: readonly MediaAttachmentBackgroundJob[],
  maxJobs: number,
): MediaAttachmentBackgroundJob[] {
  const deduped = new Map<string, MediaAttachmentBackgroundJob>();

  for (const job of jobs) {
    if (!isMediaAttachmentJob(job)) {
      throw new Error(
        "The saved media queue contains an invalid job. Restore the local queue before retrying.",
      );
    }

    const existing = deduped.get(job.jobId);
    deduped.set(job.jobId, existing ? mergeJob(existing, job) : job);
  }

  if (deduped.size > maxJobs)
    throw new Error(
      "The media queue is full. Complete existing jobs before adding work.",
    );
  return [...deduped.values()].sort(compareMediaAttachmentJobs);
}


export function nextRetryTimestamp(
  job: MediaAttachmentBackgroundJob,
  now: number,
  config?: SignalProtocolClientMediaConfig,
): number {
  const baseDelay =
    config?.baseRetryDelayMs ??
    SIGNAL_PROTOCOL_CLIENT_MEDIA_QUEUE_BASE_RETRY_DELAY_MS_DEFAULT;
  const maxDelay =
    config?.maxRetryDelayMs ??
    SIGNAL_PROTOCOL_CLIENT_MEDIA_QUEUE_MAX_RETRY_DELAY_MS_DEFAULT;
  const delay = Math.min(maxDelay, baseDelay * 2 ** Math.max(0, job.attempt));
  return now + delay;
}


export function normalizeLoadedLocalAttachment(
  value: Uint8Array | SignalProtocolClientLoadedLocalAttachment | null,
): SignalProtocolClientLoadedLocalAttachment | null {
  if (!value) {
    return null;
  }

  return value instanceof Uint8Array ? { data: value } : value;
}


export function uploadOptionsFromStoredUpload(
  upload: StoredSignalProtocolClientMediaUpload,
): Omit<PrepareMediaAttachmentUploadOptions, "remoteObjectStore"> {
  return {
    requestId: upload.requestId,
    contentType: upload.contentType,
    policy: upload.policy,
    fileName: upload.fileName,
    caption: upload.caption,
    blurHash: upload.blurHash,
    width: upload.width,
    height: upload.height,
    durationMs: upload.durationMs,
    thumbnail: upload.thumbnail,
    waveform: upload.waveform,
    isViewOnce: upload.isViewOnce,
    flags: upload.flags,
    clientUuid: upload.clientUuid,
    cdnNumber: upload.cdnNumber,
  };
}


export function preparedUploadMatchesQueue(
  upload: StoredSignalProtocolClientMediaUpload,
  prepared: PreparedMediaAttachmentUpload,
): boolean {
  if (
    prepared.requestId !== upload.requestId ||
    prepared.pointer.size !== upload.size ||
    prepared.ciphertext.byteLength !==
      preparedUploadCiphertextSize(upload.size) ||
    prepared.pointer.ciphertextSize !== prepared.ciphertext.byteLength
  )
    return false;
  const pointer = prepared.pointer as unknown as Record<string, unknown>;
  return Object.entries(uploadOptionsFromStoredUpload(upload)).every(
    ([key, value]) => {
      if (
        key === "requestId" ||
        key === "policy" ||
        (key === "clientUuid" && value === undefined)
      )
        return true;
      return JSON.stringify(pointer[key]) === JSON.stringify(value);
    },
  );
}
