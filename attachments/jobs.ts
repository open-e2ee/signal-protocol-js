/**
 * Attachment background job planning and execution.
 */

import { MediaAttachmentError, MediaAttachmentErrorCode } from "./errors";
import {
  deleteMediaAttachment,
  prepareMediaAttachmentUpload,
  resolveMediaAttachment,
  uploadPreparedMediaAttachment,
} from "./lifecycle";
import { createMediaAttachmentDeliveryId, createMediaAttachmentId, createMediaAttachmentPointer, assertInteger, assertString, encodeAttachmentIdentityPart, validateMediaAttachmentMetadata } from "./pointer";

import {
  MediaAttachmentCleanupReason,
  MediaAttachmentJobExecutionStatus,
  MediaAttachmentJobOperation,
  MediaAttachmentJobPriority,
  MediaAttachmentJobSource,
  type CreateMediaAttachmentPointerInput,
  type ExecuteMediaAttachmentJobOptions,
  type MediaAttachmentBackgroundJob,
  type MediaAttachmentCleanupPlan,
  type MediaAttachmentDeleteSyncInput,
  type MediaAttachmentJobExecutionResult,
  type MediaAttachmentJobSkipReason,
  type MediaAttachmentKnownIds,
  type MediaAttachmentOpenDecision,
  type MediaAttachmentPointer,
  type MediaAttachmentProcessingPlan,
  type MediaAttachmentResumeState,
  type PlanMediaAttachmentCleanupJobsInput,
  type PlanMediaAttachmentDeleteSyncInput,
  type PlanMediaAttachmentDownloadJobInput,
  type PlanMediaAttachmentOpenInput,
  type PlanMediaAttachmentProcessingInput,
  type PlanMediaAttachmentUploadJobInput,
} from "./types";

function knownIdsIncludes(
  ids: MediaAttachmentKnownIds | undefined,
  id: string,
): boolean {
  if (!ids) return false;
  const candidate = ids as { has?: unknown };
  if (typeof candidate.has === "function") {
    return (candidate.has as (value: string) => boolean)(id);
  }
  return (ids as readonly string[]).includes(id);
}

function assertMediaAttachmentCleanupReason(
  reason: MediaAttachmentCleanupReason,
): asserts reason is MediaAttachmentCleanupReason {
  if (!isMediaAttachmentCleanupReason(reason)) {
    throw new TypeError("Invalid media attachment cleanup reason");
  }
}

function isMediaAttachmentCleanupReason(
  value: unknown,
): value is MediaAttachmentCleanupReason {
  return (
    value === MediaAttachmentCleanupReason.ViewOnceOpened ||
    value === MediaAttachmentCleanupReason.MessageDeleted ||
    value === MediaAttachmentCleanupReason.MessageExpired ||
    value === MediaAttachmentCleanupReason.OrphanedUpload
  );
}

function assertMediaAttachmentJobSource(
  source: MediaAttachmentJobSource,
): void {
  if (!Object.values(MediaAttachmentJobSource).includes(source)) {
    throw new TypeError("Invalid media attachment job source");
  }
}

function assertMediaAttachmentJobPriority(
  priority: MediaAttachmentJobPriority,
): void {
  if (!Object.values(MediaAttachmentJobPriority).includes(priority)) {
    throw new TypeError("Invalid media attachment job priority");
  }
}

function createMediaAttachmentBackgroundJob(input: {
  operation: MediaAttachmentJobOperation;
  source: MediaAttachmentJobSource;
  priority?: MediaAttachmentJobPriority;
  requiresNetwork: boolean;
  attachmentId: string;
  storageId?: string;
  deliveryId?: string;
  reason?: string;
  attempt?: number;
  createdAt?: number;
  notBefore?: number;
  resume?: MediaAttachmentResumeState;
}): MediaAttachmentBackgroundJob {
  assertString(input.attachmentId, "attachmentId");
  assertMediaAttachmentJobSource(input.source);
  const priority = input.priority ?? MediaAttachmentJobPriority.Normal;
  assertMediaAttachmentJobPriority(priority);
  const attempt = input.attempt ?? 0;
  const createdAt = input.createdAt ?? Date.now();
  const notBefore = input.notBefore ?? createdAt;
  assertInteger(attempt, "attempt", { allowZero: true });
  assertInteger(createdAt, "createdAt", { allowZero: true });
  assertInteger(notBefore, "notBefore", { allowZero: true });

  const jobId = [
    "media-job-v1",
    input.operation,
    encodeAttachmentIdentityPart(input.attachmentId),
    input.deliveryId ? encodeAttachmentIdentityPart(input.deliveryId) : "none",
    input.reason ? encodeAttachmentIdentityPart(input.reason) : "none",
  ].join(".");

  return {
    jobId,
    operation: input.operation,
    source: input.source,
    priority,
    requiresNetwork: input.requiresNetwork,
    attachmentId: input.attachmentId,
    storageId: input.storageId,
    deliveryId: input.deliveryId,
    reason: input.reason,
    attempt,
    createdAt,
    notBefore,
    resume: input.resume,
  };
}

export function planMediaAttachmentUploadJob(
  input: PlanMediaAttachmentUploadJobInput,
): MediaAttachmentBackgroundJob {
  assertString(input.localMediaId, "localMediaId");
  assertString(input.contentType, "contentType");
  assertInteger(input.size, "size", { allowZero: true });
  validateMediaAttachmentMetadata(
    {
      contentType: input.contentType,
      size: input.size,
      fileName: input.fileName,
      caption: input.caption,
      blurHash: input.blurHash,
      width: input.width,
      height: input.height,
      durationMs: input.durationMs,
      thumbnail: input.thumbnail,
      waveform: input.waveform,
      isViewOnce: input.isViewOnce,
      flags: input.flags,
      clientUuid: input.clientUuid,
      cdnNumber: input.cdnNumber,
    },
    input.policy,
  );

  return createMediaAttachmentBackgroundJob({
    operation: MediaAttachmentJobOperation.Upload,
    source: input.source ?? MediaAttachmentJobSource.ComposePreUpload,
    priority: input.priority ?? MediaAttachmentJobPriority.Normal,
    requiresNetwork: true,
    attachmentId: `upload-v1.${encodeAttachmentIdentityPart(input.localMediaId)}`,
    reason: input.contentType,
    attempt: input.attempt,
    createdAt: input.createdAt,
    notBefore: input.notBefore,
    resume: input.resume,
  });
}

export function planMediaAttachmentCleanup(
  attachment: CreateMediaAttachmentPointerInput,
  reason: MediaAttachmentCleanupReason,
): MediaAttachmentCleanupPlan {
  assertMediaAttachmentCleanupReason(reason);
  const pointer = createMediaAttachmentPointer(attachment);
  return {
    storageId: pointer.storageId,
    attachmentId: createMediaAttachmentId(pointer),
    reason,
    deleteLocalCache: true,
    deleteRemoteBlob:
      reason === MediaAttachmentCleanupReason.MessageDeleted ||
      reason === MediaAttachmentCleanupReason.MessageExpired ||
      reason === MediaAttachmentCleanupReason.OrphanedUpload,
  };
}

export function planMediaAttachmentCleanupJobs(
  input: PlanMediaAttachmentCleanupJobsInput,
): MediaAttachmentBackgroundJob[] {
  const source = input.source ?? MediaAttachmentJobSource.BackgroundRecovery;
  const includeLocal = input.includeLocal ?? input.cleanup.deleteLocalCache;
  const includeRemote = input.includeRemote ?? input.cleanup.deleteRemoteBlob;
  const includeSync = input.includeSync ?? false;
  const jobs: MediaAttachmentBackgroundJob[] = [];

  if (includeLocal) {
    jobs.push(
      createMediaAttachmentBackgroundJob({
        operation: MediaAttachmentJobOperation.DeleteLocal,
        source,
        priority: input.priority ?? MediaAttachmentJobPriority.Normal,
        requiresNetwork: false,
        attachmentId: input.cleanup.attachmentId,
        storageId: input.cleanup.storageId,
        reason: input.cleanup.reason,
        attempt: input.attempt,
        createdAt: input.createdAt,
        notBefore: input.notBefore,
      }),
    );
  }

  if (includeRemote) {
    jobs.push(
      createMediaAttachmentBackgroundJob({
        operation: MediaAttachmentJobOperation.DeleteRemote,
        source,
        priority: input.priority ?? MediaAttachmentJobPriority.Normal,
        requiresNetwork: true,
        attachmentId: input.cleanup.attachmentId,
        storageId: input.cleanup.storageId,
        reason: input.cleanup.reason,
        attempt: input.attempt,
        createdAt: input.createdAt,
        notBefore: input.notBefore,
      }),
    );
  }

  if (includeSync) {
    jobs.push(
      createMediaAttachmentBackgroundJob({
        operation: MediaAttachmentJobOperation.SyncDelete,
        source: MediaAttachmentJobSource.LinkedDeviceSync,
        priority: input.priority ?? MediaAttachmentJobPriority.Normal,
        requiresNetwork: true,
        attachmentId: input.cleanup.attachmentId,
        storageId: input.cleanup.storageId,
        reason: input.cleanup.reason,
        attempt: input.attempt,
        createdAt: input.createdAt,
        notBefore: input.notBefore,
      }),
    );
  }

  return jobs;
}

export function planMediaAttachmentOpen(
  input: PlanMediaAttachmentOpenInput,
): MediaAttachmentOpenDecision {
  const attachment = createMediaAttachmentPointer(input.attachment);
  assertString(input.senderUserId, "senderUserId");
  assertInteger(input.timestamp, "timestamp");

  if (!attachment.isViewOnce) {
    return {
      attachment,
      isViewOnce: false,
      cleanup: null,
      viewOnceOpenSync: null,
    };
  }

  return {
    attachment,
    isViewOnce: true,
    cleanup: planMediaAttachmentCleanup(
      attachment,
      MediaAttachmentCleanupReason.ViewOnceOpened,
    ),
    viewOnceOpenSync: {
      senderUserId: input.senderUserId,
      timestamp: input.timestamp,
    },
  };
}

export function planMediaAttachmentProcessing(
  input: PlanMediaAttachmentProcessingInput,
): MediaAttachmentProcessingPlan {
  const attachment = createMediaAttachmentPointer(input.attachment);
  assertString(input.senderUserId, "senderUserId");
  assertInteger(input.timestamp, "timestamp");

  const attachmentId = createMediaAttachmentId(attachment);
  const deliveryId = createMediaAttachmentDeliveryId({
    attachment,
    senderUserId: input.senderUserId,
    timestamp: input.timestamp,
  });
  const isDuplicateDelivery = knownIdsIncludes(
    input.processedDeliveryIds,
    deliveryId,
  );
  const hasLocalCopy = knownIdsIncludes(
    input.cachedAttachmentIds,
    attachmentId,
  );
  const isViewOnceOpened =
    attachment.isViewOnce === true &&
    knownIdsIncludes(input.openedViewOnceDeliveryIds, deliveryId);
  const shouldDownload = !hasLocalCopy && !isViewOnceOpened;
  const downloadReason = shouldDownload
    ? isDuplicateDelivery
      ? "duplicate-missing-local-copy"
      : "new-delivery"
    : null;

  return {
    attachment,
    attachmentId,
    deliveryId,
    isDuplicateDelivery,
    hasLocalCopy,
    isViewOnceOpened,
    shouldPersistMessage: !isDuplicateDelivery,
    shouldDownload,
    downloadReason,
    downloadJob:
      shouldDownload && downloadReason
        ? createMediaAttachmentBackgroundJob({
            operation: MediaAttachmentJobOperation.Download,
            source: input.jobSource ?? MediaAttachmentJobSource.IncomingMessage,
            priority: input.jobPriority ?? MediaAttachmentJobPriority.Normal,
            requiresNetwork: true,
            attachmentId,
            storageId: attachment.storageId,
            deliveryId,
            reason: downloadReason,
            attempt: input.jobAttempt,
            createdAt: input.jobCreatedAt ?? input.timestamp,
            notBefore:
              input.jobNotBefore ?? input.jobCreatedAt ?? input.timestamp,
            resume: input.resume,
          })
        : null,
    cleanup: isViewOnceOpened
      ? planMediaAttachmentCleanup(
          attachment,
          MediaAttachmentCleanupReason.ViewOnceOpened,
        )
      : null,
  };
}

export function planMediaAttachmentDownloadJob(
  input: PlanMediaAttachmentDownloadJobInput,
): MediaAttachmentBackgroundJob | null {
  return planMediaAttachmentProcessing({
    ...input,
    jobSource: input.source ?? MediaAttachmentJobSource.IncomingMessage,
    jobPriority: input.priority ?? MediaAttachmentJobPriority.Normal,
    jobCreatedAt: input.createdAt,
    jobNotBefore: input.notBefore,
    jobAttempt: input.attempt,
    resume: input.resume,
  }).downloadJob;
}

export function planMediaAttachmentDeleteSync(
  input: PlanMediaAttachmentDeleteSyncInput,
): MediaAttachmentDeleteSyncInput {
  assertInteger(input.deletedAt, "deletedAt");
  assertMediaAttachmentCleanupReason(input.reason);
  const attachment = createMediaAttachmentPointer(input.attachment);
  return {
    storageId: attachment.storageId,
    attachmentId: createMediaAttachmentId(attachment),
    reason: input.reason,
    deletedAt: input.deletedAt,
  };
}

function requireMediaAttachmentJobHandler<T>(
  handler: T | undefined,
  name: string,
  operation: MediaAttachmentJobOperation,
): T {
  if (handler !== undefined) return handler;
  throw new MediaAttachmentError(
    `Cannot execute media attachment ${operation} job: ${name} handler is required`,
    MediaAttachmentErrorCode.JobHandlerMissing,
  );
}

function completedMediaAttachmentJob(
  job: MediaAttachmentBackgroundJob,
  result: Omit<MediaAttachmentJobExecutionResult, "job" | "status"> = {},
): MediaAttachmentJobExecutionResult {
  return {
    job,
    status: MediaAttachmentJobExecutionStatus.Completed,
    ...result,
  };
}

function skippedMediaAttachmentJob(
  job: MediaAttachmentBackgroundJob,
  skipReason: MediaAttachmentJobSkipReason,
): MediaAttachmentJobExecutionResult {
  return {
    job,
    status: MediaAttachmentJobExecutionStatus.Skipped,
    skipReason,
  };
}

async function loadRequiredAttachmentPointer(
  job: MediaAttachmentBackgroundJob,
  options: ExecuteMediaAttachmentJobOptions,
): Promise<MediaAttachmentPointer | null> {
  const loadAttachmentPointer = requireMediaAttachmentJobHandler(
    options.loadAttachmentPointer,
    "loadAttachmentPointer",
    job.operation,
  );
  const attachment = await loadAttachmentPointer(job);
  return attachment ? createMediaAttachmentPointer(attachment) : null;
}

export async function executeMediaAttachmentJob(
  job: MediaAttachmentBackgroundJob,
  options: ExecuteMediaAttachmentJobOptions,
): Promise<MediaAttachmentJobExecutionResult> {
  switch (job.operation) {
    case MediaAttachmentJobOperation.Upload: {
      const completed = await options.loadUploadedAttachment?.(job);
      if (completed) {
        const attachment = createMediaAttachmentPointer(completed);
        await options.saveUploadedAttachment?.(job, attachment);
        return completedMediaAttachmentJob(job, {
          uploadedAttachment: attachment,
        });
      }
      const loadUploadData = requireMediaAttachmentJobHandler(
        options.loadUploadData,
        "loadUploadData",
        job.operation,
      );
      const uploadData = await loadUploadData(job);
      if (!uploadData) {
        return skippedMediaAttachmentJob(job, "missing-upload-data");
      }
      const uploadOptions = {
        ...uploadData.options,
        remoteObjectStore: options.remoteObjectStore,
        transfer: uploadData.options?.transfer ?? options.transfer,
        retry: uploadData.options?.retry ?? options.retry,
        policy: uploadData.options?.policy ?? options.policy,
        signal: uploadData.options?.signal ?? options.signal,
        onProgress: uploadData.options?.onProgress ?? options.onProgress,
        onCheckpoint: uploadData.options?.onCheckpoint ?? options.onCheckpoint,
        resume: uploadData.options?.resume ?? job.resume,
      };
      const attachment = uploadData.prepared
        ? await uploadPreparedMediaAttachment(
            uploadData.prepared,
            uploadOptions,
          )
        : await prepareMediaAttachmentUpload(uploadData.data, uploadOptions);
      await options.saveUploadedAttachment?.(job, attachment);
      return completedMediaAttachmentJob(job, {
        uploadedAttachment: attachment,
      });
    }

    case MediaAttachmentJobOperation.Download: {
      const attachment = await loadRequiredAttachmentPointer(job, options);
      if (!attachment) {
        return skippedMediaAttachmentJob(job, "missing-attachment-pointer");
      }
      const downloadedAttachment = await resolveMediaAttachment(attachment, {
        remoteObjectStore: options.remoteObjectStore,
        transfer: options.transfer,
        retry: options.retry,
        policy: options.policy,
        signal: options.signal,
        onProgress: options.onProgress,
        onCheckpoint: options.onCheckpoint,
        resume: job.resume,
      });
      await options.saveDownloadedAttachment?.(job, downloadedAttachment);
      return completedMediaAttachmentJob(job, { downloadedAttachment });
    }

    case MediaAttachmentJobOperation.DeleteLocal: {
      const deleteLocalAttachment = requireMediaAttachmentJobHandler(
        options.deleteLocalAttachment,
        "deleteLocalAttachment",
        job.operation,
      );
      await deleteLocalAttachment(job);
      return completedMediaAttachmentJob(job, { deletedLocalCache: true });
    }

    case MediaAttachmentJobOperation.DeleteRemote: {
      const attachment = await loadRequiredAttachmentPointer(job, options);
      if (!attachment) {
        return skippedMediaAttachmentJob(job, "missing-attachment-pointer");
      }
      const result = await deleteMediaAttachment(attachment, {
        remoteObjectStore: options.remoteObjectStore,
        signal: options.signal,
        onProgress: options.onProgress,
      });
      return completedMediaAttachmentJob(job, {
        deletedRemoteObject: result.deletedRemoteObject,
      });
    }

    case MediaAttachmentJobOperation.SyncDelete: {
      if (!options.syncDelete) {
        return skippedMediaAttachmentJob(job, "sync-delete-not-configured");
      }
      const attachment = await loadRequiredAttachmentPointer(job, options);
      if (!attachment) {
        return skippedMediaAttachmentJob(job, "missing-attachment-pointer");
      }
      const deleteSync = planMediaAttachmentDeleteSync({
        attachment,
        reason: isMediaAttachmentCleanupReason(job.reason)
          ? job.reason
          : MediaAttachmentCleanupReason.MessageDeleted,
        deletedAt: Date.now(),
      });
      await options.syncDelete(job, deleteSync);
      return completedMediaAttachmentJob(job, { deleteSync });
    }
  }
}
