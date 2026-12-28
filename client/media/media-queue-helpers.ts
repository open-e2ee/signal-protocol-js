/**
 * Media queue sidecar pruning and abandonment error classification.
 *
 * Extracted from client/media.ts so sidecar state stays in lockstep with
 * normalized jobs and permanent 4xx abandonment failures do not retry forever.
 */

import type {
  MediaAttachmentBackgroundJob,
  MediaAttachmentPointer,
} from "../../attachments/types";

/**
 * Remove any upload or pointer sidecar entries whose jobId is no longer
 * present in `retainedJobs`.
 */
export function pruneMediaQueueSidecarState<TUpload>(
  retainedJobs: readonly MediaAttachmentBackgroundJob[],
  uploads: Map<string, TUpload>,
  pointers: Map<string, MediaAttachmentPointer>,
): void {
  const retainedIds = new Set(retainedJobs.map((job) => job.jobId));
  for (const jobId of uploads.keys()) {
    if (!retainedIds.has(jobId)) uploads.delete(jobId);
  }
  for (const jobId of pointers.keys()) {
    if (!retainedIds.has(jobId)) pointers.delete(jobId);
  }
}

export type AbandonmentErrorClass = "gone" | "terminal" | "retryable";

/**
 * Classify a remote `abandonUpload` failure:
 * - `gone` (404/410): remote upload no longer exists; safe to finish local cleanup.
 * - `terminal` (400/401/403/422): non-retryable client/auth error; stop retrying.
 * - `retryable`: transient/network/5xx failure; back off and retry up to `maxAttempts`.
 */
export function classifyAbandonmentError(error: unknown): AbandonmentErrorClass {
  if (typeof error !== "object" || error === null) return "retryable";
  const record = error as { status?: unknown; statusCode?: unknown };
  const status =
    typeof record.status === "number"
      ? record.status
      : typeof record.statusCode === "number"
        ? record.statusCode
        : undefined;
  if (status === 404 || status === 410) return "gone";
  if (status === 400 || status === 401 || status === 403 || status === 422) {
    return "terminal";
  }
  return "retryable";
}
