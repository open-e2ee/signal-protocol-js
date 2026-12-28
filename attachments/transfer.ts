/**
 * Attachment transfer execution, progress/checkpoint tracking, and retry policy.
 */

import { concatBytes } from "../internal/crypto";
import { MediaAttachmentError, MediaAttachmentErrorCode } from "./errors";
import type {
  MediaAttachmentCheckpointCallback,
  MediaAttachmentProgress,
  MediaAttachmentProgressCallback,
  MediaAttachmentResumeState,
  MediaAttachmentTransferCheckpoint,
  MediaAttachmentTransferOptions,
  MediaAttachmentUploadResponse,
} from "./types";

/**
 * Abort-aware sleep helper for media transfer retry backoff.
 */
export function sleepWithAbort(
  ms: number,
  signal: AbortSignal | undefined,
  onAbort: () => void,
): Promise<void> {
  onAbort();
  if (ms <= 0) return Promise.resolve();
  return new Promise<void>((resolve, reject) => {
    const abortHandler = () => {
      clearTimeout(timer);
      try {
        onAbort();
        resolve();
      } catch (error) {
        reject(error);
      }
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", abortHandler);
      try {
        onAbort();
        resolve();
      } catch (error) {
        reject(error);
      }
    }, ms);
    signal?.addEventListener("abort", abortHandler, { once: true });
  });
}

export function assertNotAborted(signal: AbortSignal | undefined): void {
  if (!signal?.aborted) return;
  throw new MediaAttachmentError(
    "Media attachment operation cancelled",
    MediaAttachmentErrorCode.Cancelled,
    { cause: signal.reason },
  );
}

export function emitProgress(
  onProgress: MediaAttachmentProgressCallback | undefined,
  progress: MediaAttachmentProgress,
): void {
  onProgress?.(progress);
}

export function emitCheckpoint(
  onCheckpoint: MediaAttachmentCheckpointCallback | undefined,
  checkpoint: Omit<MediaAttachmentTransferCheckpoint, "updatedAt">,
): void {
  onCheckpoint?.({
    ...checkpoint,
    updatedAt: Date.now(),
  });
}

function createResumeStateFromCheckpoint(
  checkpoint: MediaAttachmentTransferCheckpoint,
  previous: MediaAttachmentResumeState | undefined,
): MediaAttachmentResumeState | undefined {
  if (checkpoint.phase !== "transfer") {
    return previous;
  }

  const offsetBytes = Number.isInteger(checkpoint.bytesTransferred)
    ? Math.max(checkpoint.bytesTransferred ?? 0, 0)
    : previous?.offsetBytes;
  const resumeToken = checkpoint.resumeToken ?? previous?.resumeToken;

  if (offsetBytes === undefined && resumeToken === undefined) {
    return previous;
  }

  return {
    operation: checkpoint.operation,
    ...(offsetBytes !== undefined ? { offsetBytes } : {}),
    ...(resumeToken !== undefined ? { resumeToken } : {}),
    updatedAt: checkpoint.updatedAt,
    ...(previous?.expiresAt !== undefined
      ? { expiresAt: previous.expiresAt }
      : {}),
  };
}

export function trackResumeCheckpoints(
  operation: MediaAttachmentResumeState["operation"],
  onCheckpoint: MediaAttachmentCheckpointCallback | undefined,
  setResume: (resume: MediaAttachmentResumeState | undefined) => void,
  getResume: () => MediaAttachmentResumeState | undefined,
): MediaAttachmentCheckpointCallback {
  return (checkpoint) => {
    if (checkpoint.operation === operation) {
      const nextResume = createResumeStateFromCheckpoint(
        checkpoint,
        getResume(),
      );
      if (nextResume !== getResume()) {
        setResume(nextResume);
      }
    }

    onCheckpoint?.(checkpoint);
  };
}

export async function defaultUpload(
  url: string,
  data: Uint8Array,
  options: MediaAttachmentTransferOptions = {},
): Promise<MediaAttachmentUploadResponse> {
  assertNotAborted(options.signal);
  if (typeof globalThis.fetch !== "function") {
    throw new MediaAttachmentError(
      "Cannot upload media attachment: fetch is not available",
      MediaAttachmentErrorCode.UploadFailed,
    );
  }

  emitProgress(options.onProgress, {
    operation: "upload",
    phase: "transfer",
    attempt: options.attempt,
    requestId: options.requestId,
    storageId: options.storageId,
    bytesTransferred: 0,
    totalBytes: options.totalBytes ?? data.length,
  });
  emitCheckpoint(options.onCheckpoint, {
    operation: "upload",
    phase: "transfer",
    attempt: options.attempt,
    requestId: options.requestId,
    storageId: options.storageId,
    attachmentId: options.attachmentId,
    bytesTransferred: 0,
    totalBytes: options.totalBytes ?? data.length,
    resumeToken: options.resume?.resumeToken,
  });

  const body = data.buffer.slice(
    data.byteOffset,
    data.byteOffset + data.byteLength,
  ) as ArrayBuffer;
  const headers = { ...options.headers };
  if (
    !Object.keys(headers).some((name) => name.toLowerCase() === "content-type")
  ) {
    headers["Content-Type"] = "application/octet-stream";
  }
  const response = await globalThis.fetch(url, {
    method: "PUT",
    body,
    signal: options.signal,
    headers,
  });
  assertNotAborted(options.signal);

  if (!response.ok) {
    return {
      ok: false,
      status: response.status,
      statusText: response.statusText,
    };
  }

  emitProgress(options.onProgress, {
    operation: "upload",
    phase: "transfer",
    attempt: options.attempt,
    requestId: options.requestId,
    storageId: options.storageId,
    bytesTransferred: data.length,
    totalBytes: options.totalBytes ?? data.length,
  });
  emitCheckpoint(options.onCheckpoint, {
    operation: "upload",
    phase: "complete",
    attempt: options.attempt,
    requestId: options.requestId,
    storageId: options.storageId,
    attachmentId: options.attachmentId,
    bytesTransferred: data.length,
    totalBytes: options.totalBytes ?? data.length,
    resumeToken: options.resume?.resumeToken,
  });

  return {
    ok: response.ok,
    status: response.status,
    statusText: response.statusText,
  };
}

export function getFetchImplementation(
  fetchOverride: typeof fetch | undefined,
  operation: "upload" | "download" = "upload",
): typeof fetch {
  const fetchImpl = fetchOverride ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new MediaAttachmentError(
      `Cannot ${operation} media attachment: fetch is not available`,
      operation === "upload"
        ? MediaAttachmentErrorCode.UploadFailed
        : MediaAttachmentErrorCode.DownloadFailed,
    );
  }
  return fetchImpl;
}

export function getHeader(response: Response, header: string): string | null {
  return (
    response.headers?.get?.(header) ??
    response.headers?.get?.(header.toLowerCase()) ??
    null
  );
}

export function throwInvalidResumeState(message: string, status?: number): never {
  throw new MediaAttachmentError(
    message,
    MediaAttachmentErrorCode.ResumeStateInvalid,
    { status },
  );
}


export function assertCiphertextSizeWithinExpected(
  expectedBytes: number | undefined,
  receivedBytes: number,
): void {
  if (expectedBytes === undefined || receivedBytes <= expectedBytes) {
    return;
  }

  throw new MediaAttachmentError(
    `Media attachment ciphertext size mismatch: expected ${expectedBytes} bytes, received ${receivedBytes}`,
    MediaAttachmentErrorCode.CiphertextSizeMismatch,
  );
}

export function assertCiphertextSizeEqualsExpected(
  expectedBytes: number | undefined,
  receivedBytes: number | undefined,
): void {
  if (
    expectedBytes === undefined ||
    receivedBytes === undefined ||
    receivedBytes === expectedBytes
  ) {
    return;
  }

  throw new MediaAttachmentError(
    `Media attachment ciphertext size mismatch: expected ${expectedBytes} bytes, received ${receivedBytes}`,
    MediaAttachmentErrorCode.CiphertextSizeMismatch,
  );
}


async function readResponseBytes(
  response: Response,
  options: MediaAttachmentTransferOptions,
): Promise<Uint8Array> {
  const totalBytesHeader = getHeader(response, "content-length");
  const headerBytes =
    totalBytesHeader && /^\d+$/.test(totalBytesHeader)
      ? Number(totalBytesHeader)
      : undefined;
  assertCiphertextSizeEqualsExpected(options.totalBytes, headerBytes);
  const totalBytes =
    options.totalBytes ??
    (headerBytes !== undefined ? Number(headerBytes) : undefined);

  emitProgress(options.onProgress, {
    operation: "download",
    phase: "transfer",
    attempt: options.attempt,
    storageId: options.storageId,
    bytesTransferred: 0,
    totalBytes,
  });
  emitCheckpoint(options.onCheckpoint, {
    operation: "download",
    phase: "transfer",
    attempt: options.attempt,
    storageId: options.storageId,
    attachmentId: options.attachmentId,
    bytesTransferred: 0,
    totalBytes,
    resumeToken: options.resume?.resumeToken,
  });

  if (response.body?.getReader) {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let bytesTransferred = 0;

    while (true) {
      assertNotAborted(options.signal);
      const { done, value } = await reader.read();
      if (done) break;
      const nextBytesTransferred = bytesTransferred + value.length;
      assertCiphertextSizeWithinExpected(
        options.totalBytes,
        nextBytesTransferred,
      );
      chunks.push(value);
      bytesTransferred = nextBytesTransferred;
      emitProgress(options.onProgress, {
        operation: "download",
        phase: "transfer",
        attempt: options.attempt,
        storageId: options.storageId,
        bytesTransferred,
        totalBytes,
      });
      emitCheckpoint(options.onCheckpoint, {
        operation: "download",
        phase: "transfer",
        attempt: options.attempt,
        storageId: options.storageId,
        attachmentId: options.attachmentId,
        bytesTransferred,
        totalBytes,
        resumeToken: options.resume?.resumeToken,
      });
    }

    const data = concatBytes(...chunks);
    emitCheckpoint(options.onCheckpoint, {
      operation: "download",
      phase: "complete",
      attempt: options.attempt,
      storageId: options.storageId,
      attachmentId: options.attachmentId,
      bytesTransferred: data.length,
      totalBytes: totalBytes ?? data.length,
      resumeToken: options.resume?.resumeToken,
    });
    return data;
  }

  const data = new Uint8Array(await response.arrayBuffer());
  assertNotAborted(options.signal);
  assertCiphertextSizeEqualsExpected(options.totalBytes, data.length);
  emitProgress(options.onProgress, {
    operation: "download",
    phase: "transfer",
    attempt: options.attempt,
    storageId: options.storageId,
    bytesTransferred: data.length,
    totalBytes: totalBytes ?? data.length,
  });
  emitCheckpoint(options.onCheckpoint, {
    operation: "download",
    phase: "complete",
    attempt: options.attempt,
    storageId: options.storageId,
    attachmentId: options.attachmentId,
    bytesTransferred: data.length,
    totalBytes: totalBytes ?? data.length,
    resumeToken: options.resume?.resumeToken,
  });
  return data;
}

export async function defaultDownload(
  url: string,
  options: MediaAttachmentTransferOptions = {},
): Promise<Uint8Array> {
  assertNotAborted(options.signal);
  if (typeof globalThis.fetch !== "function") {
    throw new MediaAttachmentError(
      "Cannot download media attachment: fetch is not available",
      MediaAttachmentErrorCode.DownloadFailed,
    );
  }

  const response = await globalThis.fetch(url, {
    signal: options.signal,
    headers: options.headers,
    redirect: "manual",
    credentials: "omit",
  });
  assertNotAborted(options.signal);
  if (!response.ok) {
    if (response.status === 404) {
      throw new MediaAttachmentError(
        "Media attachment blob not found",
        MediaAttachmentErrorCode.BlobNotFound,
        { status: response.status },
      );
    }
    throw new MediaAttachmentError(
      `Media attachment download failed: ${response.status} ${response.statusText}`,
      MediaAttachmentErrorCode.DownloadFailed,
      { status: response.status },
    );
  }

  return readResponseBytes(response, options);
}
