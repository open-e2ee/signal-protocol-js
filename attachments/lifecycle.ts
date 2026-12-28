/**
 * Attachment retry engine, prepare, upload, resolve/download, and delete operations.
 */

import {
  base64ToBytes,
  bytesToBase64,
  bytesToUrlSafeBase64,
  constantTimeEqual,
  generateRandomBytes,
  secureZeroBytes,
  sha256,
  streamingDecrypt,
  streamingEncrypt,
  urlSafeToBase64,
} from "../internal/crypto";
import {
  RemoteObjectUploadError,
  type SignalProtocolRemoteObjectStore,
} from "../remote/object-store";
import { matchesUploadReceipt } from "../remote/object-store/validation";
import { toBase64 } from "../types/utils";
import { MediaAttachmentError, MediaAttachmentErrorCode } from "./errors";
import {
  assertString,
  createMediaAttachmentId,
  createMediaAttachmentPointer,
  generateMediaAttachmentClientUuid,
  generateMediaAttachmentUploadRequestId,
  validateMediaAttachmentMetadata,
  validateMediaAttachmentPolicy,
} from "./pointer";
import type { PreparedMediaAttachmentUpload } from "./prepared-upload";
import { createTusMediaAttachmentTransfer } from "./resumable-transfer";
import {
  assertNotAborted,
  defaultDownload,
  defaultUpload,
  emitCheckpoint,
  emitProgress,
  sleepWithAbort,
  trackResumeCheckpoints,
} from "./transfer";
import type {
  CreateMediaAttachmentPointerInput,
  DeleteMediaAttachmentOptions,
  DeleteMediaAttachmentResult,
  MediaAttachmentCheckpointCallback,
  MediaAttachmentPointer,
  MediaAttachmentProgressCallback,
  MediaAttachmentResumeState,
  MediaAttachmentRetryOptions,
  MediaAttachmentTransfer,
  PrepareMediaAttachmentUploadOptions,
  ResolveMediaAttachmentOptions,
  ResolvedMediaAttachment,
} from "./types";

const DEFAULT_MEDIA_RETRY_OPTIONS: Required<MediaAttachmentRetryOptions> = {
  maxRetries: 2,
  baseDelayMs: 250,
  maxDelayMs: 2_000,
  enableJitter: true,
};

function resolveUploadRetryOptions(
  input: MediaAttachmentRetryOptions | undefined,
): Required<MediaAttachmentRetryOptions> {
  return {
    ...DEFAULT_MEDIA_RETRY_OPTIONS,
    ...input,
  };
}

function calculateUploadRetryDelay(
  attempt: number,
  options: Required<MediaAttachmentRetryOptions>,
): number {
  let delay = Math.min(
    options.baseDelayMs * Math.pow(2, attempt),
    options.maxDelayMs,
  );
  if (options.enableJitter && delay > 0) {
    delay -= Math.random() * delay * 0.25;
  }
  return Math.floor(delay);
}

function isRetryableUploadStatus(status: number | undefined): boolean {
  if (status === undefined) return true;
  if (status === 403) return true;
  if (status === 408 || status === 409 || status === 425 || status === 429)
    return true;
  return status >= 500;
}

function isRetryableUploadError(error: unknown): boolean {
  if (error instanceof RemoteObjectUploadError) return false;
  if (error instanceof MediaAttachmentError) {
    if (error.code === MediaAttachmentErrorCode.ResumeStateInvalid) {
      return true;
    }
    return (
      error.code === MediaAttachmentErrorCode.UploadFailed &&
      isRetryableUploadStatus(error.status)
    );
  }
  return true;
}

function isRetryableDownloadStatus(status: number | undefined): boolean {
  if (status === undefined) return true;
  if (status === 403) return true;
  if (status === 408 || status === 409 || status === 425 || status === 429)
    return true;
  return status >= 500;
}

function isRetryableDownloadError(error: unknown): boolean {
  if (error instanceof MediaAttachmentError) {
    if (error.code === MediaAttachmentErrorCode.BlobNotFound) {
      return false;
    }
    if (error.code === MediaAttachmentErrorCode.ResumeStateInvalid) {
      return true;
    }
    return (
      error.code === MediaAttachmentErrorCode.DownloadFailed &&
      isRetryableDownloadStatus(error.status)
    );
  }
  return true;
}

function normalizeDownloadError(error: unknown): unknown {
  if (error instanceof MediaAttachmentError) {
    if (
      error.status === 404 &&
      error.code === MediaAttachmentErrorCode.DownloadFailed
    ) {
      return new MediaAttachmentError(
        "Media attachment blob not found",
        MediaAttachmentErrorCode.BlobNotFound,
        { cause: error, status: 404 },
      );
    }
    return error;
  }

  const message = error instanceof Error ? error.message.toLowerCase() : "";
  if (
    message.includes("blob not found") ||
    message.includes("attachment blob not found") ||
    message.includes("media attachment not found")
  ) {
    return new MediaAttachmentError(
      "Media attachment blob not found",
      MediaAttachmentErrorCode.BlobNotFound,
      { cause: error },
    );
  }

  return error;
}

function getRetryStatus(error: unknown): number | undefined {
  return error instanceof MediaAttachmentError ? error.status : undefined;
}

function getRetryReason(
  error: unknown,
): "expired-url" | "invalid-resume" | "retryable-status" | "transient-failure" {
  if (
    error instanceof MediaAttachmentError &&
    error.code === MediaAttachmentErrorCode.ResumeStateInvalid
  ) {
    return "invalid-resume";
  }
  const status = getRetryStatus(error);
  if (status === 403) return "expired-url";
  if (status !== undefined) return "retryable-status";
  return "transient-failure";
}

async function uploadCiphertextWithRetry(input: {
  remoteObjectStore: SignalProtocolRemoteObjectStore;
  transfer?: MediaAttachmentTransfer;
  retry?: MediaAttachmentRetryOptions;
  signal?: AbortSignal;
  onProgress?: MediaAttachmentProgressCallback;
  onCheckpoint?: MediaAttachmentCheckpointCallback;
  resume?: MediaAttachmentResumeState;
  ciphertext: Uint8Array;
  requestId: string;
  preparedAt: number;
  readCapability?: string;
}): Promise<string> {
  const retry = resolveUploadRetryOptions(input.retry);
  const digest = await sha256(input.ciphertext);
  const readCapabilityDigest =
    input.readCapability === undefined
      ? undefined
      : await sha256(
          base64ToBytes(toBase64(urlSafeToBase64(input.readCapability))),
        );
  let lastError: unknown;
  let resume = input.resume;
  let canonicalObjectId: string | undefined;
  let transferredObjectId: string | undefined;
  let reconciliationPending = false;
  const reconcileTransfer = async (): Promise<boolean> => {
    const objectId = canonicalObjectId!;
    const receipt = await input.remoteObjectStore.reconcileUpload!({
      objectId,
    });
    assertNotAborted(input.signal);
    if (receipt === null) {
      reconciliationPending = false;
      return false;
    }
    if (
      !matchesUploadReceipt(receipt, {
        objectId,
        contentLength: input.ciphertext.length,
        digest,
      })
    ) {
      throw new MediaAttachmentError(
        "The stored upload differs from its immutable preparation.",
        MediaAttachmentErrorCode.UploadIdentityChanged,
      );
    }
    transferredObjectId = objectId;
    reconciliationPending = false;
    return true;
  };
  const onCheckpoint = trackResumeCheckpoints(
    "upload",
    input.onCheckpoint,
    (nextResume) => {
      resume = nextResume;
    },
    () => resume,
  );

  for (let attempt = 0; attempt <= retry.maxRetries; attempt++) {
    try {
      assertNotAborted(input.signal);
      if (reconciliationPending) await reconcileTransfer();
      if (transferredObjectId === undefined) {
        emitProgress(input.onProgress, {
          operation: "upload",
          phase: "request-url",
          attempt,
          requestId: input.requestId,
        });
        emitCheckpoint(onCheckpoint, {
          operation: "upload",
          phase: "request-url",
          attempt,
          requestId: input.requestId,
          storageId: canonicalObjectId,
          bytesTransferred: resume?.offsetBytes ?? 0,
          totalBytes: input.ciphertext.length,
          resumeToken: resume?.resumeToken,
        });
        const { uploadUrl, objectId, headers, protocol } =
          await input.remoteObjectStore.createUpload({
            requestId: input.requestId,
            preparedAt: input.preparedAt,
            contentType: "application/octet-stream",
            contentLength: input.ciphertext.length,
            digest,
            ...(readCapabilityDigest === undefined
              ? {}
              : { readCapabilityDigest }),
          });
        if (canonicalObjectId !== undefined && canonicalObjectId !== objectId) {
          throw new MediaAttachmentError(
            "Remote object storage returned a different object ID for an upload retry",
            MediaAttachmentErrorCode.UploadIdentityChanged,
          );
        }
        canonicalObjectId = objectId;
        assertNotAborted(input.signal);
        const transfer =
          input.transfer ??
          (protocol === "tus" ? createTusMediaAttachmentTransfer() : undefined);
        const uploadHeaders = { ...headers };
        if (
          !Object.keys(uploadHeaders).some(
            (name) => name.toLowerCase() === "content-type",
          )
        ) {
          uploadHeaders["Content-Type"] = "application/octet-stream";
        }
        try {
          const response = transfer?.upload
            ? await transfer.upload(uploadUrl, input.ciphertext, {
                headers: uploadHeaders,
                signal: input.signal,
                onProgress: input.onProgress,
                onCheckpoint,
                resume,
                attempt,
                totalBytes: input.ciphertext.length,
                requestId: input.requestId,
                storageId: objectId,
              })
            : await defaultUpload(uploadUrl, input.ciphertext, {
                headers: uploadHeaders,
                signal: input.signal,
                onProgress: input.onProgress,
                onCheckpoint,
                resume,
                attempt,
                totalBytes: input.ciphertext.length,
                requestId: input.requestId,
                storageId: objectId,
              });

          if (!response.ok) {
            throw new MediaAttachmentError(
              `Media attachment upload failed: ${response.status} ${response.statusText}`,
              MediaAttachmentErrorCode.UploadFailed,
              { status: response.status },
            );
          }

          transferredObjectId = objectId;
        } catch (error) {
          if (input.signal?.aborted || !input.remoteObjectStore.reconcileUpload)
            throw error;
          reconciliationPending = true;
          if (!(await reconcileTransfer())) throw error;
        }
      }

      if (transferredObjectId === undefined) {
        throw new MediaAttachmentError(
          "The upload has no verified transfer result.",
          MediaAttachmentErrorCode.UploadFailed,
        );
      }
      await input.remoteObjectStore.completeUpload?.({
        objectId: transferredObjectId,
      });
      return transferredObjectId;
    } catch (error) {
      if (input.signal?.aborted) {
        throw new MediaAttachmentError(
          "Media attachment operation cancelled",
          MediaAttachmentErrorCode.Cancelled,
          { cause: input.signal.reason },
        );
      }
      lastError = error;
      const shouldClearResume =
        error instanceof MediaAttachmentError &&
        error.code === MediaAttachmentErrorCode.ResumeStateInvalid;
      if (shouldClearResume) {
        resume = undefined;
      }
      if (attempt >= retry.maxRetries || !isRetryableUploadError(error)) {
        break;
      }

      const delay = calculateUploadRetryDelay(attempt, retry);
      emitProgress(input.onProgress, {
        operation: "upload",
        phase: "retry",
        attempt,
        requestId: input.requestId,
        storageId: canonicalObjectId,
        status: getRetryStatus(error),
        retryInMs: delay,
        reason: getRetryReason(error),
      });
      emitCheckpoint(onCheckpoint, {
        operation: "upload",
        phase: "retry",
        attempt,
        requestId: input.requestId,
        storageId: canonicalObjectId,
        bytesTransferred: resume?.offsetBytes ?? 0,
        totalBytes: input.ciphertext.length,
        resumeToken: resume?.resumeToken,
      });
      if (delay > 0) {
        await sleepWithAbort(delay, input.signal, () => assertNotAborted(input.signal));
      }
    }
  }

  if (
    lastError instanceof MediaAttachmentError ||
    lastError instanceof RemoteObjectUploadError
  ) {
    throw lastError;
  }
  throw new MediaAttachmentError(
    "Media attachment upload failed",
    MediaAttachmentErrorCode.UploadFailed,
    { cause: lastError },
  );
}

async function downloadCiphertextWithRetry(input: {
  remoteObjectStore: SignalProtocolRemoteObjectStore;
  transfer?: MediaAttachmentTransfer;
  retry?: MediaAttachmentRetryOptions;
  signal?: AbortSignal;
  onProgress?: MediaAttachmentProgressCallback;
  onCheckpoint?: MediaAttachmentCheckpointCallback;
  resume?: MediaAttachmentResumeState;
  storageId: string;
  attachmentId: string;
  expectedCiphertextSize: number;
  readCapability?: string;
}): Promise<Uint8Array> {
  const retry = resolveUploadRetryOptions(input.retry);
  let lastError: unknown;
  let resume = input.resume;
  const onCheckpoint = trackResumeCheckpoints(
    "download",
    input.onCheckpoint,
    (nextResume) => {
      resume = nextResume;
    },
    () => resume,
  );

  for (let attempt = 0; attempt <= retry.maxRetries; attempt++) {
    try {
      assertNotAborted(input.signal);
      emitProgress(input.onProgress, {
        operation: "download",
        phase: "request-url",
        attempt,
        storageId: input.storageId,
      });
      emitCheckpoint(onCheckpoint, {
        operation: "download",
        phase: "request-url",
        attempt,
        storageId: input.storageId,
        attachmentId: input.attachmentId,
        bytesTransferred: resume?.offsetBytes ?? 0,
        totalBytes: input.expectedCiphertextSize,
        resumeToken: resume?.resumeToken,
      });
      const { downloadUrl, headers } =
        await input.remoteObjectStore.createDownload({
          objectId: input.storageId,
          ...(input.readCapability === undefined
            ? {}
            : { readCapability: input.readCapability }),
        });
      assertNotAborted(input.signal);
      return input.transfer?.download
        ? await input.transfer.download(downloadUrl, {
            headers,
            signal: input.signal,
            onProgress: input.onProgress,
            onCheckpoint,
            resume,
            attempt,
            totalBytes: input.expectedCiphertextSize,
            storageId: input.storageId,
            attachmentId: input.attachmentId,
          })
        : await defaultDownload(downloadUrl, {
            headers,
            signal: input.signal,
            onProgress: input.onProgress,
            onCheckpoint,
            resume,
            attempt,
            totalBytes: input.expectedCiphertextSize,
            storageId: input.storageId,
            attachmentId: input.attachmentId,
          });
    } catch (error) {
      if (input.signal?.aborted) {
        throw new MediaAttachmentError(
          "Media attachment operation cancelled",
          MediaAttachmentErrorCode.Cancelled,
          { cause: input.signal.reason },
        );
      }
      const normalizedError = normalizeDownloadError(error);
      lastError = normalizedError;
      const shouldClearResume =
        normalizedError instanceof MediaAttachmentError &&
        normalizedError.code === MediaAttachmentErrorCode.ResumeStateInvalid;
      if (shouldClearResume) {
        resume = undefined;
      }
      if (
        attempt >= retry.maxRetries ||
        !isRetryableDownloadError(normalizedError)
      ) {
        break;
      }

      const delay = calculateUploadRetryDelay(attempt, retry);
      emitProgress(input.onProgress, {
        operation: "download",
        phase: "retry",
        attempt,
        storageId: input.storageId,
        status: getRetryStatus(normalizedError),
        retryInMs: delay,
        reason: getRetryReason(normalizedError),
      });
      emitCheckpoint(onCheckpoint, {
        operation: "download",
        phase: "retry",
        attempt,
        storageId: input.storageId,
        attachmentId: input.attachmentId,
        bytesTransferred: resume?.offsetBytes ?? 0,
        totalBytes: input.expectedCiphertextSize,
        resumeToken: resume?.resumeToken,
      });
      if (delay > 0) {
        await sleepWithAbort(delay, input.signal, () => assertNotAborted(input.signal));
      }
    }
  }

  if (lastError instanceof MediaAttachmentError) {
    throw lastError;
  }
  throw new MediaAttachmentError(
    "Media attachment download failed",
    MediaAttachmentErrorCode.DownloadFailed,
    { cause: lastError },
  );
}

function decodeAttachmentKey(key: string): Uint8Array {
  try {
    const keyBytes = base64ToBytes(toBase64(key));
    if (keyBytes.length !== 32) {
      throw new Error(`expected 32 bytes, received ${keyBytes.length}`);
    }
    return keyBytes;
  } catch (cause) {
    throw new MediaAttachmentError(
      "Invalid media attachment pointer: key must be a base64-encoded 32-byte key",
      MediaAttachmentErrorCode.InvalidPointer,
      { cause },
    );
  }
}

async function assertDigestMatches(
  ciphertext: Uint8Array,
  expectedDigest: string,
): Promise<void> {
  let expectedDigestBytes: Uint8Array;
  try {
    expectedDigestBytes = base64ToBytes(toBase64(expectedDigest));
  } catch (cause) {
    throw new MediaAttachmentError(
      "Invalid media attachment pointer: digest must be base64-encoded SHA-256",
      MediaAttachmentErrorCode.InvalidPointer,
      { cause },
    );
  }

  const actualDigestBytes = await sha256(ciphertext);
  if (
    expectedDigestBytes.length !== actualDigestBytes.length ||
    !constantTimeEqual(expectedDigestBytes, actualDigestBytes)
  ) {
    throw new MediaAttachmentError(
      "Media attachment digest mismatch",
      MediaAttachmentErrorCode.DigestMismatch,
    );
  }
}

/**
 * Encrypt and upload media bytes within one invocation.
 * For restart recovery, persist prepareMediaAttachmentUploadData before calling uploadPreparedMediaAttachment.
 */
export async function prepareMediaAttachmentUpload(
  data: Uint8Array,
  options: PrepareMediaAttachmentUploadOptions,
): Promise<MediaAttachmentPointer> {
  return uploadPreparedMediaAttachment(
    await prepareMediaAttachmentUploadData(data, options),
    options,
  );
}

/** Prepare exact encrypted bytes without contacting the remote object store. */
export async function prepareMediaAttachmentUploadData(
  data: Uint8Array,
  options: Omit<PrepareMediaAttachmentUploadOptions, "remoteObjectStore"> = {},
): Promise<PreparedMediaAttachmentUpload> {
  assertNotAborted(options.signal);
  const preparedAt = Date.now();
  data = data.slice();
  options = { ...options, waveform: options.waveform?.slice() };
  const contentType = options.contentType ?? "application/octet-stream";
  const clientUuid =
    options.clientUuid ?? (await generateMediaAttachmentClientUuid());
  const requestId =
    options.requestId ?? (await generateMediaAttachmentUploadRequestId());
  assertString(requestId, "requestId");
  assertNotAborted(options.signal);
  validateMediaAttachmentMetadata(
    {
      contentType,
      size: data.length,
      fileName: options.fileName,
      caption: options.caption,
      blurHash: options.blurHash,
      width: options.width,
      height: options.height,
      durationMs: options.durationMs,
      thumbnail: options.thumbnail,
      waveform: options.waveform,
      isViewOnce: options.isViewOnce,
      flags: options.flags,
      clientUuid,
      cdnNumber: options.cdnNumber,
    },
    options.policy,
  );
  emitProgress(options.onProgress, {
    operation: "upload",
    phase: "encrypt",
    bytesTransferred: 0,
    totalBytes: data.length,
  });
  const masterKey = await generateRandomBytes(32);
  const masterKeyBase64 = bytesToBase64(masterKey);

  try {
    assertNotAborted(options.signal);
    const { ciphertext, segmentSize } = await streamingEncrypt(masterKey, data);
    assertNotAborted(options.signal);
    emitProgress(options.onProgress, {
      operation: "upload",
      phase: "encrypt",
      bytesTransferred: data.length,
      totalBytes: data.length,
    });
    const digest = bytesToBase64(await sha256(ciphertext));
    const pointer: PreparedMediaAttachmentUpload["pointer"] = {
      version: 1,
      readCapability: bytesToUrlSafeBase64(await generateRandomBytes(32)),
      key: masterKeyBase64,
      digest,
      segmentSize,
      ciphertextSize: ciphertext.length,
      contentType,
      size: data.length,
      blurHash: options.blurHash,
      thumbnail: options.thumbnail,
      width: options.width,
      height: options.height,
      durationMs: options.durationMs,
      waveform: options.waveform?.slice(),
      fileName: options.fileName,
      caption: options.caption,
      isViewOnce: options.isViewOnce,
      flags: options.flags,
      clientUuid,
      cdnNumber: options.cdnNumber,
    };
    validateMediaAttachmentMetadata(pointer, options.policy);
    return {
      requestId,
      preparedAt,
      ciphertext,
      pointer,
      plaintextDigest: bytesToBase64(await sha256(data)),
    };
  } finally {
    secureZeroBytes(masterKey);
  }
}

/** Upload a saved preparation without generating new encryption material. */
export async function uploadPreparedMediaAttachment(
  prepared: PreparedMediaAttachmentUpload,
  options: PrepareMediaAttachmentUploadOptions,
): Promise<MediaAttachmentPointer> {
  assertNotAborted(options.signal);
  assertString(prepared.requestId, "requestId");
  const preparedAt = prepared.preparedAt;
  if (!Number.isSafeInteger(preparedAt) || preparedAt < 1) {
    throw new MediaAttachmentError(
      "The prepared upload time is invalid. Recover the original preparation.",
      MediaAttachmentErrorCode.UploadIdentityChanged,
    );
  }
  if (
    options.requestId !== undefined &&
    options.requestId !== prepared.requestId
  ) {
    throw new MediaAttachmentError(
      "The prepared upload request ID changed.",
      MediaAttachmentErrorCode.UploadIdentityChanged,
    );
  }
  // Copy before asynchronous work so the caller cannot change the accepted bytes.
  const ciphertext = prepared.ciphertext.slice();
  const metadata = {
    ...prepared.pointer,
    waveform: prepared.pointer.waveform?.slice(),
  };
  const pointer = createMediaAttachmentPointer({
    ...metadata,
    storageId: "prepared-upload",
    uploadTimestamp: Date.now(),
  });
  validateMediaAttachmentMetadata(pointer, options.policy);
  if (ciphertext.length !== pointer.ciphertextSize) {
    throw new MediaAttachmentError(
      "The prepared ciphertext length changed.",
      MediaAttachmentErrorCode.CiphertextSizeMismatch,
    );
  }
  await assertDigestMatches(ciphertext, pointer.digest);
  const storageId = await uploadCiphertextWithRetry({
    remoteObjectStore: options.remoteObjectStore,
    transfer: options.transfer,
    retry: options.retry,
    signal: options.signal,
    onProgress: options.onProgress,
    onCheckpoint: options.onCheckpoint,
    resume: options.resume,
    ciphertext,
    requestId: prepared.requestId,
    preparedAt,
    readCapability: pointer.readCapability,
  });
  const attachment = createMediaAttachmentPointer({
    ...metadata,
    storageId,
    uploadTimestamp: Date.now(),
  });
  emitProgress(options.onProgress, {
    operation: "upload",
    phase: "complete",
    storageId,
    bytesTransferred: ciphertext.length,
    totalBytes: ciphertext.length,
  });
  return attachment;
}

/**
 * Download, verify, and decrypt a Signal Protocol media attachment pointer.
 *
 * This is the safe receive-side counterpart to attachment upload. It validates
 * pointer metadata, downloads opaque ciphertext from the object store, and
 * verifies length and SHA-256 digest before decryption. It then decrypts with
 * the package's streaming AEAD format.
 */
export async function resolveMediaAttachment(
  attachment: CreateMediaAttachmentPointerInput,
  options: ResolveMediaAttachmentOptions,
): Promise<ResolvedMediaAttachment> {
  const pointer = validateMediaAttachmentPolicy(attachment, options.policy);
  const ciphertext = await downloadCiphertextWithRetry({
    remoteObjectStore: options.remoteObjectStore,
    transfer: options.transfer,
    retry: options.retry,
    signal: options.signal,
    onProgress: options.onProgress,
    onCheckpoint: options.onCheckpoint,
    resume: options.resume,
    storageId: pointer.storageId,
    attachmentId: createMediaAttachmentId(pointer),
    expectedCiphertextSize: pointer.ciphertextSize,
    readCapability: pointer.readCapability,
  });
  assertNotAborted(options.signal);

  if (ciphertext.length !== pointer.ciphertextSize) {
    throw new MediaAttachmentError(
      `Media attachment ciphertext size mismatch: expected ${pointer.ciphertextSize}, received ${ciphertext.length}`,
      MediaAttachmentErrorCode.CiphertextSizeMismatch,
    );
  }

  emitProgress(options.onProgress, {
    operation: "download",
    phase: "verify",
    storageId: pointer.storageId,
    bytesTransferred: ciphertext.length,
    totalBytes: pointer.ciphertextSize,
  });
  await assertDigestMatches(ciphertext, pointer.digest);
  assertNotAborted(options.signal);

  const keyBytes = decodeAttachmentKey(pointer.key);
  try {
    emitProgress(options.onProgress, {
      operation: "download",
      phase: "decrypt",
      storageId: pointer.storageId,
      bytesTransferred: 0,
      totalBytes: pointer.size,
    });
    const data = await streamingDecrypt(
      keyBytes,
      ciphertext,
      new Uint8Array(0),
      {
        segmentSize: pointer.segmentSize,
      },
    );
    assertNotAborted(options.signal);

    if (data.length !== pointer.size) {
      throw new MediaAttachmentError(
        `Media attachment plaintext size mismatch: expected ${pointer.size}, received ${data.length}`,
        MediaAttachmentErrorCode.PlaintextSizeMismatch,
      );
    }

    emitProgress(options.onProgress, {
      operation: "download",
      phase: "decrypt",
      storageId: pointer.storageId,
      bytesTransferred: data.length,
      totalBytes: pointer.size,
    });
    emitProgress(options.onProgress, {
      operation: "download",
      phase: "complete",
      storageId: pointer.storageId,
      bytesTransferred: data.length,
      totalBytes: pointer.size,
    });

    return {
      data,
      attachment: pointer,
      contentType: pointer.contentType,
      size: pointer.size,
      fileName: pointer.fileName,
      caption: pointer.caption,
      width: pointer.width,
      height: pointer.height,
      blurHash: pointer.blurHash,
      thumbnail: pointer.thumbnail,
      durationMs: pointer.durationMs,
      waveform: pointer.waveform,
      isViewOnce: pointer.isViewOnce,
      flags: pointer.flags,
      storageId: pointer.storageId,
      digest: pointer.digest,
      ciphertextSize: pointer.ciphertextSize,
    };
  } catch (error) {
    if (error instanceof MediaAttachmentError) {
      throw error;
    }
    throw new MediaAttachmentError(
      "Media attachment decryption failed",
      MediaAttachmentErrorCode.DecryptionFailed,
      { cause: error },
    );
  } finally {
    secureZeroBytes(keyBytes);
  }
}

export async function deleteMediaAttachment(
  attachment: CreateMediaAttachmentPointerInput,
  options: DeleteMediaAttachmentOptions,
): Promise<DeleteMediaAttachmentResult> {
  const pointer = createMediaAttachmentPointer(attachment);
  assertNotAborted(options.signal);
  if (!options.remoteObjectStore.deleteObject) {
    throw new MediaAttachmentError(
      "Media attachment remote delete is unavailable for the configured object store",
      MediaAttachmentErrorCode.DeleteUnavailable,
    );
  }

  try {
    emitProgress(options.onProgress, {
      operation: "delete",
      phase: "delete",
      storageId: pointer.storageId,
    });
    await options.remoteObjectStore.deleteObject({
      objectId: pointer.storageId,
    });
    assertNotAborted(options.signal);
    emitProgress(options.onProgress, {
      operation: "delete",
      phase: "complete",
      storageId: pointer.storageId,
    });
    return {
      storageId: pointer.storageId,
      deletedRemoteObject: true,
    };
  } catch (cause) {
    if (options.signal?.aborted) {
      throw new MediaAttachmentError(
        "Media attachment operation cancelled",
        MediaAttachmentErrorCode.Cancelled,
        { cause: options.signal.reason },
      );
    }
    throw new MediaAttachmentError(
      "Media attachment remote delete failed",
      MediaAttachmentErrorCode.DeleteFailed,
      { cause },
    );
  }
}

export const downloadMediaAttachment = resolveMediaAttachment;
