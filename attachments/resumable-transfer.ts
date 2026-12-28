/**
 * Resumable attachment transfers: TUS uploads and HTTP Byte-Range downloads.
 */

import { concatBytes } from "../internal/crypto";
import { resolveUrl } from "../internal/platform";
import { MediaAttachmentError, MediaAttachmentErrorCode } from "./errors";
import {
  assertCiphertextSizeEqualsExpected,
  assertCiphertextSizeWithinExpected,
  assertNotAborted,
  emitCheckpoint,
  emitProgress,
  getFetchImplementation,
  getHeader,
  throwInvalidResumeState,
} from "./transfer";
import type {
  ByteRangeMediaAttachmentPartialStore,
  ByteRangeMediaAttachmentTransferOptions,
  MediaAttachmentResumeState,
  MediaAttachmentTransfer,
  MediaAttachmentTransferOptions,
  MediaAttachmentUploadResponse,
  TusMediaAttachmentTransferOptions,
} from "./types";

function parseTusOffset(value: string | null, context: string): number {
  if (value === null) {
    throwInvalidResumeState(
      `TUS media upload ${context} did not return Upload-Offset`,
    );
  }

  const normalized = value.trim();
  if (!/^\d+$/.test(normalized)) {
    throwInvalidResumeState(
      `TUS media upload ${context} returned malformed Upload-Offset`,
    );
  }

  const offset = Number(normalized);
  if (!Number.isSafeInteger(offset)) {
    throwInvalidResumeState(
      `TUS media upload ${context} returned unsafe Upload-Offset`,
    );
  }

  return offset;
}

function parseTusCreationOffset(
  value: string | null,
  totalBytes: number,
): number {
  if (value === null) return 0;
  return assertTusOffsetWithinUpload(
    parseTusOffset(value, "creation response"),
    totalBytes,
  );
}

function assertTusOffsetWithinUpload(
  offset: number,
  totalBytes: number,
): number {
  if (offset > totalBytes) {
    throwInvalidResumeState(
      `TUS media upload returned Upload-Offset ${offset} beyond ${totalBytes} byte upload`,
    );
  }
  return offset;
}

function assertTusPatchAdvancedToExpectedOffset(
  offset: number,
  expectedOffset: number,
): number {
  if (offset !== expectedOffset) {
    throwInvalidResumeState(
      `TUS media upload resume offset is invalid: expected ${expectedOffset}, received ${offset}`,
    );
  }
  return offset;
}

function assertTusUploadResumeState(
  resume: MediaAttachmentResumeState | undefined,
): void {
  if (!resume) return;
  if (resume.operation !== "upload") {
    throwInvalidResumeState(
      "TUS media upload received non-upload resume state",
    );
  }
  if (
    resume.offsetBytes !== undefined &&
    (!Number.isSafeInteger(resume.offsetBytes) || resume.offsetBytes < 0)
  ) {
    throwInvalidResumeState("TUS media upload resume offset is invalid");
  }
}

function resolveTusChunkSizeBytes(
  chunkSizeBytes: number | undefined,
  payloadBytes: number,
): number {
  const resolved = chunkSizeBytes ?? payloadBytes;
  if (!Number.isSafeInteger(resolved) || resolved <= 0) {
    throw new MediaAttachmentError(
      "TUS media upload chunk size must be a positive safe integer",
      MediaAttachmentErrorCode.UploadFailed,
    );
  }
  return resolved;
}

function resolveTusLocation(
  location: string | null,
  creationUrl: string,
): string {
  if (!location) {
    throw new MediaAttachmentError(
      "TUS media upload did not return a resume location",
      MediaAttachmentErrorCode.UploadFailed,
    );
  }
  return resolveUrl(location, creationUrl);
}

function isInvalidTusResumeResponse(response: Response): boolean {
  return (
    response.status === 400 ||
    response.status === 404 ||
    response.status === 409 ||
    response.status === 410
  );
}


function sliceBytes(
  data: Uint8Array,
  start: number,
  end?: number,
): ArrayBuffer {
  const view = data.subarray(start, end);
  return view.buffer.slice(
    view.byteOffset,
    view.byteOffset + view.byteLength,
  ) as ArrayBuffer;
}

function emitUploadTransferProgress(
  options: MediaAttachmentTransferOptions,
  bytesTransferred: number,
  totalBytes: number,
  resumeToken?: string,
): void {
  emitProgress(options.onProgress, {
    operation: "upload",
    phase: "transfer",
    attempt: options.attempt,
    requestId: options.requestId,
    storageId: options.storageId,
    bytesTransferred,
    totalBytes,
  });
  emitCheckpoint(options.onCheckpoint, {
    operation: "upload",
    phase: bytesTransferred >= totalBytes ? "complete" : "transfer",
    attempt: options.attempt,
    requestId: options.requestId,
    storageId: options.storageId,
    attachmentId: options.attachmentId,
    bytesTransferred,
    totalBytes,
    resumeToken,
  });
}

export function createTusMediaAttachmentTransfer(
  tusOptions: TusMediaAttachmentTransferOptions = {},
): MediaAttachmentTransfer {
  return {
    async upload(
      creationUrl: string,
      data: Uint8Array,
      options: MediaAttachmentTransferOptions = {},
    ): Promise<MediaAttachmentUploadResponse> {
      assertNotAborted(options.signal);
      const fetchImpl = getFetchImplementation(tusOptions.fetch);
      const tusVersion = tusOptions.tusVersion ?? "1.0.0";
      const totalBytes = options.totalBytes ?? data.length;
      if (totalBytes !== data.length) {
        throw new MediaAttachmentError(
          `TUS media upload length mismatch: totalBytes ${totalBytes} does not match payload length ${data.length}`,
          MediaAttachmentErrorCode.UploadFailed,
        );
      }
      assertTusUploadResumeState(options.resume);
      const chunkSizeBytes = resolveTusChunkSizeBytes(
        tusOptions.chunkSizeBytes,
        data.length,
      );
      let resumeUrl = options.resume?.resumeToken;
      let offset = options.resume?.offsetBytes ?? 0;

      if (resumeUrl) {
        const head = await fetchImpl(resumeUrl, {
          method: "HEAD",
          signal: options.signal,
          headers: {
            ...options.headers,
            "Tus-Resumable": tusVersion,
          },
        });
        assertNotAborted(options.signal);
        if (!head.ok) {
          if (isInvalidTusResumeResponse(head)) {
            throwInvalidResumeState(
              "TUS media upload resume location is invalid",
              head.status,
            );
          }
          return {
            ok: false,
            status: head.status,
            statusText: head.statusText,
          };
        }
        offset = assertTusOffsetWithinUpload(
          parseTusOffset(getHeader(head, "Upload-Offset"), "resume response"),
          totalBytes,
        );
      } else {
        const create = await fetchImpl(creationUrl, {
          method: "POST",
          signal: options.signal,
          headers: {
            ...options.headers,
            "Tus-Resumable": tusVersion,
            "Upload-Length": String(totalBytes),
          },
        });
        assertNotAborted(options.signal);
        if (create.status !== 201) {
          return {
            ok: false,
            status: create.status,
            statusText: create.statusText,
          };
        }
        resumeUrl = resolveTusLocation(
          getHeader(create, "Location"),
          creationUrl,
        );
        offset = parseTusCreationOffset(
          getHeader(create, "Upload-Offset"),
          totalBytes,
        );
      }

      emitUploadTransferProgress(options, offset, totalBytes, resumeUrl);

      while (offset < data.length) {
        assertNotAborted(options.signal);
        const nextOffset = Math.min(offset + chunkSizeBytes, data.length);
        const patch = await fetchImpl(resumeUrl, {
          method: "PATCH",
          body: sliceBytes(data, offset, nextOffset),
          signal: options.signal,
          headers: {
            ...options.headers,
            "Tus-Resumable": tusVersion,
            "Upload-Offset": String(offset),
            "Content-Type": "application/offset+octet-stream",
          },
        });
        assertNotAborted(options.signal);
        if (!patch.ok) {
          if (isInvalidTusResumeResponse(patch)) {
            throwInvalidResumeState(
              "TUS media upload resume offset is invalid",
              patch.status,
            );
          }
          return {
            ok: false,
            status: patch.status,
            statusText: patch.statusText,
          };
        }
        offset = assertTusPatchAdvancedToExpectedOffset(
          assertTusOffsetWithinUpload(
            parseTusOffset(getHeader(patch, "Upload-Offset"), "PATCH response"),
            totalBytes,
          ),
          nextOffset,
        );
        emitUploadTransferProgress(options, offset, totalBytes, resumeUrl);
      }

      return { ok: true, status: 204, statusText: "No Content" };
    },
  };
}

interface ParsedContentRange {
  start: number;
  end: number;
  totalBytes?: number;
}

function parseContentLength(response: Response): number | undefined {
  const contentLength = getHeader(response, "content-length");
  if (!contentLength || !/^\d+$/.test(contentLength)) return undefined;
  return Number(contentLength);
}


function parseContentRange(value: string | null): ParsedContentRange | null {
  if (!value) return null;
  const match = /^bytes\s+(\d+)-(\d+)\/(\d+|\*)$/i.exec(value.trim());
  if (!match) return null;

  const start = Number(match[1]);
  const end = Number(match[2]);
  const totalBytes = match[3] === "*" ? undefined : Number(match[3]);
  if (
    !Number.isSafeInteger(start) ||
    !Number.isSafeInteger(end) ||
    start < 0 ||
    end < start
  ) {
    return null;
  }
  if (
    totalBytes !== undefined &&
    (!Number.isSafeInteger(totalBytes) || totalBytes <= end)
  ) {
    return null;
  }
  return { start, end, totalBytes };
}

function contentRangeLength(range: ParsedContentRange): number {
  return range.end - range.start + 1;
}

function assertContentRangeTotalMatchesExpected(
  range: ParsedContentRange,
  expectedBytes: number | undefined,
): void {
  assertCiphertextSizeEqualsExpected(expectedBytes, range.totalBytes);
}

function assertContentRangeBodyLength(
  range: ParsedContentRange,
  bytes: Uint8Array,
): void {
  const expectedLength = contentRangeLength(range);
  if (bytes.length === expectedLength) {
    return;
  }

  throw new MediaAttachmentError(
    `Media attachment range body length mismatch: expected ${expectedLength} bytes, received ${bytes.length}`,
    MediaAttachmentErrorCode.DownloadFailed,
    { status: 206 },
  );
}

async function readResponseBodyBytes(
  response: Response,
  signal: AbortSignal | undefined,
) {
  if (response.body?.getReader) {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    while (true) {
      assertNotAborted(signal);
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
    }
    return concatBytes(...chunks);
  }

  const data = new Uint8Array(await response.arrayBuffer());
  assertNotAborted(signal);
  return data;
}

function resolveByteRangeResumeToken(
  url: string,
  options: MediaAttachmentTransferOptions,
  rangeOptions: ByteRangeMediaAttachmentTransferOptions,
): string {
  if (options.resume?.resumeToken) return options.resume.resumeToken;
  if (typeof rangeOptions.resumeToken === "function") {
    return rangeOptions.resumeToken(url, options);
  }
  if (typeof rangeOptions.resumeToken === "string")
    return rangeOptions.resumeToken;
  return options.attachmentId ?? options.storageId ?? url;
}

function createDownloadResumeState(
  options: MediaAttachmentTransferOptions,
  offsetBytes: number,
  resumeToken: string,
): MediaAttachmentResumeState {
  return {
    operation: "download",
    offsetBytes,
    resumeToken,
    updatedAt: Date.now(),
    expiresAt: options.resume?.expiresAt,
  };
}

function emitDownloadTransferProgress(
  options: MediaAttachmentTransferOptions,
  bytesTransferred: number,
  totalBytes: number | undefined,
  resumeToken: string | undefined,
  complete = false,
): void {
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
    phase: complete ? "complete" : "transfer",
    attempt: options.attempt,
    storageId: options.storageId,
    attachmentId: options.attachmentId,
    bytesTransferred,
    totalBytes,
    resumeToken,
  });
}

function handleDownloadHttpFailure(response: Response): never {
  if (response.status === 404) {
    throw new MediaAttachmentError(
      "Media attachment blob not found",
      MediaAttachmentErrorCode.BlobNotFound,
      { status: response.status },
    );
  }
  if (response.status === 416) {
    throwInvalidResumeState(
      "Byte-range media download resume offset is invalid",
      response.status,
    );
  }
  throw new MediaAttachmentError(
    `Media attachment download failed: ${response.status} ${response.statusText}`,
    MediaAttachmentErrorCode.DownloadFailed,
    { status: response.status },
  );
}

async function loadByteRangePrefix(
  resume: MediaAttachmentResumeState | undefined,
  partialStore: ByteRangeMediaAttachmentPartialStore | undefined,
): Promise<Uint8Array> {
  if (!resume || (resume.offsetBytes ?? 0) === 0) {
    return new Uint8Array();
  }
  if (resume.operation !== "download") {
    throwInvalidResumeState(
      "Byte-range media download received non-download resume state",
    );
  }
  if (!partialStore) {
    throwInvalidResumeState(
      "Byte-range media download resume requires a partial-byte store",
    );
  }

  const prefix = await partialStore.load(resume);
  if (!prefix || prefix.length !== resume.offsetBytes) {
    await clearByteRangePrefixes(partialStore, [resume]);
    throwInvalidResumeState(
      "Byte-range media download partial state is missing or truncated",
    );
  }
  return prefix;
}

async function persistByteRangePrefix(
  partialStore: ByteRangeMediaAttachmentPartialStore | undefined,
  options: MediaAttachmentTransferOptions,
  bytes: Uint8Array,
  resumeToken: string,
): Promise<MediaAttachmentResumeState | undefined> {
  if (!partialStore) return undefined;
  const resume = createDownloadResumeState(options, bytes.length, resumeToken);
  await partialStore.save(resume, bytes);
  return resume;
}

function dedupeByteRangeResumeStates(
  resumes: ReadonlyArray<MediaAttachmentResumeState | undefined>,
): MediaAttachmentResumeState[] {
  const seen = new Set<string>();
  const deduped: MediaAttachmentResumeState[] = [];

  for (const resume of resumes) {
    if (!resume) continue;
    const key = `${resume.operation}:${resume.resumeToken ?? ""}:${resume.offsetBytes ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(resume);
  }

  return deduped;
}

async function clearByteRangePrefixes(
  partialStore: ByteRangeMediaAttachmentPartialStore | undefined,
  resumes: ReadonlyArray<MediaAttachmentResumeState | undefined>,
): Promise<void> {
  if (!partialStore?.clear) return;

  for (const resume of dedupeByteRangeResumeStates(resumes)) {
    try {
      await partialStore.clear(resume);
    } catch {
      // Cleanup failures must not mask transfer integrity decisions. App-level
      // orphan cleanup can remove stale encrypted partials on a later pass.
    }
  }
}

async function clearCurrentByteRangePrefix(
  partialStore: ByteRangeMediaAttachmentPartialStore | undefined,
  options: MediaAttachmentTransferOptions,
  offsetBytes: number,
  resumeToken: string,
): Promise<void> {
  if (offsetBytes === 0 && !options.resume?.resumeToken) {
    return;
  }

  await clearByteRangePrefixes(partialStore, [
    createDownloadResumeState(options, offsetBytes, resumeToken),
  ]);
}

export function createByteRangeMediaAttachmentTransfer(
  rangeOptions: ByteRangeMediaAttachmentTransferOptions = {},
): MediaAttachmentTransfer {
  return {
    async download(
      url: string,
      options: MediaAttachmentTransferOptions = {},
    ): Promise<Uint8Array> {
      assertNotAborted(options.signal);
      const fetchImpl = getFetchImplementation(rangeOptions.fetch, "download");
      const resumeToken = resolveByteRangeResumeToken(
        url,
        options,
        rangeOptions,
      );
      let bytes = await loadByteRangePrefix(
        options.resume,
        rangeOptions.partialStore,
      );
      let offset = bytes.length;
      let totalBytes = options.totalBytes;
      const persistedPrefixes: MediaAttachmentResumeState[] = [];

      emitDownloadTransferProgress(options, offset, totalBytes, resumeToken);

      if (totalBytes !== undefined && offset >= totalBytes) {
        emitDownloadTransferProgress(
          options,
          offset,
          totalBytes,
          resumeToken,
          true,
        );
        await clearByteRangePrefixes(rangeOptions.partialStore, [
          options.resume,
        ]);
        return bytes;
      }

      while (totalBytes === undefined || offset < totalBytes) {
        assertNotAborted(options.signal);
        const requestedRangeEnd =
          rangeOptions.chunkSizeBytes !== undefined
            ? offset + Math.max(1, rangeOptions.chunkSizeBytes) - 1
            : undefined;
        const rangeEnd =
          totalBytes !== undefined
            ? Math.min(requestedRangeEnd ?? totalBytes - 1, totalBytes - 1)
            : requestedRangeEnd;
        const shouldRequestRange =
          offset > 0 || rangeOptions.chunkSizeBytes !== undefined;
        const response = await fetchImpl(url, {
          method: "GET",
          signal: options.signal,
          redirect: "manual",
          credentials: "omit",
          headers: {
            ...options.headers,
            ...(shouldRequestRange
              ? {
                  Range: `bytes=${offset}-${rangeEnd !== undefined ? rangeEnd : ""}`,
                }
              : {}),
          },
        });
        assertNotAborted(options.signal);

        if (!response.ok) {
          if (response.status === 416) {
            await clearCurrentByteRangePrefix(
              rangeOptions.partialStore,
              options,
              offset,
              resumeToken,
            );
          }
          handleDownloadHttpFailure(response);
        }

        let rangedResponse = false;
        let responseContentRange: ParsedContentRange | null = null;
        if (shouldRequestRange) {
          if (response.status === 206) {
            rangedResponse = true;
            responseContentRange = parseContentRange(
              getHeader(response, "content-range"),
            );
            if (
              !responseContentRange ||
              responseContentRange.start !== offset ||
              (rangeEnd !== undefined && responseContentRange.end > rangeEnd)
            ) {
              await clearCurrentByteRangePrefix(
                rangeOptions.partialStore,
                options,
                offset,
                resumeToken,
              );
              throwInvalidResumeState(
                "Byte-range media download returned an unexpected range",
              );
            }
            try {
              assertContentRangeTotalMatchesExpected(
                responseContentRange,
                totalBytes,
              );
            } catch (error) {
              await clearCurrentByteRangePrefix(
                rangeOptions.partialStore,
                options,
                offset,
                resumeToken,
              );
              throw error;
            }
            totalBytes = totalBytes ?? responseContentRange.totalBytes;
          } else if (response.status === 200 && offset > 0) {
            await clearCurrentByteRangePrefix(
              rangeOptions.partialStore,
              options,
              offset,
              resumeToken,
            );
            throwInvalidResumeState(
              "Byte-range media download server ignored resume offset",
            );
          } else if (response.status !== 200) {
            handleDownloadHttpFailure(response);
          }
        }

        totalBytes = totalBytes ?? parseContentLength(response);
        const chunk = await readResponseBodyBytes(response, options.signal);
        if (responseContentRange) {
          try {
            assertContentRangeBodyLength(responseContentRange, chunk);
          } catch (error) {
            await clearCurrentByteRangePrefix(
              rangeOptions.partialStore,
              options,
              offset,
              resumeToken,
            );
            throw error;
          }
        }
        assertCiphertextSizeWithinExpected(totalBytes, offset + chunk.length);
        if (
          chunk.length === 0 &&
          (totalBytes === undefined || offset < totalBytes)
        ) {
          throw new MediaAttachmentError(
            "Media attachment download returned an empty partial response",
            MediaAttachmentErrorCode.DownloadFailed,
            { status: response.status },
          );
        }

        bytes =
          offset === 0 && !rangedResponse ? chunk : concatBytes(bytes, chunk);
        offset = bytes.length;
        const persistedPrefix = await persistByteRangePrefix(
          rangeOptions.partialStore,
          options,
          bytes,
          resumeToken,
        );
        if (persistedPrefix) {
          persistedPrefixes.push(persistedPrefix);
        }
        emitDownloadTransferProgress(
          options,
          offset,
          totalBytes,
          resumeToken,
          totalBytes !== undefined && offset >= totalBytes,
        );

        if (!rangedResponse || rangeOptions.chunkSizeBytes === undefined) {
          break;
        }
      }

      if (totalBytes !== undefined && bytes.length !== totalBytes) {
        await clearByteRangePrefixes(rangeOptions.partialStore, [
          options.resume,
          ...persistedPrefixes,
        ]);
        throw new MediaAttachmentError(
          `Media attachment download size mismatch: expected ${totalBytes} bytes, received ${bytes.length}`,
          MediaAttachmentErrorCode.DownloadFailed,
        );
      }

      await clearByteRangePrefixes(rangeOptions.partialStore, [
        options.resume,
        ...persistedPrefixes,
      ]);
      return bytes;
    },
  };
}
