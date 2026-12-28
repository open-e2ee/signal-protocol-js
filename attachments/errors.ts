/**
 * Attachment error codes and error class.
 */

export const MediaAttachmentErrorCode = {
  UploadFailed: "upload-failed",
  UploadIdentityChanged: "upload-identity-changed",
  DownloadFailed: "download-failed",
  Cancelled: "cancelled",
  DeleteUnavailable: "delete-unavailable",
  DeleteFailed: "delete-failed",
  BlobNotFound: "blob-not-found",
  ResumeStateInvalid: "resume-state-invalid",
  JobHandlerMissing: "job-handler-missing",
  PolicyViolation: "policy-violation",
  InvalidPointer: "invalid-pointer",
  CiphertextSizeMismatch: "ciphertext-size-mismatch",
  DigestMismatch: "digest-mismatch",
  DecryptionFailed: "decryption-failed",
  PlaintextSizeMismatch: "plaintext-size-mismatch",
} as const;

export type MediaAttachmentErrorCode =
  (typeof MediaAttachmentErrorCode)[keyof typeof MediaAttachmentErrorCode];

export class MediaAttachmentError extends Error {
  readonly code: MediaAttachmentErrorCode;
  readonly status?: number;

  constructor(
    message: string,
    code: MediaAttachmentErrorCode,
    options?: { cause?: unknown; status?: number },
  ) {
    super(message);
    this.name = "MediaAttachmentError";
    this.code = code;
    this.status = options?.status;
    if (options && "cause" in options) {
      this.cause = options.cause;
    }
  }
}
