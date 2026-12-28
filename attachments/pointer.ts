/**
 * Attachment policy validation, pointer builders, and message codecs.
 */

import {
  base64ToBytes,
  bytesToUrlSafeBase64,
  generateRandomBytes,
  urlSafeToBase64,
} from "../internal/crypto";
import { toBase64 } from "../types/utils";
import { MediaAttachmentError, MediaAttachmentErrorCode } from "./errors";
import {
  MEDIA_ATTACHMENT_POLICY_DEFAULTS,
  MediaAttachmentMessageType,
  isMediaAttachmentFlagSet,
  type CreateMediaAttachmentPointerInput,
  type MediaAttachmentMessage,
  type MediaAttachmentPointer,
  type MediaAttachmentPolicy,
} from "./types";

const MEDIA_ATTACHMENT_KEY_BYTES = 32;
const MEDIA_ATTACHMENT_DIGEST_BYTES = 32;
const UUID_PATTERN =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

function hexByte(value: number): string {
  return value.toString(16).padStart(2, "0");
}

export async function generateMediaAttachmentClientUuid(): Promise<string> {
  const bytes = await generateRandomBytes(16);
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;

  const hex = Array.from(bytes, hexByte).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(
    16,
    20,
  )}-${hex.slice(20)}`;
}

/** @internal */
export async function generateMediaAttachmentUploadRequestId(): Promise<string> {
  const bytes = await generateRandomBytes(18);
  return `media-upload/${bytesToUrlSafeBase64(bytes)}`;
}

export function assertString(value: unknown, field: string): asserts value is string {
  if (typeof value !== "string" || value.length === 0) {
    throw new TypeError(
      `Invalid media attachment pointer: ${field} must be a non-empty string`,
    );
  }
}

function assertBase64ByteLength(
  value: string,
  field: string,
  expectedBytes: number,
): void {
  try {
    const bytes = base64ToBytes(toBase64(value));
    if (bytes.length !== expectedBytes) {
      throw new Error(
        `expected ${expectedBytes} bytes, received ${bytes.length}`,
      );
    }
  } catch (cause) {
    throw new TypeError(
      `Invalid media attachment pointer: ${field} must be a base64-encoded ${expectedBytes}-byte value`,
      { cause },
    );
  }
}

function assertBase64String(value: string, field: string): void {
  try {
    base64ToBytes(toBase64(value));
  } catch (cause) {
    throw new TypeError(
      `Invalid media attachment pointer: ${field} must be a base64-encoded value`,
      { cause },
    );
  }
}

export function assertInteger(
  value: unknown,
  field: string,
  options?: { allowZero?: boolean },
): void {
  const min = options?.allowZero ? 0 : 1;
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < min
  ) {
    throw new TypeError(
      `Invalid media attachment pointer: ${field} must be an integer >= ${min}`,
    );
  }
}

function resolvePolicy(
  policy: MediaAttachmentPolicy | undefined,
): Required<MediaAttachmentPolicy> {
  return {
    ...MEDIA_ATTACHMENT_POLICY_DEFAULTS,
    allowedContentTypes: policy?.allowedContentTypes ?? [],
    ...policy,
  };
}

function assertPolicy(condition: boolean, message: string): void {
  if (!condition) {
    throw new MediaAttachmentError(
      message,
      MediaAttachmentErrorCode.PolicyViolation,
    );
  }
}

function assertMetadataString(
  value: unknown,
  field: string,
): asserts value is string {
  assertPolicy(
    typeof value === "string" && value.length > 0,
    `Media attachment ${field} must be a non-empty string`,
  );
}

function assertOptionalMetadataString(value: unknown, field: string): void {
  if (value === undefined) return;
  assertMetadataString(value, field);
}

function assertOptionalMetadataInteger(
  value: unknown,
  field: string,
  options?: { allowZero?: boolean },
): void {
  if (value === undefined) return;
  const min = options?.allowZero ? 0 : 1;
  assertPolicy(
    typeof value === "number" && Number.isSafeInteger(value) && value >= min,
    `Media attachment ${field} must be an integer >= ${min}`,
  );
}

function assertOptionalMetadataBoolean(value: unknown, field: string): void {
  if (value === undefined) return;
  assertPolicy(
    typeof value === "boolean",
    `Media attachment ${field} must be a boolean`,
  );
}

function assertOptionalMetadataWaveform(
  value: unknown,
): asserts value is number[] | undefined {
  if (value === undefined) return;
  assertPolicy(
    Array.isArray(value) &&
      value.every(
        (sample) =>
          typeof sample === "number" &&
          Number.isSafeInteger(sample) &&
          sample >= 0 &&
          sample <= 255,
      ),
    "Media attachment waveform must contain integer samples from 0 to 255",
  );
}

function isContentTypeAllowed(
  contentType: string,
  allowedContentTypes: readonly string[],
): boolean {
  if (allowedContentTypes.length === 0) return true;
  return allowedContentTypes.some((allowed) => {
    if (allowed.endsWith("/*")) {
      return contentType.startsWith(`${allowed.slice(0, -2)}/`);
    }
    return contentType === allowed;
  });
}

export function validateMediaAttachmentMetadata(
  input: {
    contentType: string;
    size?: number;
    ciphertextSize?: number;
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
  },
  policy: MediaAttachmentPolicy | undefined,
): void {
  const resolvedPolicy = resolvePolicy(policy);

  assertMetadataString(input.contentType, "contentType");
  assertOptionalMetadataString(input.fileName, "fileName");
  assertOptionalMetadataString(input.caption, "caption");
  assertOptionalMetadataString(input.blurHash, "blurHash");
  assertOptionalMetadataString(input.thumbnail, "thumbnail");
  assertOptionalMetadataString(input.clientUuid, "clientUuid");
  assertOptionalMetadataInteger(input.size, "size", { allowZero: true });
  assertOptionalMetadataInteger(input.ciphertextSize, "ciphertextSize");
  assertOptionalMetadataInteger(input.width, "width");
  assertOptionalMetadataInteger(input.height, "height");
  assertOptionalMetadataInteger(input.durationMs, "durationMs", {
    allowZero: true,
  });
  assertOptionalMetadataInteger(input.flags, "flags", { allowZero: true });
  assertOptionalMetadataInteger(input.cdnNumber, "cdnNumber");
  assertOptionalMetadataBoolean(input.isViewOnce, "isViewOnce");
  assertOptionalMetadataWaveform(input.waveform);
  assertPolicy(
    input.clientUuid === undefined || UUID_PATTERN.test(input.clientUuid),
    "Media attachment clientUuid must be a UUID string",
  );
  assertPolicy(
    input.flags === undefined || isMediaAttachmentFlagSet(input.flags),
    "Media attachment flags contains unknown media flag bits",
  );

  assertPolicy(
    input.size === undefined ||
      input.size <= resolvedPolicy.maxPlaintextSizeBytes,
    `Media attachment plaintext size ${input.size} exceeds limit ${resolvedPolicy.maxPlaintextSizeBytes}`,
  );
  assertPolicy(
    input.ciphertextSize === undefined ||
      input.ciphertextSize <= resolvedPolicy.maxCiphertextSizeBytes,
    `Media attachment ciphertext size ${input.ciphertextSize} exceeds limit ${resolvedPolicy.maxCiphertextSizeBytes}`,
  );
  assertPolicy(
    isContentTypeAllowed(input.contentType, resolvedPolicy.allowedContentTypes),
    `Media attachment content type ${input.contentType} is not allowed`,
  );
  assertPolicy(
    input.fileName === undefined ||
      input.fileName.length <= resolvedPolicy.maxFileNameLength,
    `Media attachment file name exceeds limit ${resolvedPolicy.maxFileNameLength}`,
  );
  assertPolicy(
    input.caption === undefined ||
      input.caption.length <= resolvedPolicy.maxCaptionLength,
    `Media attachment caption exceeds limit ${resolvedPolicy.maxCaptionLength}`,
  );
  assertPolicy(
    input.width === undefined || input.width <= resolvedPolicy.maxWidth,
    `Media attachment width ${input.width} exceeds limit ${resolvedPolicy.maxWidth}`,
  );
  assertPolicy(
    input.height === undefined || input.height <= resolvedPolicy.maxHeight,
    `Media attachment height ${input.height} exceeds limit ${resolvedPolicy.maxHeight}`,
  );
  assertPolicy(
    input.durationMs === undefined ||
      input.durationMs <= resolvedPolicy.maxDurationMs,
    `Media attachment duration ${input.durationMs} exceeds limit ${resolvedPolicy.maxDurationMs}`,
  );
  assertPolicy(
    input.thumbnail === undefined ||
      getBase64ByteLength(input.thumbnail, "thumbnail") <=
        resolvedPolicy.maxThumbnailBytes,
    `Media attachment thumbnail exceeds limit ${resolvedPolicy.maxThumbnailBytes}`,
  );
  assertPolicy(
    input.waveform === undefined ||
      input.waveform.length <= resolvedPolicy.maxWaveformSamples,
    `Media attachment waveform exceeds limit ${resolvedPolicy.maxWaveformSamples}`,
  );
}

export function validateMediaAttachmentPolicy(
  attachment: CreateMediaAttachmentPointerInput,
  policy?: MediaAttachmentPolicy,
): MediaAttachmentPointer {
  const pointer = createMediaAttachmentPointer(attachment);
  validateMediaAttachmentMetadata(pointer, policy);
  return pointer;
}

function copyOptionalString(
  target: Partial<MediaAttachmentPointer>,
  source: CreateMediaAttachmentPointerInput,
  field: "clientUuid" | "blurHash" | "thumbnail" | "fileName" | "caption",
): void {
  const value = source[field];
  if (value === undefined) return;
  assertString(value, field);
  target[field] = value;
}

function copyOptionalClientUuid(
  target: Partial<MediaAttachmentPointer>,
  source: CreateMediaAttachmentPointerInput,
): void {
  const value = source.clientUuid;
  if (value === undefined) return;
  assertString(value, "clientUuid");
  if (!UUID_PATTERN.test(value)) {
    throw new TypeError(
      "Invalid media attachment pointer: clientUuid must be a UUID string",
    );
  }
  target.clientUuid = value;
}

function copyOptionalThumbnail(
  target: Partial<MediaAttachmentPointer>,
  source: CreateMediaAttachmentPointerInput,
): void {
  const value = source.thumbnail;
  if (value === undefined) return;
  assertString(value, "thumbnail");
  assertBase64String(value, "thumbnail");
  target.thumbnail = value;
}

function getBase64ByteLength(value: string, field: string): number {
  try {
    return base64ToBytes(toBase64(value)).length;
  } catch (cause) {
    throw new MediaAttachmentError(
      `Media attachment ${field} must be base64 encoded`,
      MediaAttachmentErrorCode.PolicyViolation,
      { cause },
    );
  }
}

function copyOptionalInteger(
  target: Partial<MediaAttachmentPointer>,
  source: CreateMediaAttachmentPointerInput,
  field: "cdnNumber" | "width" | "height" | "durationMs" | "flags",
): void {
  const value = source[field];
  if (value === undefined) return;
  assertInteger(value, field, { allowZero: field === "durationMs" });
  target[field] = value;
}

function copyOptionalFlags(
  target: Partial<MediaAttachmentPointer>,
  source: CreateMediaAttachmentPointerInput,
): void {
  const value = source.flags;
  if (value === undefined) return;
  assertInteger(value, "flags", { allowZero: true });
  if (!isMediaAttachmentFlagSet(value)) {
    throw new TypeError(
      "Invalid media attachment pointer: flags contains unknown media flag bits",
    );
  }
  target.flags = value;
}

function copyOptionalWaveform(
  target: Partial<MediaAttachmentPointer>,
  source: CreateMediaAttachmentPointerInput,
): void {
  if (source.waveform === undefined) return;
  if (
    !Array.isArray(source.waveform) ||
    !source.waveform.every(
      (sample) =>
        typeof sample === "number" &&
        Number.isInteger(sample) &&
        sample >= 0 &&
        sample <= 255,
    )
  ) {
    throw new TypeError(
      "Invalid media attachment pointer: waveform must contain integer samples from 0 to 255",
    );
  }
  target.waveform = [...source.waveform];
}

export function createMediaAttachmentPointer(
  input: CreateMediaAttachmentPointerInput,
): MediaAttachmentPointer {
  assertString(input.storageId, "storageId");
  assertString(input.key, "key");
  assertString(input.digest, "digest");
  assertBase64ByteLength(input.key, "key", MEDIA_ATTACHMENT_KEY_BYTES);
  assertBase64ByteLength(input.digest, "digest", MEDIA_ATTACHMENT_DIGEST_BYTES);
  assertString(input.contentType, "contentType");
  assertInteger(input.segmentSize, "segmentSize");
  assertInteger(input.ciphertextSize, "ciphertextSize");
  assertInteger(input.size, "size", { allowZero: true });
  assertInteger(input.uploadTimestamp, "uploadTimestamp");

  const pointer: Partial<MediaAttachmentPointer> = {
    version: 1,
    storageId: input.storageId,
    key: input.key,
    digest: input.digest,
    segmentSize: input.segmentSize,
    ciphertextSize: input.ciphertextSize,
    contentType: input.contentType,
    size: input.size,
    uploadTimestamp: input.uploadTimestamp,
  };

  if (input.readCapability !== undefined) {
    if (!/^[A-Za-z0-9_-]{43}$/.test(input.readCapability))
      throw new TypeError("The attachment read capability is invalid.");
    const capability = base64ToBytes(
      toBase64(urlSafeToBase64(input.readCapability)),
    );
    if (
      capability.length !== 32 ||
      bytesToUrlSafeBase64(capability) !== input.readCapability
    )
      throw new TypeError("The attachment read capability is invalid.");
    pointer.readCapability = input.readCapability;
  }

  copyOptionalClientUuid(pointer, input);
  copyOptionalString(pointer, input, "blurHash");
  copyOptionalThumbnail(pointer, input);
  copyOptionalString(pointer, input, "fileName");
  copyOptionalString(pointer, input, "caption");
  copyOptionalInteger(pointer, input, "cdnNumber");
  copyOptionalInteger(pointer, input, "width");
  copyOptionalInteger(pointer, input, "height");
  copyOptionalInteger(pointer, input, "durationMs");
  copyOptionalFlags(pointer, input);
  copyOptionalWaveform(pointer, input);

  if (input.isViewOnce !== undefined) {
    if (typeof input.isViewOnce !== "boolean") {
      throw new TypeError(
        "Invalid media attachment pointer: isViewOnce must be a boolean",
      );
    }
    pointer.isViewOnce = input.isViewOnce;
  }

  return pointer as MediaAttachmentPointer;
}

export function encodeAttachmentIdentityPart(value: string): string {
  return bytesToUrlSafeBase64(new TextEncoder().encode(value));
}

export function createMediaAttachmentId(
  attachment: CreateMediaAttachmentPointerInput,
): string {
  const pointer = createMediaAttachmentPointer(attachment);
  return [
    "media-v1",
    encodeAttachmentIdentityPart(pointer.storageId),
    pointer.ciphertextSize,
    encodeAttachmentIdentityPart(pointer.digest),
  ].join(".");
}

export function createMediaAttachmentDeliveryId(input: {
  attachment: CreateMediaAttachmentPointerInput;
  senderUserId: string;
  timestamp: number;
}): string {
  assertString(input.senderUserId, "senderUserId");
  assertInteger(input.timestamp, "timestamp");
  return [
    "media-delivery-v1",
    encodeAttachmentIdentityPart(input.senderUserId),
    input.timestamp,
    createMediaAttachmentId(input.attachment),
  ].join(".");
}

export function createMediaAttachmentMessage(input: {
  attachment: CreateMediaAttachmentPointerInput;
  timestamp: number;
}): MediaAttachmentMessage {
  assertInteger(input.timestamp, "timestamp");
  return {
    type: MediaAttachmentMessageType.Attachment,
    version: 1,
    timestamp: input.timestamp,
    attachment: createMediaAttachmentPointer(input.attachment),
  };
}

export function serializeMediaAttachmentMessage(input: {
  attachment: CreateMediaAttachmentPointerInput;
  timestamp: number;
}): string {
  return JSON.stringify(createMediaAttachmentMessage(input));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function parseMediaAttachmentMessage(
  plaintext: string,
): MediaAttachmentMessage | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(plaintext);
  } catch {
    return null;
  }

  if (!isRecord(parsed)) return null;
  if (parsed.type !== MediaAttachmentMessageType.Attachment) return null;
  if (parsed.version !== 1) return null;
  if (typeof parsed.timestamp !== "number") return null;
  if (!isRecord(parsed.attachment)) return null;

  try {
    return createMediaAttachmentMessage({
      timestamp: parsed.timestamp,
      attachment:
        parsed.attachment as unknown as CreateMediaAttachmentPointerInput,
    });
  } catch {
    return null;
  }
}
