import { parseUrl, type ParsedUrl } from "../../internal/platform";
import type {
  RemoteObjectDownload,
  RemoteObjectUpload,
  RemoteObjectUploadReceipt,
  RemoteObjectUploadRequest,
} from "./types";

const HTTP_HEADER_NAME_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const FORBIDDEN_HEADER_VALUE_CHARS = /[\r\n\0]/;

/** Check a broker receipt without exposing its object identity or digest in errors. */
export function matchesUploadReceipt(
  value: unknown,
  expected: { objectId: string; contentLength: number; digest: Uint8Array },
): boolean {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return false;
  const receipt = value as Record<string, unknown>;
  return (
    receipt.objectId === expected.objectId &&
    receipt.contentLength === expected.contentLength &&
    receipt.digest instanceof Uint8Array &&
    receipt.digest.length === 32 &&
    expected.digest.length === 32 &&
    receipt.digest.every((byte, index) => byte === expected.digest[index])
  );
}

function requireNonEmptyString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new TypeError(`${field} must be a non-empty string`);
  }
  return value;
}

function requireRecord(value: unknown, field: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError(`${field} must be an object`);
  }
  return value as Record<string, unknown>;
}

function requireSecureUrl(value: unknown, field: string): string {
  const url = requireNonEmptyString(value, field);
  let parsed: ParsedUrl;
  try {
    parsed = parseUrl(url);
  } catch {
    throw new TypeError(`${field} must be an absolute URL`);
  }
  const loopbackHost =
    parsed.hostname === "localhost" ||
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "[::1]";
  if (
    parsed.protocol !== "https:" &&
    !(parsed.protocol === "http:" && loopbackHost)
  ) {
    throw new TypeError(
      `${field} must use HTTPS (HTTP is allowed only for loopback development URLs)`,
    );
  }
  return url;
}

function requireExpiration(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
    throw new TypeError(
      `${field} must be a positive Unix timestamp in milliseconds`,
    );
  }
  return value;
}

function normalizeHeaders(
  value: unknown,
  field: string,
): Record<string, string> | undefined {
  if (value === undefined) return undefined;
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError(`${field} must be a string record`);
  }

  const headers: Record<string, string> = {};
  for (const [name, headerValue] of Object.entries(value)) {
    requireNonEmptyString(name, `${field} header name`);
    if (!HTTP_HEADER_NAME_TOKEN.test(name)) {
      throw new TypeError(`${field} header name '${name}' is not a valid HTTP token`);
    }
    if (typeof headerValue !== "string") {
      throw new TypeError(`${field}.${name} must be a string`);
    }
    if (FORBIDDEN_HEADER_VALUE_CHARS.test(headerValue)) {
      throw new TypeError(`${field}.${name} header value contains forbidden control characters`);
    }
    headers[name] = headerValue;
  }
  return headers;
}

export function validateReadCapability(readCapability: string | undefined): void {
  if (readCapability === undefined) return;
  requireNonEmptyString(readCapability, "readCapability");
  if (FORBIDDEN_HEADER_VALUE_CHARS.test(readCapability)) {
    throw new TypeError("readCapability contains forbidden control characters");
  }
}

export function validateUploadRequest(
  input: RemoteObjectUploadRequest,
  maxSizeBytes: number,
): void {
  requireNonEmptyString(input.requestId, "requestId");
  requireExpiration(input.preparedAt, "preparedAt");
  requireNonEmptyString(input.contentType, "contentType");
  if (FORBIDDEN_HEADER_VALUE_CHARS.test(input.contentType)) {
    throw new TypeError("contentType contains forbidden control characters");
  }
  if (!Number.isSafeInteger(input.contentLength) || input.contentLength < 0) {
    throw new TypeError("contentLength must be a non-negative safe integer");
  }
  if (input.contentLength > maxSizeBytes) {
    throw new RangeError(
      `Object length ${input.contentLength} exceeds configured limit ${maxSizeBytes}`,
    );
  }
  if (!(input.digest instanceof Uint8Array) || input.digest.length !== 32) {
    throw new TypeError("digest must be a 32-byte SHA-256 digest");
  }
  if (
    input.readCapabilityDigest !== undefined &&
    (!(input.readCapabilityDigest instanceof Uint8Array) ||
      input.readCapabilityDigest.length !== 32)
  ) {
    throw new TypeError("readCapabilityDigest must be a 32-byte SHA-256 digest");
  }
}

export function validateUploadReceipt(
  value: unknown,
  expectedObjectId: string,
  maxSizeBytes: number,
): RemoteObjectUploadReceipt {
  const record = requireRecord(value, "upload receipt");
  const objectId = requireNonEmptyString(record.objectId, "receipt.objectId");
  if (objectId !== expectedObjectId) {
    throw new TypeError("upload receipt objectId does not match requested objectId");
  }
  if (
    typeof record.contentLength !== "number" ||
    !Number.isSafeInteger(record.contentLength) ||
    record.contentLength < 0
  ) {
    throw new TypeError("receipt.contentLength must be a non-negative safe integer");
  }
  if (record.contentLength > maxSizeBytes) {
    throw new RangeError(
      `Upload receipt length ${record.contentLength} exceeds configured limit ${maxSizeBytes}`,
    );
  }
  if (!(record.digest instanceof Uint8Array) || record.digest.length !== 32) {
    throw new TypeError("receipt.digest must be a 32-byte SHA-256 digest");
  }
  return value as RemoteObjectUploadReceipt;
}

export function validateObjectId(objectId: string): void {
  requireNonEmptyString(objectId, "objectId");
}

export function normalizeUpload(value: unknown): RemoteObjectUpload {
  const record = requireRecord(value, "upload credentials");
  const protocol = record.protocol ?? "put";
  if (protocol !== "put" && protocol !== "tus") {
    throw new TypeError('protocol must be "put" or "tus"');
  }

  const result: RemoteObjectUpload = {
    objectId: requireNonEmptyString(record.objectId, "objectId"),
    uploadUrl: requireSecureUrl(record.uploadUrl, "uploadUrl"),
    expiresAt: requireExpiration(record.expiresAt, "expiresAt"),
    protocol,
  };
  const headers = normalizeHeaders(record.headers, "headers");
  if (headers !== undefined) result.headers = headers;
  return result;
}

export function normalizeDownload(value: unknown): RemoteObjectDownload {
  const record = requireRecord(value, "download credentials");
  const result: RemoteObjectDownload = {
    downloadUrl: requireSecureUrl(record.downloadUrl, "downloadUrl"),
    expiresAt: requireExpiration(record.expiresAt, "expiresAt"),
  };
  const headers = normalizeHeaders(record.headers, "headers");
  if (headers !== undefined) result.headers = headers;
  return result;
}
