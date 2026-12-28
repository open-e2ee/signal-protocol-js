/** Lossless JSON codec shared by Layer 3 session trust and every persistent SessionRecord adapter. */

import { base64ToBytes, bytesToBase64 } from '../crypto/utils';
import {
  assertCurrentSessionRecord,
  type SessionRecord,
} from '../../types/session';

const SESSION_JSON_TYPE_TAG = '__signalProtocolJsonType';
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export type SessionRecordBinaryEncoding = 'uint8array' | 'uint8array_b64';

export interface SerializeSessionRecordOptions {
  /**
   * Binary encoding for Uint8Array fields:
   * - `'uint8array'` (default in 15.4.0 for v7/v12/v1 stores, backward-compatible with 15.3.1)
   * - `'uint8array_b64'` (preserved on already-upgraded v8/v13/v2 stores; also omits
   *   reconstructible Braid `PolyEncoder` runtime caches)
   */
  readonly binaryEncoding?: SessionRecordBinaryEncoding;
}

function isBraidEncoderStateWithCache(
  value: unknown
): value is {
  data: unknown;
  currentChunk: number;
  totalChunks: number;
  isComplete: boolean;
  encoder: unknown;
} {
  return (
    value !== null &&
    typeof value === 'object' &&
    'encoder' in value &&
    (value as { encoder?: unknown }).encoder !== undefined &&
    'data' in value &&
    'currentChunk' in value &&
    'totalChunks' in value &&
    'isComplete' in value
  );
}

export function serializeSessionRecord(
  record: SessionRecord,
  options?: SerializeSessionRecordOptions
): string {
  assertCurrentSessionRecord(record);
  const useBase64 = options?.binaryEncoding === 'uint8array_b64';
  return JSON.stringify(record, (_key, value) => {
    if (typeof value === 'bigint') {
      return { [SESSION_JSON_TYPE_TAG]: 'bigint', value: value.toString() };
    }
    if (value instanceof Uint8Array) {
      if (useBase64) {
        return { [SESSION_JSON_TYPE_TAG]: 'uint8array_b64', value: bytesToBase64(value) };
      }
      return { [SESSION_JSON_TYPE_TAG]: 'uint8array', value: Array.from(value) };
    }
    if (value instanceof Map) {
      return { [SESSION_JSON_TYPE_TAG]: 'map', entries: Array.from(value.entries()) };
    }
    if (useBase64 && isBraidEncoderStateWithCache(value)) {
      const { encoder: _omitted, ...durable } = value as Record<string, unknown>;
      return durable;
    }
    return value;
  });
}

export function deserializeSessionRecord(json: string): SessionRecord {
  const record = JSON.parse(json, (_key, value) => {
    if (value && typeof value === 'object' && value[SESSION_JSON_TYPE_TAG] === 'bigint') {
      if (typeof value.value !== 'string' || !/^-?\d+$/.test(value.value)) {
        throw new Error('Invalid BigInt encoding in session record');
      }
      return BigInt(value.value);
    }
    if (value && typeof value === 'object' && value[SESSION_JSON_TYPE_TAG] === 'uint8array') {
      if (!Array.isArray(value.value)) throw new Error('Invalid Uint8Array encoding in session record');
      return Uint8Array.from(value.value);
    }
    if (value && typeof value === 'object' && value[SESSION_JSON_TYPE_TAG] === 'uint8array_b64') {
      if (typeof value.value !== 'string' || !STRICT_BASE64_RE.test(value.value)) {
        throw new Error('Invalid Uint8Array encoding in session record');
      }
      return base64ToBytes(value.value);
    }
    if (value && typeof value === 'object' && value[SESSION_JSON_TYPE_TAG] === 'map') {
      const entries: unknown = value.entries;
      if (
        !Array.isArray(entries) ||
        !entries.every((entry) => Array.isArray(entry) && entry.length === 2)
      ) {
        throw new Error('Invalid Map encoding in session record');
      }
      return new Map(entries as [unknown, unknown][]);
    }
    return value;
  }) as SessionRecord;
  assertCurrentSessionRecord(record);
  return record;
}
