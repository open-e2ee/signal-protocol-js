/**
 * Versioned AES-256-GCM record cipher for IndexedDB and KeyValue stores.
 *
 * Shares a single cached Web Crypto `CryptoKey` per `databaseKey` object
 * identity and supports both:
 * - v1 (legacy, no AAD): raw `IV(12) || ciphertext || authTag(16)` bytes in
 *   IndexedDB, base64 in KeyValue, and `sealed:v1:` for KeyValue metadata.
 * - v2 (key-bound AAD): injective length-prefixed AAD
 *   `uint32be(2) || uint32be(ns.len) || ns || uint32be(key.len) || key`
 *   with unambiguous discriminators:
 *   - IndexedDB: `{ v: 2, iv: Uint8Array, ct: Uint8Array }`
 *   - KeyValue records: `'v2:' + base64(iv || ct)`
 *   - KeyValue metadata: `'sealed:v2:' + base64(iv || ct)`
 *
 * Authentication failure on a v2 ciphertext ALWAYS throws and NEVER falls back
 * to v1.
 */

import {
  createCachedAesGcmCipher,
  type CachedAesGcmCipher,
} from '../../internal/crypto/symmetric/aes-provider';
import { generateRandomBytes } from '../../internal/crypto/random';
import { base64ToBytes, bytesToBase64, stringToBytes } from '../../internal/crypto/utils';
import { utf8Decode } from '../../internal/platform';
import { asBase64 } from '../../types/utils';

export const RECORD_CIPHER_V2_VERSION = 2;
export const KV_RECORD_V2_PREFIX = 'v2:';
export const KV_METADATA_V1_PREFIX = 'sealed:v1:';
export const KV_METADATA_V2_PREFIX = 'sealed:v2:';

const IV_BYTES = 12;
const TAG_BYTES = 16;

export interface RecordCipherV2Box {
  readonly v: 2;
  readonly iv: Uint8Array;
  readonly ct: Uint8Array;
}

export type IdbEncryptedRecord = Uint8Array | RecordCipherV2Box;

export interface RecordDecryptOptions {
  /** Reject legacy v1 or unencrypted records (used when vault seal is active). */
  readonly rejectV1?: boolean;
}

const cachedCiphers = new WeakMap<Uint8Array, CachedAesGcmCipher>();

function getCipher(databaseKey: Uint8Array): CachedAesGcmCipher {
  let cipher = cachedCiphers.get(databaseKey);
  if (!cipher) {
    cipher = createCachedAesGcmCipher(databaseKey);
    cachedCiphers.set(databaseKey, cipher);
  }
  return cipher;
}

/** Zero and evict the cached cipher for a database key before key disposal/reset. */
export function clearRecordCipherForKey(databaseKey: Uint8Array | null | undefined): void {
  if (!databaseKey) return;
  const cipher = cachedCiphers.get(databaseKey);
  if (cipher) {
    cipher.clear();
    cachedCiphers.delete(databaseKey);
  }
}

/**
 * Construct injective length-prefixed AAD binding a ciphertext to its exact
 * `(version, namespace, key)` slot:
 * `uint32be(v) || uint32be(ns.len) || ns || uint32be(key.len) || key`.
 */
export function buildRecordAad(version: number, namespace: string, key: string): Uint8Array {
  const nsBytes = stringToBytes(namespace);
  const keyBytes = stringToBytes(key);
  const aad = new Uint8Array(12 + nsBytes.byteLength + keyBytes.byteLength);
  const view = new DataView(aad.buffer, aad.byteOffset, aad.byteLength);
  view.setUint32(0, version >>> 0, false);
  view.setUint32(4, nsBytes.byteLength >>> 0, false);
  aad.set(nsBytes, 8);
  const keyOffset = 8 + nsBytes.byteLength;
  view.setUint32(keyOffset, keyBytes.byteLength >>> 0, false);
  aad.set(keyBytes, keyOffset + 4);
  return aad;
}

/** Type guard for an IndexedDB v2 tagged ciphertext box. */
export function isRecordCipherV2Box(value: unknown): value is RecordCipherV2Box {
  if (value === null || typeof value !== 'object' || value instanceof Uint8Array) return false;
  const candidate = value as Record<string, unknown>;
  return (
    candidate.v === RECORD_CIPHER_V2_VERSION &&
    candidate.iv instanceof Uint8Array &&
    candidate.ct instanceof Uint8Array
  );
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Compare two stored record/metadata values (string, Uint8Array, or RecordCipherV2Box). */
export function encryptedRecordValuesEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (a instanceof Uint8Array && b instanceof Uint8Array) return bytesEqual(a, b);
  if (isRecordCipherV2Box(a) && isRecordCipherV2Box(b)) {
    return bytesEqual(a.iv, b.iv) && bytesEqual(a.ct, b.ct);
  }
  return false;
}

/** Whether a KeyValue metadata string carries either the v1 or v2 seal prefix. */
export function isSealedKvMetadata(stored: string): boolean {
  return stored.startsWith(KV_METADATA_V1_PREFIX) || stored.startsWith(KV_METADATA_V2_PREFIX);
}

/** Encrypt UTF-8 plaintext into v1 `IV(12) || ciphertext || authTag(16)` bytes. */
export async function encryptV1RecordBytes(
  databaseKey: Uint8Array,
  plaintext: string
): Promise<Uint8Array> {
  const iv = await generateRandomBytes(IV_BYTES);
  const ciphertext = await getCipher(databaseKey).encrypt(iv, stringToBytes(plaintext));
  const result = new Uint8Array(IV_BYTES + ciphertext.byteLength);
  result.set(iv, 0);
  result.set(ciphertext, IV_BYTES);
  return result;
}

/** Decrypt v1 `IV(12) || ciphertext || authTag(16)` bytes into UTF-8 plaintext. */
export async function decryptV1RecordBytes(
  databaseKey: Uint8Array,
  encrypted: Uint8Array
): Promise<string> {
  if (encrypted.byteLength < IV_BYTES + TAG_BYTES) {
    throw new Error(
      `Ciphertext too short: ${encrypted.byteLength} bytes (minimum ${IV_BYTES + TAG_BYTES} for IV and auth tag)`
    );
  }
  const iv = encrypted.subarray(0, IV_BYTES);
  const ciphertext = encrypted.subarray(IV_BYTES);
  const plaintext = await getCipher(databaseKey).decrypt(iv, ciphertext);
  return utf8Decode(plaintext);
}

/** Encrypt UTF-8 plaintext into v1 base64(`IV(12) || ciphertext || authTag(16)`). */
export async function encryptV1RecordBase64(
  databaseKey: Uint8Array,
  plaintext: string
): Promise<string> {
  return bytesToBase64(await encryptV1RecordBytes(databaseKey, plaintext));
}

/** Decrypt v1 base64(`IV(12) || ciphertext || authTag(16)`) into UTF-8 plaintext. */
export async function decryptV1RecordBase64(
  databaseKey: Uint8Array,
  encrypted: string
): Promise<string> {
  return decryptV1RecordBytes(databaseKey, base64ToBytes(asBase64(encrypted)));
}

/** Encrypt UTF-8 plaintext into a v2 IndexedDB tagged ciphertext box with AAD. */
export async function encryptV2RecordBox(
  databaseKey: Uint8Array,
  namespace: string,
  key: string,
  plaintext: string
): Promise<RecordCipherV2Box> {
  const iv = await generateRandomBytes(IV_BYTES);
  const aad = buildRecordAad(RECORD_CIPHER_V2_VERSION, namespace, key);
  const ct = await getCipher(databaseKey).encrypt(iv, stringToBytes(plaintext), aad);
  return { v: RECORD_CIPHER_V2_VERSION, iv, ct };
}

/** Decrypt an IndexedDB v2 box or v1 byte array. v2 auth failure NEVER falls back to v1. */
export async function decryptIdbRecord(
  databaseKey: Uint8Array,
  namespace: string,
  key: string,
  encrypted: IdbEncryptedRecord,
  options?: RecordDecryptOptions
): Promise<string> {
  if (isRecordCipherV2Box(encrypted)) {
    if (encrypted.iv.byteLength !== IV_BYTES) {
      throw new Error(`Invalid v2 ciphertext IV length: ${encrypted.iv.byteLength}`);
    }
    if (encrypted.ct.byteLength < TAG_BYTES) {
      throw new Error(`Ciphertext too short: ${encrypted.ct.byteLength} bytes`);
    }
    const aad = buildRecordAad(RECORD_CIPHER_V2_VERSION, namespace, key);
    const plaintext = await getCipher(databaseKey).decrypt(encrypted.iv, encrypted.ct, aad);
    return utf8Decode(plaintext);
  }
  if (encrypted instanceof Uint8Array) {
    if (options?.rejectV1) {
      throw new Error(`Legacy v1 record rejected for ${namespace}:${key}`);
    }
    return decryptV1RecordBytes(databaseKey, encrypted);
  }
  throw new Error(`Unsupported encrypted record format for ${namespace}:${key}`);
}

async function encryptV2PackedBase64(
  databaseKey: Uint8Array,
  namespace: string,
  key: string,
  plaintext: string
): Promise<string> {
  const box = await encryptV2RecordBox(databaseKey, namespace, key, plaintext);
  const packed = new Uint8Array(IV_BYTES + box.ct.byteLength);
  packed.set(box.iv, 0);
  packed.set(box.ct, IV_BYTES);
  return bytesToBase64(packed);
}

async function decryptV2PackedBase64(
  databaseKey: Uint8Array,
  namespace: string,
  key: string,
  payloadBase64: string
): Promise<string> {
  const packed = base64ToBytes(asBase64(payloadBase64));
  if (packed.byteLength < IV_BYTES + TAG_BYTES) {
    throw new Error(
      `Ciphertext too short: ${packed.byteLength} bytes (minimum ${IV_BYTES + TAG_BYTES} for IV and auth tag)`
    );
  }
  const iv = packed.subarray(0, IV_BYTES);
  const ct = packed.subarray(IV_BYTES);
  const aad = buildRecordAad(RECORD_CIPHER_V2_VERSION, namespace, key);
  const plaintext = await getCipher(databaseKey).decrypt(iv, ct, aad);
  return utf8Decode(plaintext);
}

/** Encrypt a KeyValue record into v2 `'v2:' + base64(iv || ct)` with AAD. */
export async function encryptKvRecordV2(
  databaseKey: Uint8Array,
  namespace: string,
  key: string,
  plaintext: string
): Promise<string> {
  return `${KV_RECORD_V2_PREFIX}${await encryptV2PackedBase64(databaseKey, namespace, key, plaintext)}`;
}

/** Decrypt a KeyValue record (v2 `'v2:'` or legacy v1 base64). v2 NEVER falls back to v1. */
export async function decryptKvRecord(
  databaseKey: Uint8Array,
  namespace: string,
  key: string,
  encrypted: string,
  options?: RecordDecryptOptions
): Promise<string> {
  if (encrypted.startsWith(KV_RECORD_V2_PREFIX)) {
    return decryptV2PackedBase64(
      databaseKey,
      namespace,
      key,
      encrypted.slice(KV_RECORD_V2_PREFIX.length)
    );
  }
  if (options?.rejectV1) {
    throw new Error(`Legacy v1 record rejected after vault seal for ${namespace}:${key}`);
  }
  return decryptV1RecordBase64(databaseKey, encrypted);
}

/** Encrypt a KeyValue metadata value into v2 `'sealed:v2:' + base64(iv || ct)` with AAD. */
export async function encryptKvMetadataV2(
  databaseKey: Uint8Array,
  key: string,
  plaintext: string
): Promise<string> {
  return `${KV_METADATA_V2_PREFIX}${await encryptV2PackedBase64(databaseKey, 'kv:meta', key, plaintext)}`;
}

/** Decrypt a KeyValue metadata value (`sealed:v2:`, `sealed:v1:`, or legacy clear). */
export async function decryptKvMetadata(
  databaseKey: Uint8Array,
  key: string,
  stored: string | null,
  options?: RecordDecryptOptions
): Promise<string | null> {
  if (stored === null) return null;
  if (stored.startsWith(KV_METADATA_V2_PREFIX)) {
    return decryptV2PackedBase64(
      databaseKey,
      'kv:meta',
      key,
      stored.slice(KV_METADATA_V2_PREFIX.length)
    );
  }
  if (stored.startsWith(KV_METADATA_V1_PREFIX)) {
    if (options?.rejectV1) {
      throw new Error(`Legacy v1 metadata rejected after vault seal for ${key}`);
    }
    return decryptV1RecordBase64(databaseKey, stored.slice(KV_METADATA_V1_PREFIX.length));
  }
  if (options?.rejectV1) {
    throw new Error(`Unencrypted metadata rejected after vault seal for ${key}`);
  }
  return stored;
}
