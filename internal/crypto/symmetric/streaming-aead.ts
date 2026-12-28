/**
 * AES-GCM-HKDF Streaming AEAD
 *
 * Implements Google Tink's streaming authenticated encryption format.
 * Each segment is independently authenticated, enabling:
 * - Streaming decryption without loading entire file
 * - Per-chunk integrity verification
 * - Truncation detection via last-segment flag
 *
 * Wire Format (Tink AES256_GCM_HKDF_1MB aligned):
 *
 * CIPHERTEXT STRUCTURE:
 *
 * ```
 * ┌─────────────────────────────────────────────────────────────┐
 * │ Header (40 bytes)                                           │
 * │ ├── length: 1 byte (always 40 for AES-256)                  │
 * │ ├── salt: 32 bytes (random, for HKDF)                       │
 * │ └── noncePrefix: 7 bytes (random, part of GCM nonce)        │
 * ├─────────────────────────────────────────────────────────────┤
 * │ Segment 0: ciphertext || authTag (16 bytes)                 │
 * │   Max size: segmentSize - headerLength (first segment)      │
 * ├─────────────────────────────────────────────────────────────┤
 * │ Segment 1..N-1: ciphertext || authTag (16 bytes)            │
 * │   Max size: segmentSize (subsequent segments)               │
 * ├─────────────────────────────────────────────────────────────┤
 * │ Segment N (last): ciphertext || authTag (16 bytes)          │
 * │   Nonce has lastSegment=0x01 for truncation detection       │
 * └─────────────────────────────────────────────────────────────┘
 * ```
 *
 * GCM NONCE (12 bytes):
 *
 * ```
 * ┌─────────────────┬──────────────────┬─────────────────┐
 * │ noncePrefix (7) │ segmentIndex (4) │ lastSegment (1) │
 * └─────────────────┴──────────────────┴─────────────────┘
 * ```
 *
 * Security Properties:
 * - Authenticated encryption: Each chunk verified independently
 * - Truncation detection: Last segment flag in nonce
 * - Nonce uniqueness: Salt + counter + lastFlag prevents reuse
 * - Key separation: HKDF derives per-stream key from master key
 *
 * @see https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming
 * @see https://eprint.iacr.org/2020/1019.pdf (Security analysis)
 */

import { hkdfSync } from '../kdf/hkdf';
import { createCachedAesGcmCipher } from './aes-provider';
import { generateRandomBytes } from '../random';
import { secureZeroBytes, concatBytes } from '../utils';

// ============================================================================
// Constants (Tink-aligned)
// ============================================================================

/** Header: 1 byte length + 32 byte salt + 7 byte nonce prefix */
export {};
export const STREAMING_HEADER_LENGTH = 40;

/** Salt length for HKDF key derivation */
export const STREAMING_SALT_LENGTH = 32;

/** Nonce prefix length (part of 12-byte GCM nonce) */
export const STREAMING_NONCE_PREFIX_LENGTH = 7;

/** GCM authentication tag length */
export const STREAMING_AUTH_TAG_LENGTH = 16;

/** GCM nonce is 12 bytes: 7 prefix + 4 counter + 1 lastSegment flag */
export const STREAMING_NONCE_LENGTH = 12;

/** Default 1MB segments (Tink's AES256_GCM_HKDF_1MB) */
export const DEFAULT_SEGMENT_SIZE = 1024 * 1024; // 1MB ciphertext segments

/** Minimum segment size: header (40) + authTag (16) + at least 1 byte plaintext */
export const MIN_SEGMENT_SIZE = STREAMING_HEADER_LENGTH + STREAMING_AUTH_TAG_LENGTH + 1; // 57 bytes

/** Maximum segment index (32-bit unsigned integer limit) */
const MAX_SEGMENT_INDEX = 0xffffffff; // ~4 petabytes with 1MB segments

/** HKDF info string for streaming AEAD key derivation */
const STREAMING_HKDF_INFO = new TextEncoder().encode('attachment');

// ============================================================================
// Types
// ============================================================================

export interface StreamingEncryptResult {
  /** Complete ciphertext (header + all segments) */
  ciphertext: Uint8Array;
  /** Segment size used (for metadata) */
  segmentSize: number;
}

export interface StreamingDecryptOptions {
  /** Expected segment size (from metadata). Defaults to 1MB. */
  segmentSize?: number;
}

// ============================================================================
// Core Functions
// ============================================================================

/**
 * Encrypt data using AES-GCM-HKDF Streaming
 *
 * @param key - 32-byte AES-256 master key
 * @param plaintext - Data to encrypt
 * @param associatedData - Optional AAD for HKDF info parameter
 * @param segmentSize - Ciphertext segment size (default 1MB)
 * @returns Encrypted result with ciphertext and segment size
 */
export async function streamingEncrypt(
  key: Uint8Array,
  plaintext: Uint8Array,
  associatedData: Uint8Array = new Uint8Array(0),
  segmentSize: number = DEFAULT_SEGMENT_SIZE
): Promise<StreamingEncryptResult> {
  if (key.length !== 32) {
    throw new Error('Streaming AEAD requires 32-byte key');
  }
  if (!Number.isSafeInteger(segmentSize) || segmentSize < MIN_SEGMENT_SIZE) {
    throw new Error(`Segment size must be at least ${MIN_SEGMENT_SIZE} bytes`);
  }

  // 1. Generate random salt and nonce prefix
  const salt = await generateRandomBytes(STREAMING_SALT_LENGTH);
  const noncePrefix = await generateRandomBytes(STREAMING_NONCE_PREFIX_LENGTH);

  // 2. Derive per-stream key using HKDF
  // Combine associated data with default info string if provided
  const info =
    associatedData.length > 0
      ? concatBytes(STREAMING_HKDF_INFO, associatedData)
      : STREAMING_HKDF_INFO;
  const derivedKey = hkdfSync(key, salt, info, 32);
  const cipher = createCachedAesGcmCipher(derivedKey);

  try {
    // 3. Calculate segment counts and preallocate the exact single output buffer (1x RAM).
    const firstSegmentPlaintext = segmentSize - STREAMING_HEADER_LENGTH - STREAMING_AUTH_TAG_LENGTH;
    const subsequentSegmentPlaintext = segmentSize - STREAMING_AUTH_TAG_LENGTH;
    const totalSegments =
      plaintext.length === 0
        ? 1
        : plaintext.length <= firstSegmentPlaintext
          ? 1
          : 1 + Math.ceil((plaintext.length - firstSegmentPlaintext) / subsequentSegmentPlaintext);

    if (totalSegments - 1 > MAX_SEGMENT_INDEX) {
      throw new Error('File too large: maximum segment count exceeded');
    }

    const totalOutputLength =
      STREAMING_HEADER_LENGTH + plaintext.length + totalSegments * STREAMING_AUTH_TAG_LENGTH;
    const ciphertext = new Uint8Array(totalOutputLength);

    // 4. Write header: length || salt || noncePrefix
    ciphertext[0] = STREAMING_HEADER_LENGTH;
    ciphertext.set(salt, 1);
    ciphertext.set(noncePrefix, 1 + STREAMING_SALT_LENGTH);

    // 5. Encrypt segments directly into the preallocated output buffer.
    let inOffset = 0;
    let outOffset = STREAMING_HEADER_LENGTH;
    const nonce = new Uint8Array(STREAMING_NONCE_LENGTH);
    nonce.set(noncePrefix, 0);

    for (let segmentIndex = 0; segmentIndex < totalSegments; segmentIndex++) {
      const maxPlaintext = segmentIndex === 0 ? firstSegmentPlaintext : subsequentSegmentPlaintext;
      const end = Math.min(inOffset + maxPlaintext, plaintext.length);
      const segmentPlaintext = plaintext.subarray(inOffset, end);
      const isLastSegment = segmentIndex === totalSegments - 1;

      writeNonceSuffix(nonce, segmentIndex, isLastSegment);
      const segmentCiphertext = await cipher.encrypt(nonce, segmentPlaintext);
      ciphertext.set(segmentCiphertext, outOffset);
      outOffset += segmentCiphertext.length;
      inOffset = end;
    }

    return { ciphertext, segmentSize };
  } finally {
    cipher.clear();
    // CRITICAL: Always zero derived key material
    secureZeroBytes(derivedKey);
  }
}

/**
 * Decrypt data using AES-GCM-HKDF Streaming
 *
 * @param key - 32-byte AES-256 master key (same as encryption)
 * @param ciphertext - Complete ciphertext (header + segments)
 * @param associatedData - Optional AAD (must match encryption)
 * @param options - Decryption options
 * @returns Decrypted plaintext
 * @throws Error if decryption fails or stream is truncated
 */
export async function streamingDecrypt(
  key: Uint8Array,
  ciphertext: Uint8Array,
  associatedData: Uint8Array = new Uint8Array(0),
  options: StreamingDecryptOptions = {}
): Promise<Uint8Array> {
  const segmentSize = options.segmentSize ?? DEFAULT_SEGMENT_SIZE;

  if (key.length !== 32) {
    throw new Error('Streaming AEAD requires 32-byte key');
  }
  if (!Number.isSafeInteger(segmentSize) || segmentSize < MIN_SEGMENT_SIZE) {
    throw new Error(`Segment size must be at least ${MIN_SEGMENT_SIZE} bytes`);
  }

  // 1. Parse header
  if (ciphertext.length < STREAMING_HEADER_LENGTH) {
    throw new Error('Ciphertext too short for header');
  }

  const headerLength = ciphertext[0];
  if (headerLength !== STREAMING_HEADER_LENGTH) {
    throw new Error(`Invalid header length: ${headerLength}`);
  }

  const salt = ciphertext.subarray(1, 1 + STREAMING_SALT_LENGTH);
  const noncePrefix = ciphertext.subarray(1 + STREAMING_SALT_LENGTH, STREAMING_HEADER_LENGTH);

  // 2. Derive per-stream key using HKDF
  const info =
    associatedData.length > 0
      ? concatBytes(STREAMING_HKDF_INFO, associatedData)
      : STREAMING_HKDF_INFO;
  const derivedKey = hkdfSync(key, salt, info, 32);
  const cipher = createCachedAesGcmCipher(derivedKey);

  try {
    // 3. Validate segment framing and preallocate the exact single plaintext buffer (1x RAM).
    const payloadLength = ciphertext.length - STREAMING_HEADER_LENGTH;
    if (payloadLength === 0) {
      throw new Error('Stream truncated: last segment flag not found');
    }

    const firstSegmentCiphertextSize = segmentSize - STREAMING_HEADER_LENGTH;
    const subsequentSegmentCiphertextSize = segmentSize;
    const totalSegments =
      payloadLength <= firstSegmentCiphertextSize
        ? 1
        : 1 + Math.ceil((payloadLength - firstSegmentCiphertextSize) / subsequentSegmentCiphertextSize);

    if (totalSegments - 1 > MAX_SEGMENT_INDEX) {
      throw new Error('Ciphertext too large: maximum segment count exceeded');
    }

    const lastSegmentSize =
      totalSegments === 1
        ? payloadLength
        : payloadLength - firstSegmentCiphertextSize - (totalSegments - 2) * subsequentSegmentCiphertextSize;
    if (lastSegmentSize < STREAMING_AUTH_TAG_LENGTH) {
      throw new Error(`Segment ${totalSegments - 1} too small: ${lastSegmentSize} bytes`);
    }

    const plaintext = new Uint8Array(payloadLength - totalSegments * STREAMING_AUTH_TAG_LENGTH);
    let inOffset = STREAMING_HEADER_LENGTH;
    let outOffset = 0;
    const nonce = new Uint8Array(STREAMING_NONCE_LENGTH);
    nonce.set(noncePrefix, 0);

    for (let segmentIndex = 0; segmentIndex < totalSegments; segmentIndex++) {
      const expectedSize =
        segmentIndex === 0 ? firstSegmentCiphertextSize : subsequentSegmentCiphertextSize;
      const segmentCiphertextSize = Math.min(expectedSize, ciphertext.length - inOffset);
      const segmentCiphertext = ciphertext.subarray(inOffset, inOffset + segmentCiphertextSize);
      const isLastSegment = segmentIndex === totalSegments - 1;

      writeNonceSuffix(nonce, segmentIndex, isLastSegment);

      try {
        const segmentPlaintext = await cipher.decrypt(nonce, segmentCiphertext);
        plaintext.set(segmentPlaintext, outOffset);
        outOffset += segmentPlaintext.length;
      } catch {
        throw new Error(`Segment ${segmentIndex} decryption failed: authentication error`);
      }

      inOffset += segmentCiphertextSize;
    }

    return plaintext;
  } finally {
    cipher.clear();
    // CRITICAL: Always zero derived key material
    secureZeroBytes(derivedKey);
  }
}

// ============================================================================
// Helper Functions
// ============================================================================

/**
 * Build 12-byte GCM nonce from components
 *
 * Format: noncePrefix (7) || segmentIndex (4 BE) || lastSegment (1)
 *
 * @param prefix - 7-byte nonce prefix
 * @param segmentIndex - Segment counter (0-based)
 * @param isLastSegment - True if this is the last segment
 * @returns 12-byte nonce for GCM
 */
function writeNonceSuffix(nonce: Uint8Array, segmentIndex: number, isLastSegment: boolean): void {
  nonce[7] = (segmentIndex >>> 24) & 0xff;
  nonce[8] = (segmentIndex >>> 16) & 0xff;
  nonce[9] = (segmentIndex >>> 8) & 0xff;
  nonce[10] = segmentIndex & 0xff;
  nonce[11] = isLastSegment ? 0x01 : 0x00;
}
