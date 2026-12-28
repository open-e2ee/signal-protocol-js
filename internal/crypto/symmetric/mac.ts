/**
 * Message MAC Constants and Header Serialization
 *
 * Implements Signal Protocol Section 3 plaintext header serialization and
 * MAC constants used by Layer 3 composite-identity MAC verification.
 *
 * @see https://signal.org/docs/specifications/doubleratchet/ (Section 3)
 */

import { concatBytes, base64ToBytes } from '../utils';
import type { Base64 } from '../../../types/utils';
import { DJB_KEY_TYPE } from '../key-prefix';
import {
  encodeVarint,
  encodeTag,
  WIRE_TYPE_VARINT,
  WIRE_TYPE_LENGTH_DELIMITED,
} from '../../encoding/proto/primitives';

/**
 * Signal Protocol message version byte.
 *
 * The value 0x33 encodes:
 * - High nibble (3): Current message version
 * - Low nibble (3): Supported message version
 */
export const MESSAGE_VERSION_BYTE = 0x33;

/**
 * Truncated MAC length in bytes (8 bytes / 64 bits).
 */
export const MAC_LENGTH_BYTES = 8;

// Re-export DJB_KEY_TYPE for backwards compatibility
export { DJB_KEY_TYPE };

/**
 * Serialize a message header using protobuf encoding.
 *
 * SignalProtocolMessage header fields:
 * - Field 1 (bytes): ratchet_key (33 bytes: 0x05 prefix + 32-byte X25519 key)
 * - Field 2 (uint32): counter (message number N)
 * - Field 3 (uint32): previous_counter (previous chain length PN)
 */
export function serializeHeader(
  ratchetKey: Base64 | string,
  previousCounter: number,
  counter: number
): Uint8Array {
  if (previousCounter < 0 || previousCounter > 0xffffffff) {
    throw new Error('previousCounter must be 0 to 2^32-1');
  }
  if (counter < 0 || counter > 0xffffffff) {
    throw new Error('counter must be 0 to 2^32-1');
  }

  const ratchetKeyBytes = base64ToBytes(ratchetKey as Base64);
  if (ratchetKeyBytes.length !== 32) {
    throw new Error(`Ratchet key must be 32 bytes, got ${ratchetKeyBytes.length}`);
  }

  const keyWithPrefix = new Uint8Array(33);
  keyWithPrefix[0] = DJB_KEY_TYPE;
  keyWithPrefix.set(ratchetKeyBytes, 1);

  const field1Tag = encodeTag(1, WIRE_TYPE_LENGTH_DELIMITED);
  const field1Length = encodeVarint(keyWithPrefix.length);
  const field1 = concatBytes(field1Tag, field1Length, keyWithPrefix);

  const field2Tag = encodeTag(2, WIRE_TYPE_VARINT);
  const field2Value = encodeVarint(counter);
  const field2 = concatBytes(field2Tag, field2Value);

  const field3Tag = encodeTag(3, WIRE_TYPE_VARINT);
  const field3Value = encodeVarint(previousCounter);
  const field3 = concatBytes(field3Tag, field3Value);

  return concatBytes(field1, field2, field3);
}
