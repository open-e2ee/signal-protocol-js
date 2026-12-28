/**
 * ML-KEM Braid JSON Serialization & Hex Helpers
 *
 * Retained live codec used by `braid-serialize.ts` for ML-KEM Braid message
 * JSON persistence and hex conversion.
 *
 * @module ml-kem-braid/serialize
 */

import { assertBraidChunkIndex } from './chunk-domain';
import { MessageType, PROTOCOL_CONSTANTS } from './types';
import type { MLKEMBraidMessage } from './types';

// =============================================================================
// JSON Serialization Interfaces
// =============================================================================

/**
 * JSON view of version capability
 */
export interface VersionCapabilityJSON {
  /** Maximum version we support */
  maxVersion: 'v1';
  /** Minimum version we accept */
  minVersion: 'v1';
}

/**
 * JSON view of a protocol message
 */
export interface MLKEMBraidMessageJSON {
  /** Epoch as string (bigint serialization) */
  epoch: string;
  /** Message type name */
  type: string;
  /** Chunk index (optional) */
  index?: number;
  /** Data as hex string (optional) */
  data?: string;
  /** Version capability (optional, during negotiation) */
  versionCapability?: VersionCapabilityJSON;
}

/**
 * JSON view of an erasure-coded chunk
 */
export interface ChunkJSON {
  /** Chunk index */
  index: number;
  /** Chunk data as hex string */
  data: string;
}

/**
 * JSON view of authenticator state
 */
export interface AuthenticatorJSON {
  /** Root key as hex string */
  root_key: string;
  /** MAC key as hex string */
  mac_key: string;
}

const MAX_WIRE_INPUT_BYTES = 64 * 1024;
const UINT64_MAX = (1n << 64n) - 1n;
const CHUNK_MESSAGE_TYPES = new Set<MessageType>([
  MessageType.Hdr,
  MessageType.Ek,
  MessageType.EkCt1Ack,
  MessageType.Ct1,
  MessageType.Ct2,
]);

function assertWireInput(bytes: Uint8Array, label: string): void {
  if (bytes.length > MAX_WIRE_INPUT_BYTES) {
    throw new Error(`${label} exceeds ${MAX_WIRE_INPUT_BYTES}-byte input limit`);
  }
}

function assertEpoch(epoch: bigint): void {
  if (epoch < 0n || epoch > UINT64_MAX) {
    throw new Error('ML-KEM Braid epoch must be a uint64');
  }
}

function validateMessage(message: MLKEMBraidMessage): void {
  assertEpoch(message.epoch);
  if (!Number.isInteger(message.type) || MessageType[message.type] === undefined) {
    throw new Error(`Unknown ML-KEM Braid message type: ${String(message.type)}`);
  }
  const expectsChunk = CHUNK_MESSAGE_TYPES.has(message.type);
  if (expectsChunk) {
    assertBraidChunkIndex(message.chunkIndex, 'Chunk message index');
    if (message.data?.length !== PROTOCOL_CONSTANTS.CHUNK_SIZE) {
      throw new Error(`Chunk message requires exactly ${PROTOCOL_CONSTANTS.CHUNK_SIZE} data bytes`);
    }
  } else if (message.chunkIndex !== undefined || message.data !== undefined) {
    throw new Error('Header-only message cannot contain a chunk index or data');
  }
}

// =============================================================================
// Utility Functions
// =============================================================================

/**
 * Convert bytes to hex string
 */
export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Convert hex string to bytes
 */
export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== 'string' || hex.length % 2 !== 0) {
    throw new Error('Hex string must have even length');
  }
  if (!/^(?:[0-9a-f]{2})*$/.test(hex)) {
    throw new Error('Hex string must use canonical lowercase byte encoding');
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/**
 * Get MessageType name from enum value
 */
export function getMessageTypeName(type: MessageType): string {
  return MessageType[type] || 'Unknown';
}

/**
 * Get MessageType value from name
 */
export function getMessageTypeValue(name: string): MessageType {
  const value = Object.hasOwn(MessageType, name)
    ? MessageType[name as keyof typeof MessageType]
    : undefined;
  if (typeof value !== 'number') {
    throw new Error(`Unknown message type: ${name}`);
  }
  return value;
}

function assertV1VersionCapability(
  capability: { maxVersion?: unknown; minVersion?: unknown } | undefined
): void {
  if (!capability) {
    return;
  }

  if (capability.maxVersion !== 'v1' || capability.minVersion !== 'v1') {
    throw new Error('Unsupported ML-KEM Braid version capability: v1 is required');
  }
}

// =============================================================================
// JSON Format Serialization
// =============================================================================

/**
 * Serialize message to JSON
 */
export function serializeMessageJSON(msg: MLKEMBraidMessage): string {
  validateMessage(msg);
  const json: MLKEMBraidMessageJSON = {
    epoch: msg.epoch.toString(),
    type: getMessageTypeName(msg.type),
  };

  if (msg.chunkIndex !== undefined) {
    json.index = msg.chunkIndex;
  }

  if (msg.data) {
    json.data = bytesToHex(msg.data);
  }

  if (msg.versionCapability) {
    assertV1VersionCapability(msg.versionCapability);
    json.versionCapability = {
      maxVersion: msg.versionCapability.maxVersion,
      minVersion: msg.versionCapability.minVersion,
    };
  }

  return JSON.stringify(json);
}

/**
 * Deserialize JSON message
 */
export function deserializeMessageJSON(jsonStr: string): MLKEMBraidMessage {
  assertWireInput(new TextEncoder().encode(jsonStr), 'ML-KEM Braid JSON message');
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonStr);
  } catch (error) {
    throw new Error('Invalid ML-KEM Braid JSON message', { cause: error });
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('ML-KEM Braid JSON message must be an object');
  }
  const json = parsed as MLKEMBraidMessageJSON;
  if (typeof json.epoch !== 'string' || !/^(?:0|[1-9]\d*)$/.test(json.epoch)) {
    throw new Error('ML-KEM Braid epoch must use canonical unsigned decimal encoding');
  }
  if (typeof json.type !== 'string') {
    throw new Error('ML-KEM Braid message type must be a string');
  }

  const msg: MLKEMBraidMessage = {
    epoch: BigInt(json.epoch),
    type: getMessageTypeValue(json.type),
  };

  if (json.index !== undefined) {
    msg.chunkIndex = json.index;
  }

  if (json.data !== undefined) {
    msg.data = hexToBytes(json.data);
  }

  if (json.versionCapability !== undefined) {
    if (
      typeof json.versionCapability !== 'object' ||
      json.versionCapability === null ||
      Array.isArray(json.versionCapability)
    ) {
      throw new Error('ML-KEM Braid versionCapability must be an object');
    }
    assertV1VersionCapability(json.versionCapability);
    msg.versionCapability = {
      maxVersion: json.versionCapability.maxVersion,
      minVersion: json.versionCapability.minVersion,
    };
  }

  validateMessage(msg);
  return msg;
}
