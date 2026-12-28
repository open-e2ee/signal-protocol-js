/**
 * Key-value storage key layout, escaping, and record envelopes for
 * `KeyValueSignalProtocolStore`.
 */

import type { IdentityType } from '../../../keys';
import type { ProtocolAddress } from '../../../types/address';

export const STORAGE_KEYS = {
  IDENTITY_KEY_PREFIX: '@signal:identity:keyPair:',
  REGISTRATION_ID_PREFIX: '@signal:metadata:registrationId:',
  METADATA_PREFIX: '@signal:metadata:value:',
  METADATA_CIPHER_MARKER: '@signal:metadata-cipher-version',
  CONTACT_PREFIX: '@signal:contacts:',
  CONTACT_V1_PREFIX: '@signal:contacts:v1:',
  PREKEY_PREFIX: '@signal:prekeys:',
  SESSION_PREFIX: '@signal:sessions:',
  SESAME_USER_PREFIX: '@signal:sesame:user:',
  SENDER_KEY_RECORD_PREFIX: '@signal:sender-key-record:',
  SENDER_KEY_ID_INDEX_PREFIX: '@signal:sender-key-id:',
  SKIPPED_SENDER_KEY_PREFIX: '@signal:skipped-sender-key:',
  MESSAGE_RECORD_PREFIX: '@signal:message-record:',
  SECURITY_EVENTS: '@signal:security-events',
} as const;

export const METADATA_CIPHER_TAG = 'sealed:v1:';
export const OBSOLETE_SESSION_ROW_READS = 3;

export interface StoredSessionRecord {
  userId: string;
  deviceId: number;
  data: string;
  updatedAt: number;
}

export function escapeKeyComponent(value: string): string {
  return value.replace(/%/g, '%25').replace(/:/g, '%3A');
}

export function unescapeKeyComponent(value: string): string {
  return value.replace(/%3A/g, ':').replace(/%25/g, '%');
}

export function serializeAddress(address: ProtocolAddress): string {
  return `${address.userId}.${address.deviceId}`;
}

export function getContactStorageKey(userId: string, identityType: IdentityType): string {
  return `${STORAGE_KEYS.CONTACT_V1_PREFIX}${userId}:${identityType}`;
}

export function getIdentityKeyStorageKey(identityType: IdentityType): string {
  return `${STORAGE_KEYS.IDENTITY_KEY_PREFIX}${identityType}`;
}

export function getRegistrationIdStorageKey(identityType: IdentityType): string {
  return `${STORAGE_KEYS.REGISTRATION_ID_PREFIX}${identityType}`;
}

export function getMetadataStorageKey(key: string): string {
  return `${STORAGE_KEYS.METADATA_PREFIX}${key}`;
}

export function getSignedPreKeyStorageKey(identityType: IdentityType): string {
  return `${STORAGE_KEYS.PREKEY_PREFIX}signed-all:${identityType}`;
}

export function getEcOneTimePreKeyStorageKey(identityType: IdentityType): string {
  return `${STORAGE_KEYS.PREKEY_PREFIX}one-time:${identityType}`;
}

export function getKyberPreKeyStorageKey(identityType: IdentityType): string {
  return `${STORAGE_KEYS.PREKEY_PREFIX}kyber:${identityType}`;
}

export function getKemOneTimePreKeyStorageKey(identityType: IdentityType): string {
  return `${STORAGE_KEYS.PREKEY_PREFIX}kem-one-time:${identityType}`;
}

export function getSesameUserStorageKey(userId: string): string {
  return `${STORAGE_KEYS.SESAME_USER_PREFIX}${userId}`;
}

export function getSenderKeyRecordGroupPrefix(groupId: string): string {
  return `${STORAGE_KEYS.SENDER_KEY_RECORD_PREFIX}${escapeKeyComponent(groupId)}:`;
}

export function getSenderKeyRecordStorageKey(
  groupId: string,
  userId: string,
  deviceId: number
): string {
  return `${getSenderKeyRecordGroupPrefix(groupId)}${escapeKeyComponent(userId)}:${deviceId}`;
}

export function getSenderKeyIdPointerKey(
  senderKeyId: string,
  userId: string,
  deviceId: number
): string {
  return `${STORAGE_KEYS.SENDER_KEY_ID_INDEX_PREFIX}${escapeKeyComponent(senderKeyId)}:${deviceId}:${escapeKeyComponent(userId)}`;
}

export function parseSenderKeyRecordStorageKey(
  recordKey: string
): { groupId: string; userId: string; deviceId: number } | null {
  if (!recordKey.startsWith(STORAGE_KEYS.SENDER_KEY_RECORD_PREFIX)) return null;
  const body = recordKey.slice(STORAGE_KEYS.SENDER_KEY_RECORD_PREFIX.length);
  const parts = body.split(':');
  if (parts.length !== 3) return null;
  const [groupId, userId, device] = parts as [string, string, string];
  if (!groupId || !userId || !device) return null;
  const deviceId = Number(device);
  if (!Number.isInteger(deviceId)) return null;
  return {
    groupId: unescapeKeyComponent(groupId),
    userId: unescapeKeyComponent(userId),
    deviceId,
  };
}

export function getSkippedSenderKeyGroupPrefix(groupId: string): string {
  return `${STORAGE_KEYS.SKIPPED_SENDER_KEY_PREFIX}${escapeKeyComponent(groupId)}:`;
}

export function getSkippedSenderKeyPrefix(
  groupId: string,
  senderId: string,
  senderDeviceId: number
): string {
  return `${getSkippedSenderKeyGroupPrefix(groupId)}${escapeKeyComponent(senderId)}:${senderDeviceId}:`;
}

export function getSkippedSenderKeyStorageKey(
  groupId: string,
  senderId: string,
  senderDeviceId: number,
  senderKeyId: string,
  chainIndex: number
): string {
  return `${getSkippedSenderKeyPrefix(groupId, senderId, senderDeviceId)}${escapeKeyComponent(senderKeyId)}:${chainIndex}`;
}

export function getMessageRecordSessionPrefix(sessionId: string): string {
  return `${STORAGE_KEYS.MESSAGE_RECORD_PREFIX}${escapeKeyComponent(sessionId)}:`;
}

export function getMessageRecordStorageKey(sessionId: string, timestamp: number): string {
  return `${getMessageRecordSessionPrefix(sessionId)}${timestamp}`;
}
