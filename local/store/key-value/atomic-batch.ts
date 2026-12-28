/**
 * Key-Value 2-Phase Atomic Batch Builder
 *
 * Translates `LocalStoreEngine` checks + ops into a single `KeyValueOperation[]`
 * batch executed atomically via `KeyValueStorage.atomicWrite(...)`.
 */

import type { SenderKeyState } from '../../../internal/protocol/sender-keys/manager';
import type { EcOneTimePreKey, KemOneTimePreKey } from '../../../keys';
import { validateContactIdentityRecord } from '../../../keys/identity';
import type { ProtocolAddress } from '../../../types/address';
import type { SessionRecord } from '../../../types';
import type { AtomicCheck, AtomicOp, PreparedAtomicBatch } from '../engine';
import {
  recordKyberPreKeyUse,
  type StoredKyberPreKeyState,
} from '../kyber-prekey-lifecycle';
import {
  getContactStorageKey,
  getEcOneTimePreKeyStorageKey,
  getKemOneTimePreKeyStorageKey,
  getKyberPreKeyStorageKey,
  getSenderKeyIdPointerKey,
  getSenderKeyRecordStorageKey,
  getSkippedSenderKeyPrefix,
  getSkippedSenderKeyStorageKey,
  STORAGE_KEYS,
} from './keys';
import { prepareKvOtkConsumeOps } from './otk-format';
import type { KeyValueReceiveWork } from './receive-work';
import type { KeyValueSenderKeyHandoffs } from './sender-key-handoff';
import type { KeyValueOperation, KeyValueStorage } from './storage';

export interface KvAtomicBatchHost {
  readonly storageBackend: KeyValueStorage;
  readonly receiveWork: KeyValueReceiveWork;
  readonly senderKeyHandoffs: KeyValueSenderKeyHandoffs;
  keyedCipher(): {
    encrypt(plaintext: string, key: string): Promise<string>;
    decrypt(encrypted: string, key: string): Promise<string>;
  };
  encrypt(plaintext: string, key: string): Promise<string>;
  decrypt(encrypted: string, key: string): Promise<string>;
  sessionRecordWrite(
    address: ProtocolAddress,
    record: SessionRecord
  ): Promise<{ type: 'set'; key: string; value: string }>;
  getSenderKeyRecord(
    groupId: string,
    userId: string,
    deviceId: number
  ): Promise<SenderKeyState[] | null>;
}

export async function prepareKvAtomicBatch(
  host: KvAtomicBatchHost,
  checks: readonly AtomicCheck[],
  ops: readonly AtomicOp[],
  operation?: string
): Promise<PreparedAtomicBatch> {
  const operations: KeyValueOperation[] = [];

  for (const check of checks) {
    if (check.kind === 'contact-identity-match') {
      const contactKey = getContactStorageKey(check.userId, check.identityType);
      operations.push({
        type: 'check',
        key: contactKey,
        expectedValue: (check.expectedToken as string | null | undefined) ?? null,
      });
    }
  }

  for (const op of ops) {
    switch (op.kind) {
      case 'put-contact-identity': {
        validateContactIdentityRecord(op.record);
        const contactKey = getContactStorageKey(op.userId, op.identityType);
        operations.push({
          type: 'set',
          key: contactKey,
          value: await host.encrypt(JSON.stringify(op.record), contactKey),
        });
        break;
      }
      case 'put-session':
        operations.push(await host.sessionRecordWrite(op.address, op.record));
        break;
      case 'delete-sessions-for-user':
        operations.push({
          type: 'removeSessionsForUser',
          keyPrefix: STORAGE_KEYS.SESSION_PREFIX,
          userId: op.userId,
        });
        break;
      case 'delete-ec-one-time-prekey':
        operations.push(
          ...(await prepareKvOtkConsumeOps<EcOneTimePreKey>(
            host.storageBackend,
            getEcOneTimePreKeyStorageKey(op.identityType),
            op.keyId,
            'EC',
            host.keyedCipher()
          ))
        );
        break;
      case 'delete-kem-one-time-prekey':
        operations.push(
          ...(await prepareKvOtkConsumeOps<KemOneTimePreKey>(
            host.storageBackend,
            getKemOneTimePreKeyStorageKey(op.identityType),
            op.keyId,
            'KEM',
            host.keyedCipher()
          ))
        );
        break;
      case 'record-kyber-prekey-use': {
        const kyberStorageKey = getKyberPreKeyStorageKey(op.identityType);
        const kyberStateValue = await host.storageBackend.getItem(kyberStorageKey);
        const state = kyberStateValue
          ? (JSON.parse(await host.decrypt(kyberStateValue, kyberStorageKey)) as StoredKyberPreKeyState)
          : null;
        recordKyberPreKeyUse(state, op.identityType, {
          kyberPreKeyId: op.kyberPreKeyId,
          kyberPreKeyInstanceId: op.kyberPreKeyInstanceId,
          signedPreKeyId: op.signedPreKeyId,
          baseKeyBytes: op.baseKeyBytes,
        });
        operations.push({ type: 'check', key: kyberStorageKey, expectedValue: kyberStateValue });
        operations.push({
          type: 'set',
          key: kyberStorageKey,
          value: await host.encrypt(JSON.stringify(state), kyberStorageKey),
        });
        break;
      }
      case 'put-receive-work':
        operations.push(await host.receiveWork.seal(op.record));
        break;
      case 'delete-sender-key-handoffs-for-device':
        operations.push(await host.senderKeyHandoffs.removeDevice(op.device));
        break;
      case 'delete-sender-key-handoffs-for-account':
        operations.push(await host.senderKeyHandoffs.removeAccount(op.userId));
        break;
      case 'delete-sender-key-handoffs-for-group':
        operations.push(await host.senderKeyHandoffs.removeGroup(op.groupId));
        break;
      case 'put-sender-key-record': {
        const recordKey = getSenderKeyRecordStorageKey(op.groupId, op.userId, op.deviceId);
        const superseded = await host.getSenderKeyRecord(op.groupId, op.userId, op.deviceId);
        const retained = new Set(op.states.map((state) => state.senderKeyId));
        if (superseded) {
          for (const state of superseded) {
            if (state.senderKeyId && !retained.has(state.senderKeyId)) {
              operations.push({
                type: 'remove',
                key: getSenderKeyIdPointerKey(state.senderKeyId, op.userId, op.deviceId),
              });
            }
          }
        }
        operations.push({
          type: 'set',
          key: recordKey,
          value: await host.encrypt(JSON.stringify(op.states), recordKey),
        });
        for (const senderKeyId of retained) {
          if (!senderKeyId) continue;
          operations.push({
            type: 'set',
            key: getSenderKeyIdPointerKey(senderKeyId, op.userId, op.deviceId),
            value: recordKey,
          });
        }
        break;
      }
      case 'evict-and-put-skipped-sender-keys': {
        for (const skipped of op.keys) {
          const skippedKey = getSkippedSenderKeyStorageKey(
            op.groupId,
            op.userId,
            op.deviceId,
            skipped.senderKeyId,
            skipped.chainIndex
          );
          operations.push(
            {
              type: 'pruneSkippedSenderKeys',
              keyPrefix: getSkippedSenderKeyPrefix(op.groupId, op.userId, op.deviceId),
              maxCount: Math.max(0, op.maxSkippedKeys - 1),
            },
            {
              type: 'set',
              key: skippedKey,
              value: await host.encrypt(JSON.stringify(skipped.messageKey), skippedKey),
            }
          );
        }
        break;
      }
      case 'delete-skipped-sender-key':
        operations.push({
          type: 'remove',
          key: getSkippedSenderKeyStorageKey(
            op.groupId,
            op.userId,
            op.deviceId,
            op.senderKeyId,
            op.chainIndex
          ),
        });
        break;
    }
  }

  return { checks, ops, operation, driverState: operations };
}
