/**
 * IndexedDB 2-Phase Atomic Batch Execution
 *
 * Phase 1 (`prepareIdbAtomicBatch`) runs all async Web Crypto encryption and
 * handoff index hashing outside any IndexedDB transaction.
 * Phase 2 (`applyIdbAtomicBatch`) opens one multi-store `readwrite`
 * transaction, checks every precondition, collects doomed keys, and issues
 * every write in one synchronous batch with crash-safe prefix ordering.
 */

import type { IDBPDatabase } from 'idb';
import type { ProtocolAddress } from '../../../types/address';
import type { SessionRecord } from '../../../types';
import type { AtomicCheck, AtomicOp, PreparedAtomicBatch } from '../engine';
import {
  recordKyberPreKeyUse,
  type StoredKyberPreKeyState,
} from '../kyber-prekey-lifecycle';
import { encryptedRecordValuesEqual, type IdbEncryptedRecord } from '../record-cipher';
import type { IndexedDbReceiveWork } from './receive-work';
import {
  commitTransaction,
  type SenderKeyRecordId,
  type SignalProtocolDBSchema,
  type SkippedSenderKeyId,
  type SkippedSenderKeySender,
} from './schema';
import type { IndexedDbSenderKeyHandoffs } from './sender-key-handoff';

type PreparedSkippedKeyRow = {
  key: SkippedSenderKeyId;
  groupId: string;
  senderKey: SkippedSenderKeySender;
  chainIndex: number;
  data: IdbEncryptedRecord;
  createdAt: number;
};

type IdbAtomicStoreName =
  | 'contacts'
  | 'prekeys'
  | 'sessions'
  | 'receiveWork'
  | 'senderKeyHandoff'
  | 'senderKeyRecords'
  | 'skippedSenderKeys';

interface PreparedIdbAtomicState {
  readonly stores: IdbAtomicStoreName[];
  readonly contacts: Array<{ key: string; userId: string; data: IdbEncryptedRecord; revision: number }>;
  readonly sessions: Array<{
    key: string;
    userId: string;
    deviceId: number;
    data: IdbEncryptedRecord;
    updatedAt: number;
  }>;
  readonly receiveWorks: Array<Awaited<ReturnType<IndexedDbReceiveWork['seal']>>>;
  readonly kyberUpdates: Array<{
    storageKey: string;
    stored: IdbEncryptedRecord | undefined;
    updated: IdbEncryptedRecord;
  }>;
  readonly senderKeyRecords: Array<{
    key: SenderKeyRecordId;
    groupId: string;
    userId: string;
    deviceId: number;
    senderKeyIds: string[];
    data: IdbEncryptedRecord;
    updatedAt: number;
  }>;
  readonly skippedKeyBatches: Array<{
    senderPrefix: SkippedSenderKeySender;
    maxSkippedKeys: number;
    rows: PreparedSkippedKeyRow[];
  }>;
  readonly consumedSkippedKeys: SkippedSenderKeyId[];
  readonly deleteUsers: string[];
  readonly deleteEcPreKeys: string[];
  readonly deleteKemPreKeys: string[];
  readonly handoffDeviceHashes: string[];
  readonly handoffAccountHashes: string[];
  readonly handoffGroupHashes: string[];
}

export interface IdbAtomicBatchHost {
  readonly db: IDBPDatabase<SignalProtocolDBSchema>;
  readonly receiveWork: IndexedDbReceiveWork;
  readonly senderKeyHandoffs: IndexedDbSenderKeyHandoffs;
  serializeAddress(address: ProtocolAddress): string;
  serializeSession(record: SessionRecord): string;
  encrypt(plaintext: string, storeName: string, key: string): Promise<IdbEncryptedRecord>;
  decrypt(encrypted: IdbEncryptedRecord, storeName: string, key: string): Promise<string>;
}

export async function prepareIdbAtomicBatch(
  host: IdbAtomicBatchHost,
  checks: readonly AtomicCheck[],
  ops: readonly AtomicOp[],
  operation?: string
): Promise<PreparedAtomicBatch> {
  const storeSet = new Set<IdbAtomicStoreName>();
  const contacts: PreparedIdbAtomicState['contacts'] = [];
  const sessions: PreparedIdbAtomicState['sessions'] = [];
  const receiveWorks: PreparedIdbAtomicState['receiveWorks'] = [];
  const kyberUpdates: PreparedIdbAtomicState['kyberUpdates'] = [];
  const senderKeyRecords: PreparedIdbAtomicState['senderKeyRecords'] = [];
  const skippedKeyBatches: PreparedIdbAtomicState['skippedKeyBatches'] = [];
  const consumedSkippedKeys: SkippedSenderKeyId[] = [];
  const deleteUsers: string[] = [];
  const deleteEcPreKeys: string[] = [];
  const deleteKemPreKeys: string[] = [];
  const handoffDeviceHashes: string[] = [];
  const handoffAccountHashes: string[] = [];
  const handoffGroupHashes: string[] = [];

  for (const check of checks) {
    if (check.kind === 'contact-identity-match') storeSet.add('contacts');
    if (
      check.kind === 'ec-one-time-prekey-exists' ||
      check.kind === 'kem-one-time-prekey-exists' ||
      check.kind === 'kyber-prekey-use-valid'
    ) {
      storeSet.add('prekeys');
    }
  }

  for (const op of ops) {
    switch (op.kind) {
      case 'put-contact-identity': {
        storeSet.add('contacts');
        const key = `${op.userId}:${op.identityType}`;
        contacts.push({
          key,
          userId: op.userId,
          data: await host.encrypt(JSON.stringify(op.record), 'contacts', key),
          revision: op.record.revision,
        });
        break;
      }
      case 'put-session': {
        storeSet.add('sessions');
        const addressKey = host.serializeAddress(op.address);
        sessions.push({
          key: addressKey,
          userId: op.address.userId,
          deviceId: op.address.deviceId,
          data: await host.encrypt(host.serializeSession(op.record), 'sessions', addressKey),
          updatedAt: Date.now(),
        });
        break;
      }
      case 'delete-sessions-for-user':
        storeSet.add('sessions');
        deleteUsers.push(op.userId);
        break;
      case 'delete-ec-one-time-prekey':
        storeSet.add('prekeys');
        deleteEcPreKeys.push(`one-time:${op.identityType}:${op.keyId}`);
        break;
      case 'delete-kem-one-time-prekey':
        storeSet.add('prekeys');
        deleteKemPreKeys.push(`kem-one-time:${op.identityType}:${op.keyId}`);
        break;
      case 'record-kyber-prekey-use': {
        storeSet.add('prekeys');
        const storageKey = `kyber:${op.identityType}`;
        const stored = await host.db.get('prekeys', storageKey);
        const state = stored
          ? (JSON.parse(await host.decrypt(stored, 'prekeys', storageKey)) as StoredKyberPreKeyState)
          : null;
        recordKyberPreKeyUse(state, op.identityType, {
          kyberPreKeyId: op.kyberPreKeyId,
          kyberPreKeyInstanceId: op.kyberPreKeyInstanceId,
          signedPreKeyId: op.signedPreKeyId,
          baseKeyBytes: op.baseKeyBytes,
        });
        const updated = await host.encrypt(JSON.stringify(state), 'prekeys', storageKey);
        kyberUpdates.push({ storageKey, stored, updated });
        break;
      }
      case 'put-receive-work':
        storeSet.add('receiveWork');
        receiveWorks.push(await host.receiveWork.seal(op.record));
        break;
      case 'delete-sender-key-handoffs-for-device':
        storeSet.add('senderKeyHandoff');
        handoffDeviceHashes.push((await host.senderKeyHandoffs.index()).recipient(op.device));
        break;
      case 'delete-sender-key-handoffs-for-account':
        storeSet.add('senderKeyHandoff');
        handoffAccountHashes.push((await host.senderKeyHandoffs.index()).account(op.userId));
        break;
      case 'delete-sender-key-handoffs-for-group':
        storeSet.add('senderKeyHandoff');
        handoffGroupHashes.push((await host.senderKeyHandoffs.index()).group(op.groupId));
        break;
      case 'put-sender-key-record': {
        storeSet.add('senderKeyRecords');
        const key: SenderKeyRecordId = [op.groupId, op.userId, op.deviceId];
        senderKeyRecords.push({
          key,
          groupId: op.groupId,
          userId: op.userId,
          deviceId: op.deviceId,
          senderKeyIds: op.states.map((state) => state.senderKeyId).filter(Boolean),
          data: await host.encrypt(JSON.stringify(op.states), 'senderKeyRecords', JSON.stringify(key)),
          updatedAt: Date.now(),
        });
        break;
      }
      case 'evict-and-put-skipped-sender-keys': {
        storeSet.add('skippedSenderKeys');
        const senderPrefix: SkippedSenderKeySender = [op.groupId, op.userId, op.deviceId];
        const rows = await Promise.all(
          op.keys.map(async (skipped) => {
            const skippedKey: SkippedSenderKeyId = [
              op.groupId,
              op.userId,
              op.deviceId,
              skipped.senderKeyId,
              skipped.chainIndex,
            ];
            return {
              key: skippedKey,
              groupId: op.groupId,
              senderKey: senderPrefix,
              chainIndex: skipped.chainIndex,
              data: await host.encrypt(
                JSON.stringify(skipped.messageKey),
                'skippedSenderKeys',
                JSON.stringify(skippedKey)
              ),
              createdAt: Date.now(),
            };
          })
        );
        skippedKeyBatches.push({ senderPrefix, maxSkippedKeys: op.maxSkippedKeys, rows });
        break;
      }
      case 'delete-skipped-sender-key':
        storeSet.add('skippedSenderKeys');
        consumedSkippedKeys.push([
          op.groupId,
          op.userId,
          op.deviceId,
          op.senderKeyId,
          op.chainIndex,
        ]);
        break;
    }
  }

  const driverState: PreparedIdbAtomicState = {
    stores: Array.from(storeSet),
    contacts,
    sessions,
    receiveWorks,
    kyberUpdates,
    senderKeyRecords,
    skippedKeyBatches,
    consumedSkippedKeys,
    deleteUsers,
    deleteEcPreKeys,
    deleteKemPreKeys,
    handoffDeviceHashes,
    handoffAccountHashes,
    handoffGroupHashes,
  };

  return { checks, ops, operation, driverState };
}

export async function applyIdbAtomicBatch(
  db: IDBPDatabase<SignalProtocolDBSchema>,
  batch: PreparedAtomicBatch
): Promise<void> {
  const state = batch.driverState as PreparedIdbAtomicState;
  if (state.stores.length === 0) return;

  const tx = db.transaction(state.stores, 'readwrite');
  await commitTransaction(tx, async (writes) => {
    for (const check of batch.checks) {
      switch (check.kind) {
        case 'contact-identity-match': {
          const contactKey = `${check.userId}:${check.identityType}`;
          const current = await tx.objectStore('contacts').get(contactKey);
          const expectedRev = check.expectedToken as number | null | undefined;
          const matches =
            expectedRev !== null && expectedRev !== undefined
              ? current !== undefined && current.revision === expectedRev
              : current === undefined;
          if (!matches) {
            throw new Error(
              batch.operation === 'acceptContactIdentityRotationAndDeleteSessions'
                ? 'Contact identity changed concurrently during rotation'
                : 'Contact identity changed during atomic session/trust commit'
            );
          }
          break;
        }
        case 'ec-one-time-prekey-exists': {
          const key = `one-time:${check.identityType}:${check.keyId}`;
          if (!(await tx.objectStore('prekeys').get(key))) {
            throw new Error('Atomic session/trust commit cannot consume a missing EC one-time prekey');
          }
          break;
        }
        case 'kem-one-time-prekey-exists': {
          const key = `kem-one-time:${check.identityType}:${check.keyId}`;
          if (!(await tx.objectStore('prekeys').get(key))) {
            throw new Error('Atomic session/trust commit cannot consume a missing KEM one-time prekey');
          }
          break;
        }
        case 'kyber-prekey-use-valid': {
          const storageKey = `kyber:${check.identityType}`;
          const expected = state.kyberUpdates.find((u) => u.storageKey === storageKey);
          if (
            !expected ||
            !encryptedRecordValuesEqual(await tx.objectStore('prekeys').get(storageKey), expected.stored)
          ) {
            throw new Error('Kyber prekey state changed during atomic session/trust commit');
          }
          break;
        }
      }
    }

    const doomedSessionKeys: string[] = [];
    for (const userId of state.deleteUsers) {
      doomedSessionKeys.push(
        ...(await tx.objectStore('sessions').index('by-user').getAllKeys(userId))
      );
    }

    const doomedHandoffKeys: Array<[string, number, string]> = [];
    if (
      state.handoffDeviceHashes.length > 0 ||
      state.handoffAccountHashes.length > 0 ||
      state.handoffGroupHashes.length > 0
    ) {
      const handoffs = tx.objectStore('senderKeyHandoff');
      for (const hash of state.handoffDeviceHashes) {
        doomedHandoffKeys.push(...(await handoffs.index('by-recipient').getAllKeys(hash)));
      }
      for (const hash of state.handoffAccountHashes) {
        doomedHandoffKeys.push(...(await handoffs.index('by-account').getAllKeys(hash)));
      }
      for (const hash of state.handoffGroupHashes) {
        doomedHandoffKeys.push(...(await handoffs.index('by-group').getAllKeys(hash)));
      }
    }

    const skippedWrites: Array<{ put: PreparedSkippedKeyRow } | { delete: SkippedSenderKeyId }> = [];
    for (const skippedBatch of state.skippedKeyBatches) {
      if (skippedBatch.rows.length === 0) continue;
      const resident = (
        await tx
          .objectStore('skippedSenderKeys')
          .index('by-sender')
          .getAll(skippedBatch.senderPrefix)
      ).map(({ key, chainIndex }) => ({ key, chainIndex }));
      const sameKey = (a: SkippedSenderKeyId, b: SkippedSenderKeyId) =>
        a.every((part, idx) => part === b[idx]);
      for (const row of skippedBatch.rows) {
        resident.sort((a, b) => a.chainIndex - b.chainIndex);
        const overflow = resident.length - Math.max(0, skippedBatch.maxSkippedKeys - 1);
        for (const old of resident.splice(0, Math.max(0, overflow))) {
          skippedWrites.push({ delete: old.key });
        }
        const replaced = resident.findIndex((entry) => sameKey(entry.key, row.key));
        if (replaced !== -1) resident.splice(replaced, 1);
        resident.push({ key: row.key, chainIndex: row.chainIndex });
        skippedWrites.push({ put: row });
      }
    }
    for (const consumed of state.consumedSkippedKeys) {
      skippedWrites.push({ delete: consumed });
    }

    // Issue every mutation in one synchronous batch (destructive writes first;
    // contact pin / session put last for prefix crash safety).
    if (
      state.deleteEcPreKeys.length > 0 ||
      state.deleteKemPreKeys.length > 0 ||
      state.kyberUpdates.length > 0
    ) {
      const prekeys = tx.objectStore('prekeys');
      for (const key of state.deleteEcPreKeys) writes.push(prekeys.delete(key));
      for (const key of state.deleteKemPreKeys) writes.push(prekeys.delete(key));
      for (const update of state.kyberUpdates) writes.push(prekeys.put(update.updated, update.storageKey));
    }
    if (doomedSessionKeys.length > 0) {
      const sessions = tx.objectStore('sessions');
      for (const key of doomedSessionKeys) writes.push(sessions.delete(key));
    }
    if (doomedHandoffKeys.length > 0 && state.senderKeyRecords.length === 0) {
      const handoffs = tx.objectStore('senderKeyHandoff');
      for (const key of doomedHandoffKeys) writes.push(handoffs.delete(key));
    }
    if (state.contacts.length > 0) {
      const contacts = tx.objectStore('contacts');
      for (const contact of state.contacts) writes.push(contacts.put(contact));
    }
    if (state.senderKeyRecords.length > 0) {
      const senderKeyStore = tx.objectStore('senderKeyRecords');
      for (const record of state.senderKeyRecords) writes.push(senderKeyStore.put(record));
    }
    if (skippedWrites.length > 0) {
      const skippedStore = tx.objectStore('skippedSenderKeys');
      for (const write of skippedWrites) {
        writes.push('put' in write ? skippedStore.put(write.put) : skippedStore.delete(write.delete));
      }
    }
    if (state.receiveWorks.length > 0) {
      const receiveWorkStore = tx.objectStore('receiveWork');
      for (const work of state.receiveWorks) writes.push(receiveWorkStore.put(work));
    }
    if (state.sessions.length > 0) {
      const sessions = tx.objectStore('sessions');
      for (const session of state.sessions) writes.push(sessions.put(session));
    }
    if (doomedHandoffKeys.length > 0 && state.senderKeyRecords.length > 0) {
      const handoffs = tx.objectStore('senderKeyHandoff');
      for (const key of doomedHandoffKeys) writes.push(handoffs.delete(key));
    }
  });
}
