/**
 * IndexedDB schema, version upgrade definitions, and transaction helpers for
 * `IndexedDbSignalProtocolStore`.
 */

import type { DBSchema, IDBPDatabase } from 'idb';
import { encryptedRecordValuesEqual, type IdbEncryptedRecord } from '../record-cipher';
import { type ReceiveWorkDBSchema, upgradeReceiveWorkStore } from './receive-work';
import { type SendLogDBSchema, upgradeSendLogStores } from './send-log';
import { type SenderKeyHandoffDBSchema, upgradeSenderKeyHandoffStore } from './sender-key-handoff';

/**
 * The log code of an open that an open connection of an older version blocks.
 * The open waits until that connection closes.
 */
export const INDEXEDDB_OPEN_BLOCKED = 'INDEXEDDB_OPEN_BLOCKED';

/**
 * The first byte of an encrypted metadata value. The record cipher's output
 * follows it. A metadata value stored as a string is a clear value that an
 * older SDK wrote.
 */
export const METADATA_CIPHER_VERSION = 1;

export function metadataStorageKey(key: string): string {
  return `meta:${key}`;
}

/** Compares two raw stored metadata values, clear or encrypted. */
export function sameStoredMetadata(left: unknown, right: unknown): boolean {
  return encryptedRecordValuesEqual(left, right);
}

/** The IndexedDB key of the sender key record of one sender in one group. */
export type SenderKeyRecordId = [groupId: string, userId: string, deviceId: number];

/** The IndexedDB key of one sender in one group, for skipped sender keys. */
export type SkippedSenderKeySender = [groupId: string, senderId: string, senderDeviceId: number];

/** The IndexedDB key of one skipped sender key. */
export type SkippedSenderKeyId = [...SkippedSenderKeySender, senderKeyId: string, chainIndex: number];

/**
 * IndexedDB schema for Signal Protocol storage.
 */
export interface SignalProtocolDBSchema
  extends DBSchema,
    SendLogDBSchema,
    ReceiveWorkDBSchema,
    SenderKeyHandoffDBSchema {
  metadata: { key: string; value: IdbEncryptedRecord | number | string };
  identity: { key: string; value: IdbEncryptedRecord };
  contacts: {
    key: string;
    value: {
      key: string;
      userId: string;
      data: IdbEncryptedRecord;
      revision: number;
    };
    indexes: {
      'by-user': string;
    };
  };
  prekeys: {
    key: string;
    value: IdbEncryptedRecord;
  };
  sessions: {
    key: string;
    value: {
      key: string;
      userId: string;
      deviceId: number;
      data: IdbEncryptedRecord;
      updatedAt: number;
    };
    indexes: {
      'by-user': string;
      'by-updated': number;
    };
  };
  securityEvents: {
    key: number;
    value: {
      type: string;
      userId: string;
      deviceId?: number;
      oldKey?: string;
      newKey?: string;
      detectedAt: number;
    };
    autoIncrement: true;
  };
  sesameUsers: {
    key: string;
    value: {
      key: string;
      data: IdbEncryptedRecord;
      updatedAt: number;
    };
    indexes: {
      'by-updated': number;
    };
  };
  senderKeyRecords: {
    key: SenderKeyRecordId;
    value: {
      key: SenderKeyRecordId;
      groupId: string;
      userId: string;
      deviceId: number;
      senderKeyIds: string[];
      data: IdbEncryptedRecord;
      updatedAt: number;
    };
    indexes: { 'by-group': string; 'by-sender-key-id': string };
  };
  skippedSenderKeys: {
    key: SkippedSenderKeyId;
    value: {
      key: SkippedSenderKeyId;
      groupId: string;
      senderKey: SkippedSenderKeySender;
      chainIndex: number;
      data: IdbEncryptedRecord;
      createdAt: number;
    };
    indexes: { 'by-group': string; 'by-sender': SkippedSenderKeySender; 'by-created': number };
  };
  messageRecords: {
    key: string;
    value: {
      key: string;
      sessionId: string;
      timestamp: number;
      createdAt: number;
      data: IdbEncryptedRecord;
    };
    indexes: { 'by-session': string; 'by-created': number };
  };
}

export function sendLogView(db: IDBPDatabase<SignalProtocolDBSchema>): IDBPDatabase<SendLogDBSchema> {
  return db as unknown as IDBPDatabase<SendLogDBSchema>;
}

export function receiveWorkView(
  db: IDBPDatabase<SignalProtocolDBSchema>
): IDBPDatabase<ReceiveWorkDBSchema> {
  return db as unknown as IDBPDatabase<ReceiveWorkDBSchema>;
}

export function senderKeyHandoffView(
  db: IDBPDatabase<SignalProtocolDBSchema>
): IDBPDatabase<SenderKeyHandoffDBSchema> {
  return db as unknown as IDBPDatabase<SenderKeyHandoffDBSchema>;
}

export function upgradeSignalProtocolDbSchema(
  db: IDBPDatabase<SignalProtocolDBSchema>,
  oldVersion: number
): void {
  if (!db.objectStoreNames.contains('metadata')) {
    db.createObjectStore('metadata');
  }
  if (!db.objectStoreNames.contains('identity')) {
    db.createObjectStore('identity');
  }
  if (oldVersion > 0 && oldVersion < 5 && db.objectStoreNames.contains('contacts')) {
    db.deleteObjectStore('contacts');
  }
  if (!db.objectStoreNames.contains('contacts')) {
    const contactsStore = db.createObjectStore('contacts', { keyPath: 'key' });
    contactsStore.createIndex('by-user', 'userId');
  }
  if (!db.objectStoreNames.contains('prekeys')) {
    db.createObjectStore('prekeys');
  }
  if (!db.objectStoreNames.contains('sessions')) {
    const sessionsStore = db.createObjectStore('sessions', { keyPath: 'key' });
    sessionsStore.createIndex('by-user', 'userId');
    sessionsStore.createIndex('by-updated', 'updatedAt');
  }
  if (!db.objectStoreNames.contains('securityEvents')) {
    db.createObjectStore('securityEvents', { autoIncrement: true });
  }
  if (!db.objectStoreNames.contains('sesameUsers')) {
    const sesameStore = db.createObjectStore('sesameUsers', { keyPath: 'key' });
    sesameStore.createIndex('by-updated', 'updatedAt');
  }
  if (oldVersion > 0 && oldVersion < 7 && db.objectStoreNames.contains('senderKeyRecords')) {
    db.deleteObjectStore('senderKeyRecords');
  }
  if (!db.objectStoreNames.contains('senderKeyRecords')) {
    const senderKeyStore = db.createObjectStore('senderKeyRecords', { keyPath: 'key' });
    senderKeyStore.createIndex('by-group', 'groupId');
    senderKeyStore.createIndex('by-sender-key-id', 'senderKeyIds', { multiEntry: true });
  }
  if (oldVersion > 0 && oldVersion < 7 && db.objectStoreNames.contains('skippedSenderKeys')) {
    db.deleteObjectStore('skippedSenderKeys');
  }
  if (!db.objectStoreNames.contains('skippedSenderKeys')) {
    const skippedStore = db.createObjectStore('skippedSenderKeys', { keyPath: 'key' });
    skippedStore.createIndex('by-group', 'groupId');
    skippedStore.createIndex('by-sender', 'senderKey');
    skippedStore.createIndex('by-created', 'createdAt');
  }
  if (!db.objectStoreNames.contains('messageRecords')) {
    const messageStore = db.createObjectStore('messageRecords', { keyPath: 'key' });
    messageStore.createIndex('by-session', 'sessionId');
    messageStore.createIndex('by-created', 'createdAt');
  }

  upgradeSendLogStores(sendLogView(db));
  upgradeReceiveWorkStore(receiveWorkView(db));
  upgradeSenderKeyHandoffStore(senderKeyHandoffView(db));
}

/**
 * Run the reads and mutations of one read-write transaction. `enter` reads
 * what it needs, then pushes every mutation in one synchronous batch so an
 * idle-await commit can never land a partial write.
 */
export async function commitTransaction(
  tx: { abort(): void; readonly done: Promise<void> },
  enter: (writes: Promise<unknown>[]) => Promise<void> | void
): Promise<void> {
  const writes: Promise<unknown>[] = [];
  const completed = tx.done;
  void completed.catch(() => undefined);
  try {
    await enter(writes);
    await Promise.all([...writes, completed]);
  } catch (error) {
    try {
      tx.abort();
    } catch {
      /* The failed transaction can already be inactive. */
    }
    await Promise.allSettled([...writes, completed]);
    throw error;
  }
}

export function isConstraintError(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    (error as { name?: unknown }).name === 'ConstraintError'
  );
}
