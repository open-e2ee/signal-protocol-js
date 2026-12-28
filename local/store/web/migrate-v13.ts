/**
 * Eager, resumable IndexedDB v13 rewrap to RecordCipher v2 with key-bound AAD
 * and `uint8array_b64` session encoding.
 *
 * All decryption and re-encryption happens outside IndexedDB transactions
 * (avoiding auto-commit on async Web Crypto awaits); every write opens a short
 * `readwrite` transaction and compares the stored bytes against the snapshot it
 * read before committing, so concurrent tabs and active writers never lose an
 * update.
 *
 * Scope note (H19): IndexedDB stores `databaseKey` in the same-origin
 * `metadata` object store until external browser vault custody lands. Record
 * AAD provides defense-in-depth against cross-key corruption and aligns the
 * record format for external key custody.
 */

import type { IDBPDatabase } from 'idb';
import { isQuotaExceededError } from '../quota-error';
import {
  decryptIdbRecord,
  encryptedRecordValuesEqual,
  encryptV2RecordBox,
  isRecordCipherV2Box,
  type IdbEncryptedRecord,
} from '../record-cipher';
import { deserializeSessionRecord, serializeSessionRecord } from '../session-codec';

const METADATA_PREFIX = 'meta:';
const METADATA_CIPHER_VERSION = 1;
const METADATA_CIPHER_MARKER_KEY = 'metadataCipherVersion';
const RECORD_CIPHER_V2_MARKER_KEY = 'recordCipherV2Version';
const RECORD_CIPHER_V2_VERSION = 2;

function reencodeSessionIfCurrent(plaintext: string): string {
  try {
    const parsed = deserializeSessionRecord(plaintext);
    return serializeSessionRecord(parsed, { binaryEncoding: 'uint8array_b64' });
  } catch {
    return plaintext;
  }
}

async function rewrapOutOfLineStore(
  db: IDBPDatabase,
  databaseKey: Uint8Array,
  storeName: 'identity' | 'prekeys'
): Promise<void> {
  const keys = (await db.getAllKeys(storeName)) as string[];
  for (const key of keys) {
    const stored = (await db.get(storeName, key)) as IdbEncryptedRecord | undefined;
    if (!stored || isRecordCipherV2Box(stored)) continue;
    const plaintext = await decryptIdbRecord(databaseKey, `idb:${storeName}`, key, stored);
    const replacement = await encryptV2RecordBox(databaseKey, `idb:${storeName}`, key, plaintext);
    const tx = db.transaction(storeName, 'readwrite');
    try {
      const current = await tx.store.get(key);
      if (encryptedRecordValuesEqual(current, stored)) {
        await tx.store.put(replacement, key);
      }
      await tx.done;
    } catch (error) {
      await tx.done.catch(() => undefined);
      throw error;
    }
  }
}

interface DataRowSpec {
  readonly storeName:
    | 'contacts'
    | 'sessions'
    | 'sesameUsers'
    | 'senderKeyRecords'
    | 'skippedSenderKeys'
    | 'messageRecords'
    | 'sendLogPayloads'
    | 'receiveWork'
    | 'senderKeyHandoff';
  readonly primaryKey: (row: Record<string, unknown>) => IDBValidKey;
  readonly aadKey: (row: Record<string, unknown>) => string;
  readonly transformPlaintext?: (plaintext: string) => string;
}

const DATA_ROW_SPECS: readonly DataRowSpec[] = [
  {
    storeName: 'contacts',
    primaryKey: (r) => r.key as string,
    aadKey: (r) => r.key as string,
  },
  {
    storeName: 'sessions',
    primaryKey: (r) => r.key as string,
    aadKey: (r) => r.key as string,
    transformPlaintext: reencodeSessionIfCurrent,
  },
  {
    storeName: 'sesameUsers',
    primaryKey: (r) => r.key as string,
    aadKey: (r) => r.key as string,
  },
  {
    storeName: 'senderKeyRecords',
    primaryKey: (r) => r.key as IDBValidKey,
    aadKey: (r) => JSON.stringify(r.key),
  },
  {
    storeName: 'skippedSenderKeys',
    primaryKey: (r) => r.key as IDBValidKey,
    aadKey: (r) => JSON.stringify(r.key),
  },
  {
    storeName: 'messageRecords',
    primaryKey: (r) => r.key as string,
    aadKey: (r) => r.key as string,
  },
  {
    storeName: 'sendLogPayloads',
    primaryKey: (r) => r.clientMessageId as string,
    aadKey: (r) => r.clientMessageId as string,
  },
  {
    storeName: 'receiveWork',
    primaryKey: (r) => r.workId as string,
    aadKey: (r) => r.workId as string,
  },
  {
    storeName: 'senderKeyHandoff',
    primaryKey: (r) => [r.groupHash as string, r.generation as number, r.entryHash as string],
    aadKey: (r) => JSON.stringify([r.groupHash, r.generation, r.entryHash]),
  },
];

async function rewrapDataRowStore(
  db: IDBPDatabase,
  databaseKey: Uint8Array,
  spec: DataRowSpec
): Promise<void> {
  const rows = (await db.getAll(spec.storeName)) as Array<Record<string, unknown>>;
  for (const row of rows) {
    const data = row.data as IdbEncryptedRecord | undefined;
    if (!data || isRecordCipherV2Box(data)) continue;
    const aadKey = spec.aadKey(row);
    const decrypted = await decryptIdbRecord(databaseKey, `idb:${spec.storeName}`, aadKey, data);
    const nextPlaintext = spec.transformPlaintext ? spec.transformPlaintext(decrypted) : decrypted;
    const replacement = await encryptV2RecordBox(
      databaseKey,
      `idb:${spec.storeName}`,
      aadKey,
      nextPlaintext
    );
    const pk = spec.primaryKey(row);
    const tx = db.transaction(spec.storeName, 'readwrite');
    try {
      const current = (await tx.store.get(pk)) as Record<string, unknown> | undefined;
      if (current && encryptedRecordValuesEqual(current.data, data)) {
        await tx.store.put({ ...current, data: replacement });
      }
      await tx.done;
    } catch (error) {
      await tx.done.catch(() => undefined);
      throw error;
    }
  }
}

async function rewrapMetadataStore(
  db: IDBPDatabase,
  databaseKey: Uint8Array
): Promise<void> {
  const keys = ((await db.getAllKeys('metadata')) as string[]).filter((key) =>
    key.startsWith(METADATA_PREFIX)
  );
  for (const key of keys) {
    const stored = await db.get('metadata', key);
    if (stored === undefined || isRecordCipherV2Box(stored)) continue;
    let plaintext: string;
    if (typeof stored === 'string') {
      plaintext = stored;
    } else if (stored instanceof Uint8Array) {
      try {
        const rawBytes = stored[0] === METADATA_CIPHER_VERSION ? stored.subarray(1) : stored;
        plaintext = await decryptIdbRecord(databaseKey, 'idb:metadata', key, rawBytes);
      } catch {
        // Leave corrupt encrypted legacy value untouched so its read fails closed.
        continue;
      }
    } else {
      continue;
    }
    const sealed = await encryptV2RecordBox(databaseKey, 'idb:metadata', key, plaintext);
    const tx = db.transaction('metadata', 'readwrite');
    try {
      const current = await tx.store.get(key);
      if (encryptedRecordValuesEqual(current, stored)) {
        await tx.store.put(sealed, key);
      }
      await tx.done;
    } catch (error) {
      await tx.done.catch(() => undefined);
      throw error;
    }
  }
}

/**
 * Rewrap any remaining v1 or clear records in an IndexedDB v13 store into
 * RecordCipher v2 with key-bound AAD. Safe under crashes, quota exhaustion,
 * and concurrent multi-tab opens.
 */
export async function upgradeIndexedDbStoreToV13(
  db: IDBPDatabase,
  databaseKey: Uint8Array
): Promise<void> {
  const v2Done = (await db.get('metadata', RECORD_CIPHER_V2_MARKER_KEY)) === RECORD_CIPHER_V2_VERSION;
  const metaDone = (await db.get('metadata', METADATA_CIPHER_MARKER_KEY)) === METADATA_CIPHER_VERSION;
  if (v2Done && metaDone) return;

  try {
    if (!v2Done) {
      await rewrapOutOfLineStore(db, databaseKey, 'identity');
      await rewrapOutOfLineStore(db, databaseKey, 'prekeys');
      for (const spec of DATA_ROW_SPECS) {
        await rewrapDataRowStore(db, databaseKey, spec);
      }
    }
    await rewrapMetadataStore(db, databaseKey);
    if (!v2Done) {
      await db.put('metadata', RECORD_CIPHER_V2_VERSION, RECORD_CIPHER_V2_MARKER_KEY);
    }
    if (!metaDone) {
      await db.put('metadata', METADATA_CIPHER_VERSION, METADATA_CIPHER_MARKER_KEY);
    }
  } catch (error) {
    if (!isQuotaExceededError(error)) throw error;
  }
}
