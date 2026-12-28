/**
 * Eager, resumable KeyValue store upgrade to Format v2 + RecordCipher v2 AAD
 * with OS-vault-backed sealing (closing H19 against a KV backend attacker).
 *
 * Crash & rollback ordering contract:
 * 1. Write `@signal:format_version = '2'` BEFORE the first v2 record or OTK
 *    migration so a mid-rewrap crash rolled back to `15.4.0` immediately
 *    writes v2 + per-key OTKs, and `15.3.1` fails closed deleting zero rows.
 * 2. Migrate legacy OTK mega-blobs atomically into `<blobKey>:k:<keyId>` v2
 *    slots inside one `atomicWrite` with `check` preconditions.
 * 3. Rewrap every remaining v1 encrypted record, receive-work envelope, and
 *    clear/v1 metadata entry into v2 with key-bound AAD using CAS checks
 *    (re-encoding sessions with `uint8array_b64`).
 * 4. Write `@signal:metadata-cipher-version = '1'` and persist the seal flag
 *    `signal_kv_cipher_v2_sealed` inside the OS secret vault ONLY after all
 *    rewraps succeed with zero quota failures.
 *
 * Once sealed in the OS secret vault, v1 ciphertexts and clear metadata are
 * strictly rejected even if an attacker deletes `@signal:format_version` or
 * `@signal:metadata-cipher-version` from the KV backend.
 */

import type { SignalProtocolLocalSecretVault } from '../../../types/api';
import { isQuotaExceededError } from '../quota-error';
import {
  decryptKvMetadata,
  decryptKvRecord,
  encryptKvMetadataV2,
  encryptKvRecordV2,
  KV_METADATA_V2_PREFIX,
  KV_RECORD_V2_PREFIX,
} from '../record-cipher';
import { deserializeSessionRecord, serializeSessionRecord } from '../session-codec';
import {
  KV_FORMAT_VERSION_KEY,
  writeKvVaultSealState,
} from './atomic-updates';
import { kvOtkEntryKey } from './otk-format';
import type { KeyValueOperation, KeyValueStorage } from './storage';

const STORE_KEY_PREFIX = '@signal:';
const METADATA_VALUE_PREFIX = '@signal:metadata:value:';
const METADATA_CIPHER_MARKER = '@signal:metadata-cipher-version';
const METADATA_CIPHER_VERSION = '1';
const RECEIVE_WORK_PREFIX = '@signal:receive-work:';
const SESSION_PREFIX = '@signal:sessions:';

const LEGACY_OTK_BLOB_KEYS = [
  '@signal:prekeys:one-time:aci',
  '@signal:prekeys:one-time:pni',
  '@signal:prekeys:kem-one-time:aci',
  '@signal:prekeys:kem-one-time:pni',
] as const;

const DIRECTLY_ENCRYPTED_PREFIXES = [
  '@signal:identity:keyPair:',
  '@signal:contacts:v1:',
  '@signal:prekeys:',
  '@signal:sesame:user:',
  '@signal:sender-key-record:',
  '@signal:skipped-sender-key:',
  '@signal:message-record:',
  '@signal:send-log:payload:',
  '@signal:send-log:job:',
  '@signal:sk-handoff:',
] as const;

const MAX_MIGRATION_CAS_ATTEMPTS = 16;

function isDirectlyEncryptedRecordKey(key: string): boolean {
  return DIRECTLY_ENCRYPTED_PREFIXES.some((prefix) => key.startsWith(prefix));
}

/** Ensure `@signal:format_version = '2'` is persisted before any v2 write. */
export async function ensureKvFormatVersion2(backend: KeyValueStorage): Promise<void> {
  if ((await backend.getItem(KV_FORMAT_VERSION_KEY)) === '2') return;
  await backend.setItem(KV_FORMAT_VERSION_KEY, '2');
}

function reencodeSessionIfCurrent(plaintext: string): string {
  try {
    const parsed = deserializeSessionRecord(plaintext);
    return serializeSessionRecord(parsed, { binaryEncoding: 'uint8array_b64' });
  } catch {
    return plaintext;
  }
}

async function migrateLegacyOtkBlobToPerKey(
  backend: KeyValueStorage,
  databaseKey: Uint8Array,
  blobKey: string
): Promise<void> {
  for (let attempt = 0; attempt < MAX_MIGRATION_CAS_ATTEMPTS; attempt += 1) {
    const legacyRaw = await backend.getItem(blobKey);
    if (legacyRaw === null) return;
    const plaintext = await decryptKvRecord(databaseKey, 'kv', blobKey, legacyRaw, {
      rejectV1: false,
    });
    const prekeys = JSON.parse(plaintext) as Array<{ keyId: number }>;
    const ops: KeyValueOperation[] = [
      { type: 'check', key: blobKey, expectedValue: legacyRaw },
    ];
    for (const pk of prekeys) {
      const entryKey = kvOtkEntryKey(blobKey, pk.keyId);
      const existing = await backend.getItem(entryKey);
      if (existing !== null) continue;
      ops.push({ type: 'check', key: entryKey, expectedValue: null });
      ops.push({
        type: 'set',
        key: entryKey,
        value: await encryptKvRecordV2(databaseKey, 'kv', entryKey, JSON.stringify(pk)),
      });
    }
    ops.push({ type: 'remove', key: blobKey });
    try {
      await backend.atomicWrite(ops);
      return;
    } catch (error) {
      if (isQuotaExceededError(error)) throw error;
      if ((await backend.getItem(blobKey)) === legacyRaw) throw error;
    }
  }
}

async function rewrapDirectRecordKey(
  backend: KeyValueStorage,
  databaseKey: Uint8Array,
  key: string
): Promise<void> {
  const stored = await backend.getItem(key);
  if (stored === null || stored.startsWith(KV_RECORD_V2_PREFIX)) return;
  const decrypted = await decryptKvRecord(databaseKey, 'kv', key, stored, { rejectV1: false });
  const sealed = await encryptKvRecordV2(databaseKey, 'kv', key, decrypted);
  try {
    await backend.atomicWrite([
      { type: 'check', key, expectedValue: stored },
      { type: 'set', key, value: sealed },
    ]);
  } catch (error) {
    if (isQuotaExceededError(error) || (await backend.getItem(key)) === stored) throw error;
  }
}

async function rewrapSessionEnvelopeKey(
  backend: KeyValueStorage,
  databaseKey: Uint8Array,
  key: string
): Promise<void> {
  const stored = await backend.getItem(key);
  if (stored === null) return;
  const envelope = JSON.parse(stored) as { data?: unknown } & Record<string, unknown>;
  if (typeof envelope.data !== 'string' || envelope.data.startsWith(KV_RECORD_V2_PREFIX)) return;
  const decrypted = await decryptKvRecord(databaseKey, 'kv', key, envelope.data, {
    rejectV1: false,
  });
  const nextPlaintext = reencodeSessionIfCurrent(decrypted);
  const nextEnvelope = JSON.stringify({
    ...envelope,
    data: await encryptKvRecordV2(databaseKey, 'kv', key, nextPlaintext),
  });
  try {
    await backend.atomicWrite([
      { type: 'check', key, expectedValue: stored },
      { type: 'set', key, value: nextEnvelope },
    ]);
  } catch (error) {
    if (isQuotaExceededError(error) || (await backend.getItem(key)) === stored) throw error;
  }
}

async function rewrapReceiveWorkKey(
  backend: KeyValueStorage,
  databaseKey: Uint8Array,
  key: string
): Promise<void> {
  const stored = await backend.getItem(key);
  if (stored === null) return;
  const envelope = JSON.parse(stored) as { data?: unknown } & Record<string, unknown>;
  if (typeof envelope.data !== 'string' || envelope.data.startsWith(KV_RECORD_V2_PREFIX)) return;
  const decrypted = await decryptKvRecord(databaseKey, 'kv', key, envelope.data, {
    rejectV1: false,
  });
  const nextEnvelope = JSON.stringify({
    ...envelope,
    data: await encryptKvRecordV2(databaseKey, 'kv', key, decrypted),
  });
  try {
    await backend.atomicWrite([
      { type: 'check', key, expectedValue: stored },
      { type: 'set', key, value: nextEnvelope },
    ]);
  } catch (error) {
    if (isQuotaExceededError(error) || (await backend.getItem(key)) === stored) throw error;
  }
}

async function rewrapMetadataKey(
  backend: KeyValueStorage,
  databaseKey: Uint8Array,
  key: string
): Promise<void> {
  const stored = await backend.getItem(key);
  if (stored === null || stored.startsWith(KV_METADATA_V2_PREFIX)) return;
  let plaintext: string | null;
  try {
    plaintext = await decryptKvMetadata(databaseKey, key, stored, { rejectV1: false });
  } catch {
    // Leave corrupt encrypted legacy metadata untouched so its read fails closed.
    return;
  }
  if (plaintext === null) return;
  const sealed = await encryptKvMetadataV2(databaseKey, key, plaintext);
  try {
    await backend.atomicWrite([
      { type: 'check', key, expectedValue: stored },
      { type: 'set', key, value: sealed },
    ]);
  } catch (error) {
    if (isQuotaExceededError(error) || (await backend.getItem(key)) === stored) throw error;
  }
}

export interface KvUpgradeResult {
  readonly vaultSealed: boolean;
  readonly formatVersionWritten: boolean;
}

/**
 * Run the eager, resumable KV v2 upgrade + OS vault seal on open.
 *
 * - On an already-sealed store, never decrypts v1 or re-runs v1 rewrap, and
 *   restores `@signal:format_version = '2'` if store rows exist without it.
 * - On an empty fresh store, seals the vault immediately without writing to
 *   the backend (the first write persists `@signal:format_version = '2'`
 *   before writing any v2 row).
 * - On a non-empty unsealed store, writes `@signal:format_version = '2'`
 *   first, migrates OTK mega-blobs atomically, rewraps all remaining records
 *   and metadata to v2, writes `@signal:metadata-cipher-version = '1'`, and
 *   seals the OS vault last.
 */
export async function upgradeKvStoreToV2(
  backend: KeyValueStorage,
  vault: SignalProtocolLocalSecretVault,
  databaseKey: Uint8Array,
  vaultSealed: boolean,
  observedFormatVersion: number
): Promise<KvUpgradeResult> {
  const allStoreKeys = (await backend.getAllKeys()).filter((key) =>
    key.startsWith(STORE_KEY_PREFIX)
  );

  if (vaultSealed) {
    let formatVersionWritten = observedFormatVersion >= 2;
    if (allStoreKeys.length > 0 && !formatVersionWritten) {
      await ensureKvFormatVersion2(backend);
      formatVersionWritten = true;
    }
    const hasMetadata = allStoreKeys.some((key) => key.startsWith(METADATA_VALUE_PREFIX));
    if (hasMetadata && (await backend.getItem(METADATA_CIPHER_MARKER)) !== METADATA_CIPHER_VERSION) {
      await backend.setItem(METADATA_CIPHER_MARKER, METADATA_CIPHER_VERSION);
    }
    return { vaultSealed: true, formatVersionWritten };
  }

  if (allStoreKeys.length === 0) {
    await writeKvVaultSealState(vault);
    return { vaultSealed: true, formatVersionWritten: false };
  }

  let formatVersionWritten = observedFormatVersion >= 2;
  try {
    if (!formatVersionWritten) {
      await ensureKvFormatVersion2(backend);
      formatVersionWritten = true;
    }

    for (const blobKey of LEGACY_OTK_BLOB_KEYS) {
      if (allStoreKeys.includes(blobKey)) {
        await migrateLegacyOtkBlobToPerKey(backend, databaseKey, blobKey);
      }
    }

    let hasMetadata = false;
    for (const key of allStoreKeys) {
      if ((LEGACY_OTK_BLOB_KEYS as readonly string[]).includes(key)) continue;
      if (key.startsWith(METADATA_VALUE_PREFIX)) {
        hasMetadata = true;
        await rewrapMetadataKey(backend, databaseKey, key);
      } else if (key.startsWith(SESSION_PREFIX)) {
        await rewrapSessionEnvelopeKey(backend, databaseKey, key);
      } else if (key.startsWith(RECEIVE_WORK_PREFIX)) {
        await rewrapReceiveWorkKey(backend, databaseKey, key);
      } else if (isDirectlyEncryptedRecordKey(key)) {
        await rewrapDirectRecordKey(backend, databaseKey, key);
      }
    }

    if (hasMetadata && (await backend.getItem(METADATA_CIPHER_MARKER)) !== METADATA_CIPHER_VERSION) {
      await backend.setItem(METADATA_CIPHER_MARKER, METADATA_CIPHER_VERSION);
    }

    await writeKvVaultSealState(vault);
    return { vaultSealed: true, formatVersionWritten };
  } catch (error) {
    if (isQuotaExceededError(error)) {
      return { vaultSealed: false, formatVersionWritten };
    }
    throw error;
  }
}
