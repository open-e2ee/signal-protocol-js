/**
 * Dual-format one-time prekey (OTK) storage helpers for `KeyValueSignalProtocolStore`.
 *
 * - Legacy v1 format stores all EC or KEM OTKs for an identity in a single
 *   JSON array mega-blob (`@signal:prekeys:oneTime:<it>` /
 *   `@signal:prekeys:kemOneTime:<it>`).
 * - Upgraded v2 format stores each OTK under its own per-key slot
 *   (`<blobKey>:k:<keyId>`), enabling O(1) atomic consume/refill without
 *   rewriting the entire prekey array.
 *
 * Readers merge both layouts transparently so interrupted upgrades and
 * `15.5.0 -> 15.4.0 -> 15.5.0` rollbacks remain lossless. Writers choose the
 * layout based on the store's observed format state (`useV2`).
 */

import { casUpdateJsonArray } from './atomic-updates';
import type { KeyValueOperation, KeyValueStorage } from './storage';

export {};

export interface KeyValueKeyedCipher {
  encrypt(plaintext: string, key: string): Promise<string>;
  decrypt(encrypted: string, key: string): Promise<string>;
}

/** Storage key for an individual v2 per-key OTK entry. */
export function kvOtkEntryKey(blobKey: string, keyId: number): string {
  return `${blobKey}:k:${keyId}`;
}

/** Prefix matching all v2 per-key OTK entries for one `(kind, identityType)`. */
export function kvOtkEntryPrefix(blobKey: string): string {
  return `${blobKey}:k:`;
}

/** Read all OTKs from both legacy mega-blob and v2 per-key entries (per-key wins on duplicate). */
export async function readKvOneTimePreKeys<T extends { keyId: number }>(
  backend: KeyValueStorage,
  blobKey: string,
  cipher: KeyValueKeyedCipher
): Promise<T[]> {
  const byId = new Map<number, T>();
  const legacyRaw = await backend.getItem(blobKey);
  if (legacyRaw) {
    const legacy = JSON.parse(await cipher.decrypt(legacyRaw, blobKey)) as T[];
    for (const pk of legacy) byId.set(pk.keyId, pk);
  }
  const prefix = kvOtkEntryPrefix(blobKey);
  const allKeys = await backend.getAllKeys();
  for (const key of allKeys) {
    if (!key.startsWith(prefix)) continue;
    const raw = await backend.getItem(key);
    if (!raw) continue;
    const pk = JSON.parse(await cipher.decrypt(raw, key)) as T;
    byId.set(pk.keyId, pk);
  }
  return Array.from(byId.values());
}

/** Look up a single OTK by ID (O(1) per-key check before legacy mega-blob fallback). */
export async function readKvOneTimePreKeyById<T extends { keyId: number }>(
  backend: KeyValueStorage,
  blobKey: string,
  keyId: number,
  cipher: KeyValueKeyedCipher
): Promise<T | null> {
  const entryKey = kvOtkEntryKey(blobKey, keyId);
  const perKeyRaw = await backend.getItem(entryKey);
  if (perKeyRaw) {
    return JSON.parse(await cipher.decrypt(perKeyRaw, entryKey)) as T;
  }
  const legacyRaw = await backend.getItem(blobKey);
  if (!legacyRaw) return null;
  const legacy = JSON.parse(await cipher.decrypt(legacyRaw, blobKey)) as T[];
  return legacy.find((pk) => pk.keyId === keyId) ?? null;
}

/** Count OTKs; avoids decrypting individual keys when no legacy mega-blob exists. */
export async function countKvOneTimePreKeys<T extends { keyId: number }>(
  backend: KeyValueStorage,
  blobKey: string,
  cipher: KeyValueKeyedCipher
): Promise<number> {
  const legacyRaw = await backend.getItem(blobKey);
  if (!legacyRaw) {
    const prefix = kvOtkEntryPrefix(blobKey);
    const allKeys = await backend.getAllKeys();
    let count = 0;
    for (const key of allKeys) {
      if (key.startsWith(prefix)) count += 1;
    }
    return count;
  }
  return (await readKvOneTimePreKeys<T>(backend, blobKey, cipher)).length;
}

/** Store OTKs using per-key slots on v2 stores or legacy CAS mega-blob on v1 stores. */
export async function storeKvOneTimePreKeys<T extends { keyId: number }>(
  backend: KeyValueStorage,
  blobKey: string,
  prekeys: readonly T[],
  useV2: boolean,
  cipher: KeyValueKeyedCipher
): Promise<void> {
  if (!useV2) {
    await casUpdateJsonArray<T>(
      backend,
      blobKey,
      {
        decrypt: (e) => cipher.decrypt(e, blobKey),
        encrypt: (p) => cipher.encrypt(p, blobKey),
      },
      (existing) => [...existing, ...prekeys]
    );
    return;
  }
  if (prekeys.length === 0) return;
  const operations: KeyValueOperation[] = [];
  for (const pk of prekeys) {
    const entryKey = kvOtkEntryKey(blobKey, pk.keyId);
    operations.push({
      type: 'set',
      key: entryKey,
      value: await cipher.encrypt(JSON.stringify(pk), entryKey),
    });
  }
  await backend.atomicWrite(operations);
}

/** Remove one OTK from per-key slot and (if present) legacy mega-blob. */
export async function removeKvOneTimePreKey<T extends { keyId: number }>(
  backend: KeyValueStorage,
  blobKey: string,
  keyId: number,
  cipher: KeyValueKeyedCipher
): Promise<void> {
  await backend.removeItem(kvOtkEntryKey(blobKey, keyId));
  const legacyRaw = await backend.getItem(blobKey);
  if (legacyRaw !== null) {
    await casUpdateJsonArray<T>(
      backend,
      blobKey,
      {
        decrypt: (e) => cipher.decrypt(e, blobKey),
        encrypt: (p) => cipher.encrypt(p, blobKey),
      },
      (existing) => existing.filter((pk) => pk.keyId !== keyId)
    );
  }
}

/**
 * Prepare atomic `commitSessionTrust` check+consume operations for one OTK.
 * Consumes a v2 per-key slot in O(1) when present, otherwise falls back to
 * CAS-updating the legacy mega-blob (throwing if the key is missing from both).
 */
export async function prepareKvOtkConsumeOps<T extends { keyId: number }>(
  backend: KeyValueStorage,
  blobKey: string,
  keyId: number,
  label: 'EC' | 'KEM',
  cipher: KeyValueKeyedCipher
): Promise<KeyValueOperation[]> {
  const entryKey = kvOtkEntryKey(blobKey, keyId);
  const perKeyRaw = await backend.getItem(entryKey);
  if (perKeyRaw !== null) {
    // Authenticate the slot before consuming it so tampered/corrupt slots fail closed.
    await cipher.decrypt(perKeyRaw, entryKey);
    return [
      { type: 'check', key: entryKey, expectedValue: perKeyRaw },
      { type: 'remove', key: entryKey },
    ];
  }
  const legacyRaw = await backend.getItem(blobKey);
  const legacy = legacyRaw
    ? (JSON.parse(await cipher.decrypt(legacyRaw, blobKey)) as T[])
    : [];
  if (!legacy.some((pk) => pk.keyId === keyId)) {
    throw new Error(`Atomic session/trust commit cannot consume a missing ${label} one-time prekey`);
  }
  return [
    { type: 'check', key: blobKey, expectedValue: legacyRaw },
    {
      type: 'set',
      key: blobKey,
      value: await cipher.encrypt(
        JSON.stringify(legacy.filter((pk) => pk.keyId !== keyId)),
        blobKey
      ),
    },
  ];
}

/** Collect all OTK storage keys (legacy mega-blob + all v2 per-key slots) for deletion. */
export async function collectKvOtkKeysToDelete(
  backend: KeyValueStorage,
  blobKey: string
): Promise<string[]> {
  const prefix = kvOtkEntryPrefix(blobKey);
  const allKeys = await backend.getAllKeys();
  const keys: string[] = [blobKey];
  for (const key of allKeys) {
    if (key.startsWith(prefix)) keys.push(key);
  }
  return keys;
}
