/**
 * Key-Value PreKey Storage
 *
 * Owns EC signed prekeys, per-key EC/KEM one-time prekeys (`./otk-format.ts`),
 * Kyber last-resort prekeys, max-ID queries, and prekey cleanup on KV backends.
 */

import type {
  EcOneTimePreKey,
  EcSignedPreKey,
  IdentityType,
  KemOneTimePreKey,
  KyberPreKey,
} from '../../../keys';
import { MAX_UNACKNOWLEDGED_SESSION_AGE_MS } from '../../../types/protocol-config';
import {
  createKyberPreKeyInstanceId,
  createKyberPreKeyState,
  getCurrentKyberPreKey,
  getRetainedKyberPreKey,
  recordKyberPreKeyUseById,
  retainKyberPreKey,
  type RetainedKyberPreKey,
  type StoredKyberPreKeyState,
} from '../kyber-prekey-lifecycle';
import { casUpdateJsonArray } from './atomic-updates';
import {
  getEcOneTimePreKeyStorageKey,
  getKemOneTimePreKeyStorageKey,
  getKyberPreKeyStorageKey,
  getSignedPreKeyStorageKey,
  STORAGE_KEYS,
} from './keys';
import {
  collectKvOtkKeysToDelete,
  countKvOneTimePreKeys,
  readKvOneTimePreKeyById,
  readKvOneTimePreKeys,
  removeKvOneTimePreKey,
  storeKvOneTimePreKeys,
} from './otk-format';
import type { KeyValueStorage } from './storage';

export interface KvPreKeyHost {
  readonly storageBackend: KeyValueStorage;
  readonly useV2Format: boolean;
  ensureInitialized(): void;
  encrypt(plaintext: string, key: string): Promise<string>;
  decrypt(encrypted: string, key: string): Promise<string>;
  keyedCipher(): {
    encrypt(plaintext: string, key: string): Promise<string>;
    decrypt(encrypted: string, key: string): Promise<string>;
  };
}

export class KeyValuePreKeys {
  constructor(private readonly host: KvPreKeyHost) {}

  async storeEcSignedPreKey(
    signedPreKey: EcSignedPreKey,
    identityType: IdentityType
  ): Promise<void> {
    this.host.ensureInitialized();
    const key = getSignedPreKeyStorageKey(identityType);
    const cipher = {
      decrypt: (e: string) => this.host.decrypt(e, key),
      encrypt: (p: string) => this.host.encrypt(p, key),
    };
    await casUpdateJsonArray<EcSignedPreKey>(this.host.storageBackend, key, cipher, (all) => {
      const next = all.slice();
      const idx = next.findIndex((k) => k.keyId === signedPreKey.keyId);
      if (idx >= 0) next[idx] = signedPreKey;
      else next.push(signedPreKey);
      const cutoff = Date.now() - MAX_UNACKNOWLEDGED_SESSION_AGE_MS;
      const newest = next.reduce((a, b) => (a.keyId > b.keyId ? a : b));
      return next.filter((k) => k.keyId === newest.keyId || (k.timestamp && k.timestamp > cutoff));
    });
  }

  async getEcSignedPreKey(
    keyId: number | undefined,
    identityType: IdentityType
  ): Promise<EcSignedPreKey | null> {
    this.host.ensureInitialized();
    const allPrekeys = await this.getAllEcSignedPreKeys(identityType);
    if (allPrekeys.length === 0) return null;
    if (keyId !== undefined) {
      return allPrekeys.find((k) => k.keyId === keyId) ?? null;
    }
    return allPrekeys.reduce((latest, current) =>
      current.keyId > latest.keyId ? current : latest
    );
  }

  async getAllEcSignedPreKeys(identityType: IdentityType): Promise<EcSignedPreKey[]> {
    this.host.ensureInitialized();
    const key = getSignedPreKeyStorageKey(identityType);
    const encrypted = await this.host.storageBackend.getItem(key);
    return encrypted ? JSON.parse(await this.host.decrypt(encrypted, key)) : [];
  }

  async removeEcSignedPreKey(keyId: number, identityType: IdentityType): Promise<void> {
    this.host.ensureInitialized();
    const key = getSignedPreKeyStorageKey(identityType);
    const cipher = {
      decrypt: (e: string) => this.host.decrypt(e, key),
      encrypt: (p: string) => this.host.encrypt(p, key),
    };
    await casUpdateJsonArray<EcSignedPreKey>(this.host.storageBackend, key, cipher, (all) =>
      all.filter((k) => k.keyId !== keyId)
    );
  }

  async storeEcOneTimePreKeys(
    prekeys: EcOneTimePreKey[],
    identityType: IdentityType
  ): Promise<void> {
    this.host.ensureInitialized();
    await storeKvOneTimePreKeys(
      this.host.storageBackend,
      getEcOneTimePreKeyStorageKey(identityType),
      prekeys,
      this.host.useV2Format,
      this.host.keyedCipher()
    );
  }

  async getEcOneTimePreKeys(identityType: IdentityType): Promise<EcOneTimePreKey[]> {
    this.host.ensureInitialized();
    return readKvOneTimePreKeys<EcOneTimePreKey>(
      this.host.storageBackend,
      getEcOneTimePreKeyStorageKey(identityType),
      this.host.keyedCipher()
    );
  }

  async removeEcOneTimePreKey(preKeyId: number, identityType: IdentityType): Promise<void> {
    this.host.ensureInitialized();
    await removeKvOneTimePreKey<EcOneTimePreKey>(
      this.host.storageBackend,
      getEcOneTimePreKeyStorageKey(identityType),
      preKeyId,
      this.host.keyedCipher()
    );
  }

  async storeKyberPreKey(kyberPreKey: KyberPreKey, identityType: IdentityType): Promise<void> {
    this.host.ensureInitialized();
    const storageKey = getKyberPreKeyStorageKey(identityType);
    const stored = await this.host.storageBackend.getItem(storageKey);
    const state = stored
      ? (JSON.parse(await this.host.decrypt(stored, storageKey)) as StoredKyberPreKeyState)
      : createKyberPreKeyState();
    const instanceId = await createKyberPreKeyInstanceId();
    if (!retainKyberPreKey(state, kyberPreKey, identityType, Date.now(), instanceId)) return;
    await this.host.storageBackend.atomicWrite([
      { type: 'check', key: storageKey, expectedValue: stored },
      { type: 'set', key: storageKey, value: await this.host.encrypt(JSON.stringify(state), storageKey) },
    ]);
  }

  async getKyberPreKey(identityType: IdentityType): Promise<KyberPreKey | null> {
    this.host.ensureInitialized();
    const key = getKyberPreKeyStorageKey(identityType);
    const encrypted = await this.host.storageBackend.getItem(key);
    return encrypted
      ? getCurrentKyberPreKey(JSON.parse(await this.host.decrypt(encrypted, key)) as StoredKyberPreKeyState)
      : null;
  }

  async getKyberPreKeyById(
    keyId: number,
    identityType: IdentityType
  ): Promise<RetainedKyberPreKey | null> {
    this.host.ensureInitialized();
    const key = getKyberPreKeyStorageKey(identityType);
    const encrypted = await this.host.storageBackend.getItem(key);
    return encrypted
      ? getRetainedKyberPreKey(
          JSON.parse(await this.host.decrypt(encrypted, key)) as StoredKyberPreKeyState,
          keyId
        )
      : null;
  }

  async markKyberPreKeyUsed(
    kyberPreKeyId: number,
    signedPreKeyId: number,
    baseKeyBytes: Uint8Array,
    identityType: IdentityType
  ): Promise<void> {
    this.host.ensureInitialized();
    const storageKey = getKyberPreKeyStorageKey(identityType);
    const stored = await this.host.storageBackend.getItem(storageKey);
    const state = stored
      ? (JSON.parse(await this.host.decrypt(stored, storageKey)) as StoredKyberPreKeyState)
      : null;
    recordKyberPreKeyUseById(state, identityType, { kyberPreKeyId, signedPreKeyId, baseKeyBytes });
    await this.host.storageBackend.atomicWrite([
      { type: 'check', key: storageKey, expectedValue: stored },
      { type: 'set', key: storageKey, value: await this.host.encrypt(JSON.stringify(state), storageKey) },
    ]);
  }

  async storeKemOneTimePreKeys(
    prekeys: KemOneTimePreKey[],
    identityType: IdentityType
  ): Promise<void> {
    this.host.ensureInitialized();
    await storeKvOneTimePreKeys(
      this.host.storageBackend,
      getKemOneTimePreKeyStorageKey(identityType),
      prekeys,
      this.host.useV2Format,
      this.host.keyedCipher()
    );
  }

  async getKemOneTimePreKeys(identityType: IdentityType): Promise<KemOneTimePreKey[]> {
    this.host.ensureInitialized();
    return readKvOneTimePreKeys<KemOneTimePreKey>(
      this.host.storageBackend,
      getKemOneTimePreKeyStorageKey(identityType),
      this.host.keyedCipher()
    );
  }

  async getKemOneTimePreKey(
    keyId: number,
    identityType: IdentityType
  ): Promise<KemOneTimePreKey | null> {
    this.host.ensureInitialized();
    return readKvOneTimePreKeyById<KemOneTimePreKey>(
      this.host.storageBackend,
      getKemOneTimePreKeyStorageKey(identityType),
      keyId,
      this.host.keyedCipher()
    );
  }

  async removeKemOneTimePreKey(keyId: number, identityType: IdentityType): Promise<void> {
    this.host.ensureInitialized();
    await removeKvOneTimePreKey<KemOneTimePreKey>(
      this.host.storageBackend,
      getKemOneTimePreKeyStorageKey(identityType),
      keyId,
      this.host.keyedCipher()
    );
  }

  async getKemOneTimePreKeyCount(identityType: IdentityType): Promise<number> {
    this.host.ensureInitialized();
    return countKvOneTimePreKeys<KemOneTimePreKey>(
      this.host.storageBackend,
      getKemOneTimePreKeyStorageKey(identityType),
      this.host.keyedCipher()
    );
  }

  async getEcSignedPreKeyMaxId(identityType: IdentityType): Promise<number> {
    const prekeys = await this.getAllEcSignedPreKeys(identityType);
    return prekeys.reduce((max, prekey) => Math.max(max, prekey.keyId), 0);
  }

  async getKyberPreKeyMaxId(identityType: IdentityType): Promise<number> {
    this.host.ensureInitialized();
    const key = getKyberPreKeyStorageKey(identityType);
    const stored = await this.host.storageBackend.getItem(key);
    if (!stored) return 0;
    const state = JSON.parse(await this.host.decrypt(stored, key)) as StoredKyberPreKeyState;
    return Object.keys(state.instances).reduce((max, id) => Math.max(max, Number(id)), 0);
  }

  async deleteAllPreKeys(identityType: IdentityType): Promise<{
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
  }> {
    this.host.ensureInitialized();
    const signedPreKeys = await this.getAllEcSignedPreKeys(identityType);
    const ecOneTimePreKeys = await this.getEcOneTimePreKeys(identityType);
    const kyberKey = getKyberPreKeyStorageKey(identityType);
    const kyberStateValue = await this.host.storageBackend.getItem(kyberKey);
    const kyberPreKeyCount = kyberStateValue
      ? Object.keys(
          (JSON.parse(await this.host.decrypt(kyberStateValue, kyberKey)) as StoredKyberPreKeyState)
            .instances
        ).length
      : 0;
    const kemOneTimePreKeys = await this.getKemOneTimePreKeys(identityType);
    const ecKeys = await collectKvOtkKeysToDelete(
      this.host.storageBackend,
      getEcOneTimePreKeyStorageKey(identityType)
    );
    const kemKeys = await collectKvOtkKeysToDelete(
      this.host.storageBackend,
      getKemOneTimePreKeyStorageKey(identityType)
    );

    await this.host.storageBackend.removeMany([
      getSignedPreKeyStorageKey(identityType),
      kyberKey,
      ...ecKeys,
      ...kemKeys,
    ]);

    const allKeys = await this.host.storageBackend.getAllKeys();
    const kyberUsageKeys = allKeys.filter((key) =>
      key.startsWith(`${STORAGE_KEYS.PREKEY_PREFIX}kyber-usage:${identityType}:`)
    );
    if (kyberUsageKeys.length > 0) {
      await this.host.storageBackend.removeMany(kyberUsageKeys);
    }

    return {
      ecSignedPreKeys: signedPreKeys.length,
      ecOneTimePreKeys: ecOneTimePreKeys.length,
      kyberPreKeys: kyberPreKeyCount,
      kemOneTimePreKeys: kemOneTimePreKeys.length,
    };
  }
}
