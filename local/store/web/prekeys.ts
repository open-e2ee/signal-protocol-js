/**
 * IndexedDB PreKey Storage
 *
 * Owns EC signed prekeys, EC one-time prekeys, Kyber last-resort prekeys,
 * KEM one-time prekeys, max-ID queries, and prekey cleanup on IndexedDB.
 */

import type { IDBPDatabase } from 'idb';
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
import { encryptedRecordValuesEqual, type IdbEncryptedRecord } from '../record-cipher';
import type { SignalProtocolDBSchema } from './schema';

export interface IdbPreKeyHost {
  ensureDb(): IDBPDatabase<SignalProtocolDBSchema>;
  encrypt(plaintext: string, storeName: string, key: string): Promise<IdbEncryptedRecord>;
  decrypt(encrypted: IdbEncryptedRecord, storeName: string, key: string): Promise<string>;
}

export class IndexedDbPreKeys {
  constructor(private readonly host: IdbPreKeyHost) {}

  async storeEcSignedPreKey(
    signedPreKey: EcSignedPreKey,
    identityType: IdentityType
  ): Promise<void> {
    const db = this.host.ensureDb();
    const key = `signed:${identityType}:${signedPreKey.keyId}`;
    await db.put('prekeys', await this.host.encrypt(JSON.stringify(signedPreKey), 'prekeys', key), key);
    await this.cleanupExpiredEcSignedPreKeys(identityType);
  }

  async getEcSignedPreKey(
    keyId: number | undefined,
    identityType: IdentityType
  ): Promise<EcSignedPreKey | null> {
    const db = this.host.ensureDb();
    if (keyId !== undefined) {
      const key = `signed:${identityType}:${keyId}`;
      const encrypted = await db.get('prekeys', key);
      return encrypted ? JSON.parse(await this.host.decrypt(encrypted, 'prekeys', key)) : null;
    }
    const allPrekeys = await this.getAllEcSignedPreKeys(identityType);
    if (allPrekeys.length === 0) return null;
    return allPrekeys.reduce((latest, current) =>
      current.keyId > latest.keyId ? current : latest
    );
  }

  async getAllEcSignedPreKeys(identityType: IdentityType): Promise<EcSignedPreKey[]> {
    const db = this.host.ensureDb();
    const prefix = `signed:${identityType}:`;
    const allKeys = await db.getAllKeys('prekeys');
    const signedKeys = allKeys.filter((key) => typeof key === 'string' && key.startsWith(prefix));
    const prekeys: EcSignedPreKey[] = [];
    for (const key of signedKeys) {
      const encrypted = await db.get('prekeys', key);
      if (encrypted) {
        prekeys.push(JSON.parse(await this.host.decrypt(encrypted, 'prekeys', key)));
      }
    }
    return prekeys;
  }

  async removeEcSignedPreKey(keyId: number, identityType: IdentityType): Promise<void> {
    const db = this.host.ensureDb();
    await db.delete('prekeys', `signed:${identityType}:${keyId}`);
  }

  private async cleanupExpiredEcSignedPreKeys(identityType: IdentityType): Promise<void> {
    const allPrekeys = await this.getAllEcSignedPreKeys(identityType);
    if (allPrekeys.length <= 1) return;
    const cutoff = Date.now() - MAX_UNACKNOWLEDGED_SESSION_AGE_MS;
    const newest = allPrekeys.reduce((a, b) => (a.keyId > b.keyId ? a : b));
    for (const prekey of allPrekeys) {
      if (prekey.keyId !== newest.keyId && prekey.timestamp && prekey.timestamp < cutoff) {
        await this.removeEcSignedPreKey(prekey.keyId, identityType);
      }
    }
  }

  async storeEcOneTimePreKeys(
    prekeys: EcOneTimePreKey[],
    identityType: IdentityType
  ): Promise<void> {
    const db = this.host.ensureDb();
    for (const prekey of prekeys) {
      const key = `one-time:${identityType}:${prekey.keyId}`;
      await db.put('prekeys', await this.host.encrypt(JSON.stringify(prekey), 'prekeys', key), key);
    }
  }

  async getEcOneTimePreKeys(identityType: IdentityType): Promise<EcOneTimePreKey[]> {
    const db = this.host.ensureDb();
    const prefix = `one-time:${identityType}:`;
    const encryptedPreKeys: Array<{ key: string; encrypted: IdbEncryptedRecord }> = [];
    const tx = db.transaction('prekeys', 'readonly');
    for await (const cursor of tx.objectStore('prekeys').iterate()) {
      const key = cursor.key as string;
      if (key.startsWith(prefix)) {
        encryptedPreKeys.push({ key, encrypted: cursor.value });
      }
    }
    await tx.done;

    const prekeys: EcOneTimePreKey[] = [];
    for (const { key, encrypted } of encryptedPreKeys) {
      prekeys.push(JSON.parse(await this.host.decrypt(encrypted, 'prekeys', key)));
    }
    return prekeys;
  }

  async removeEcOneTimePreKey(preKeyId: number, identityType: IdentityType): Promise<void> {
    const db = this.host.ensureDb();
    await db.delete('prekeys', `one-time:${identityType}:${preKeyId}`);
  }

  async storeKyberPreKey(kyberPreKey: KyberPreKey, identityType: IdentityType): Promise<void> {
    const db = this.host.ensureDb();
    const storageKey = `kyber:${identityType}`;
    const stored = await db.get('prekeys', storageKey);
    const state = stored
      ? (JSON.parse(await this.host.decrypt(stored, 'prekeys', storageKey)) as StoredKyberPreKeyState)
      : createKyberPreKeyState();
    const instanceId = await createKyberPreKeyInstanceId();
    if (!retainKyberPreKey(state, kyberPreKey, identityType, Date.now(), instanceId)) return;
    const encrypted = await this.host.encrypt(JSON.stringify(state), 'prekeys', storageKey);
    const tx = db.transaction('prekeys', 'readwrite');
    const prekeys = tx.objectStore('prekeys');
    if (!encryptedRecordValuesEqual(await prekeys.get(storageKey), stored)) {
      tx.abort();
      await tx.done.catch(() => undefined);
      throw new Error('Kyber prekey state changed during immutable store');
    }
    await Promise.all([prekeys.put(encrypted, storageKey), tx.done]);
  }

  async getKyberPreKey(identityType: IdentityType): Promise<KyberPreKey | null> {
    const db = this.host.ensureDb();
    const key = `kyber:${identityType}`;
    const encrypted = await db.get('prekeys', key);
    return encrypted
      ? getCurrentKyberPreKey(
          JSON.parse(await this.host.decrypt(encrypted, 'prekeys', key)) as StoredKyberPreKeyState
        )
      : null;
  }

  async getKyberPreKeyById(
    keyId: number,
    identityType: IdentityType
  ): Promise<RetainedKyberPreKey | null> {
    const db = this.host.ensureDb();
    const key = `kyber:${identityType}`;
    const encrypted = await db.get('prekeys', key);
    return encrypted
      ? getRetainedKyberPreKey(
          JSON.parse(await this.host.decrypt(encrypted, 'prekeys', key)) as StoredKyberPreKeyState,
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
    const db = this.host.ensureDb();
    const storageKey = `kyber:${identityType}`;
    const stored = await db.get('prekeys', storageKey);
    const state = stored
      ? (JSON.parse(await this.host.decrypt(stored, 'prekeys', storageKey)) as StoredKyberPreKeyState)
      : null;
    recordKyberPreKeyUseById(state, identityType, { kyberPreKeyId, signedPreKeyId, baseKeyBytes });
    const updated = await this.host.encrypt(JSON.stringify(state), 'prekeys', storageKey);
    const tx = db.transaction('prekeys', 'readwrite');
    const prekeys = tx.objectStore('prekeys');
    if (!encryptedRecordValuesEqual(await prekeys.get(storageKey), stored)) {
      tx.abort();
      await tx.done.catch(() => undefined);
      throw new Error('Kyber prekey state changed during replay insertion');
    }
    await Promise.all([prekeys.put(updated, storageKey), tx.done]);
  }

  async storeKemOneTimePreKeys(
    prekeys: KemOneTimePreKey[],
    identityType: IdentityType
  ): Promise<void> {
    const db = this.host.ensureDb();
    for (const prekey of prekeys) {
      const key = `kem-one-time:${identityType}:${prekey.keyId}`;
      await db.put('prekeys', await this.host.encrypt(JSON.stringify(prekey), 'prekeys', key), key);
    }
  }

  async getKemOneTimePreKeys(identityType: IdentityType): Promise<KemOneTimePreKey[]> {
    const db = this.host.ensureDb();
    const prefix = `kem-one-time:${identityType}:`;
    const allKeys = await db.getAllKeys('prekeys');
    const kemKeys = allKeys.filter((key) => typeof key === 'string' && key.startsWith(prefix));
    const prekeys: KemOneTimePreKey[] = [];
    for (const key of kemKeys) {
      const encrypted = await db.get('prekeys', key);
      if (encrypted) {
        prekeys.push(JSON.parse(await this.host.decrypt(encrypted, 'prekeys', key)));
      }
    }
    return prekeys;
  }

  async getKemOneTimePreKey(
    keyId: number,
    identityType: IdentityType
  ): Promise<KemOneTimePreKey | null> {
    const db = this.host.ensureDb();
    const key = `kem-one-time:${identityType}:${keyId}`;
    const encrypted = await db.get('prekeys', key);
    return encrypted ? JSON.parse(await this.host.decrypt(encrypted, 'prekeys', key)) : null;
  }

  async removeKemOneTimePreKey(keyId: number, identityType: IdentityType): Promise<void> {
    const db = this.host.ensureDb();
    await db.delete('prekeys', `kem-one-time:${identityType}:${keyId}`);
  }

  async getKemOneTimePreKeyCount(identityType: IdentityType): Promise<number> {
    return (await this.getKemOneTimePreKeys(identityType)).length;
  }

  async getEcSignedPreKeyMaxId(identityType: IdentityType): Promise<number> {
    const prekeys = await this.getAllEcSignedPreKeys(identityType);
    return prekeys.reduce((max, prekey) => Math.max(max, prekey.keyId), 0);
  }

  async getKyberPreKeyMaxId(identityType: IdentityType): Promise<number> {
    const db = this.host.ensureDb();
    const key = `kyber:${identityType}`;
    const encrypted = await db.get('prekeys', key);
    if (!encrypted) return 0;
    const state = JSON.parse(await this.host.decrypt(encrypted, 'prekeys', key)) as StoredKyberPreKeyState;
    return Object.keys(state.instances).reduce((max, id) => Math.max(max, Number(id)), 0);
  }

  async deleteAllPreKeys(identityType: IdentityType): Promise<{
    ecSignedPreKeys: number;
    ecOneTimePreKeys: number;
    kyberPreKeys: number;
    kemOneTimePreKeys: number;
  }> {
    const db = this.host.ensureDb();
    const allKeys = await db.getAllKeys('prekeys');
    let ecSignedPreKeys = 0;
    let ecOneTimePreKeys = 0;
    let kyberPreKeys = 0;
    let kemOneTimePreKeys = 0;

    for (const rawKey of allKeys) {
      if (typeof rawKey !== 'string') continue;
      if (rawKey.startsWith(`signed:${identityType}:`)) {
        await db.delete('prekeys', rawKey);
        ecSignedPreKeys++;
      } else if (rawKey.startsWith(`one-time:${identityType}:`)) {
        await db.delete('prekeys', rawKey);
        ecOneTimePreKeys++;
      } else if (rawKey === `kyber:${identityType}`) {
        await db.delete('prekeys', rawKey);
        kyberPreKeys++;
      } else if (rawKey.startsWith(`kem-one-time:${identityType}:`)) {
        await db.delete('prekeys', rawKey);
        kemOneTimePreKeys++;
      }
    }

    const metadataKeys = await db.getAllKeys('metadata');
    for (const rawKey of metadataKeys) {
      if (typeof rawKey === 'string' && rawKey.startsWith(`kyber-used:${identityType}:`)) {
        await db.delete('metadata', rawKey);
      }
    }

    return { ecSignedPreKeys, ecOneTimePreKeys, kyberPreKeys, kemOneTimePreKeys };
  }
}
