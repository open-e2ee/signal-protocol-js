import { cbc, gcm } from '@noble/ciphers/aes.js';

type AesMode = 'AES-CBC' | 'AES-GCM';

export interface CachedAesGcmCipher {
  encrypt(iv: Uint8Array, plaintext: Uint8Array, additionalData?: Uint8Array): Promise<Uint8Array>;
  decrypt(iv: Uint8Array, ciphertext: Uint8Array, additionalData?: Uint8Array): Promise<Uint8Array>;
  clear(): void;
}

/**
 * Create a reusable AES-256-GCM cipher backed by a cached Web Crypto
 * `CryptoKey` (imported once per key lifecycle) with automatic fallback to
 * Noble AES-GCM when `crypto.subtle` is absent (e.g. Hermes).
 */
export function createCachedAesGcmCipher(key: Uint8Array): CachedAesGcmCipher {
  if (key.length !== 32) {
    throw new Error(`AES-GCM requires a 32-byte key, got ${key.length}`);
  }
  const keyCopy = new Uint8Array(key);
  let cleared = false;
  let cachedSubtle: SubtleCrypto | undefined;
  let cachedCryptoKeyPromise: Promise<CryptoKey> | null = null;

  const ensureActive = () => {
    if (cleared) throw new Error('Cached AES-GCM cipher has been cleared');
  };

  const getCryptoKey = (subtle: SubtleCrypto): Promise<CryptoKey> => {
    if (cachedCryptoKeyPromise && cachedSubtle === subtle) {
      return cachedCryptoKeyPromise;
    }
    cachedSubtle = subtle;
    cachedCryptoKeyPromise = subtle.importKey(
      'raw',
      keyCopy as Uint8Array<ArrayBuffer>,
      { name: 'AES-GCM' },
      false,
      ['encrypt', 'decrypt']
    );
    return cachedCryptoKeyPromise;
  };

  const run = async (
    operation: 'encrypt' | 'decrypt',
    iv: Uint8Array,
    data: Uint8Array,
    additionalData?: Uint8Array
  ): Promise<Uint8Array> => {
    ensureActive();
    if (iv.length !== 12) {
      throw new Error(`AES-GCM requires a 12-byte IV, got ${iv.length}`);
    }
    if (operation === 'decrypt' && data.length < 16) {
      throw new Error(
        `AES-GCM ciphertext must include a 16-byte authentication tag, got ${data.length}`
      );
    }

    const subtle = globalThis.crypto?.subtle;
    if (subtle) {
      const cryptoKey = await getCryptoKey(subtle);
      const params: AesGcmParams =
        additionalData === undefined
          ? { name: 'AES-GCM', iv: iv as Uint8Array<ArrayBuffer>, tagLength: 128 }
          : {
              name: 'AES-GCM',
              iv: iv as Uint8Array<ArrayBuffer>,
              tagLength: 128,
              additionalData: additionalData as Uint8Array<ArrayBuffer>,
            };
      return new Uint8Array(
        await subtle[operation](params, cryptoKey, data as Uint8Array<ArrayBuffer>)
      );
    }

    return gcm(keyCopy, iv, additionalData)[operation](data);
  };

  return {
    encrypt: (iv, plaintext, additionalData) => run('encrypt', iv, plaintext, additionalData),
    decrypt: (iv, ciphertext, additionalData) => run('decrypt', iv, ciphertext, additionalData),
    clear() {
      cleared = true;
      keyCopy.fill(0);
      cachedCryptoKeyPromise = null;
      cachedSubtle = undefined;
    },
  };
}

/** Use Web Crypto when available. Hermes uses the existing Noble AES implementation. */
async function transform(
  operation: 'encrypt' | 'decrypt',
  mode: AesMode,
  key: Uint8Array,
  iv: Uint8Array,
  data: Uint8Array,
  additionalData?: Uint8Array
): Promise<Uint8Array> {
  if (key.length !== 32) {
    throw new Error(`${mode} requires a 32-byte key, got ${key.length}`);
  }
  const expectedIvLength = mode === 'AES-GCM' ? 12 : 16;
  if (iv.length !== expectedIvLength) {
    throw new Error(`${mode} requires a ${expectedIvLength}-byte IV, got ${iv.length}`);
  }
  if (operation === 'decrypt' && mode === 'AES-GCM' && data.length < 16) {
    throw new Error(`AES-GCM ciphertext must include a 16-byte authentication tag, got ${data.length}`);
  }

  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    const cryptoKey = await subtle.importKey('raw', key as Uint8Array<ArrayBuffer>, { name: mode }, false, [operation]);
    const params = {
      name: mode,
      iv: iv as Uint8Array<ArrayBuffer>,
      ...(mode === 'AES-GCM' ? {
        tagLength: 128,
        ...(additionalData === undefined ? {} : { additionalData: additionalData as Uint8Array<ArrayBuffer> }),
      } : {}),
    };
    return new Uint8Array(await subtle[operation](params, cryptoKey, data as Uint8Array<ArrayBuffer>));
  }

  const cipher = mode === 'AES-GCM' ? gcm(key, iv, additionalData) : cbc(key, iv);
  return cipher[operation](data);
}

export function encryptAes(mode: AesMode, key: Uint8Array, iv: Uint8Array, plaintext: Uint8Array, additionalData?: Uint8Array): Promise<Uint8Array> {
  return transform('encrypt', mode, key, iv, plaintext, additionalData);
}

export function decryptAes(mode: AesMode, key: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array, additionalData?: Uint8Array): Promise<Uint8Array> {
  return transform('decrypt', mode, key, iv, ciphertext, additionalData);
}
