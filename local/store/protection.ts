/**
 * Local store protection declaration reader.
 *
 * Reads and validates the `protection` property declared by any local store
 * adapter so conformance suites and client policies share one owner without
 * pulling Layer 1 client policy into infrastructure modules.
 */

import type {
  LocalStoreAtRest,
  LocalStoreKeyCustody,
  LocalStoreProtection,
} from '../../types/api';

const AT_REST_VALUES: readonly LocalStoreAtRest[] = ['file-cipher', 'record-cipher', 'none'];
const KEY_CUSTODY_VALUES: readonly LocalStoreKeyCustody[] = [
  'os-keychain',
  'app-vault',
  'same-origin',
  'none',
];

/**
 * Read the protection that a local store declares.
 *
 * @throws Error when the store declares no protection, an unknown value, or
 *   a cipher without a key or a key without a cipher.
 */
export function readLocalStoreProtection(storage: unknown): LocalStoreProtection {
  const protection = (storage as { protection?: unknown }).protection;
  if (typeof protection !== 'object' || protection === null) {
    throw new Error(
      'The local store declares no protection. A custom store must set `protection` ' +
        'to { atRest, keyCustody }. See Content Recovery in docs/PROTOCOL_POLICY.md.'
    );
  }
  const { atRest, keyCustody } = protection as { atRest?: unknown; keyCustody?: unknown };
  if (!AT_REST_VALUES.includes(atRest as LocalStoreAtRest)) {
    throw new Error(
      `The local store declares an unknown protection.atRest value. Use one of: ${AT_REST_VALUES.join(', ')}.`
    );
  }
  if (!KEY_CUSTODY_VALUES.includes(keyCustody as LocalStoreKeyCustody)) {
    throw new Error(
      `The local store declares an unknown protection.keyCustody value. Use one of: ${KEY_CUSTODY_VALUES.join(', ')}.`
    );
  }
  if ((atRest === 'none') !== (keyCustody === 'none')) {
    throw new Error(
      'The local store declares a cipher without a key, or a key without a cipher. ' +
        'Set protection.atRest and protection.keyCustody both to none, or neither.'
    );
  }
  return Object.freeze({
    atRest: atRest as LocalStoreAtRest,
    keyCustody: keyCustody as LocalStoreKeyCustody,
  });
}
