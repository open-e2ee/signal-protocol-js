import * as SecureStore from 'expo-secure-store';

import type { SecretVaultCustody, SignalProtocolLocalSecretVault } from '../../types/api';
import { EncryptionError, EncryptionErrorCode } from '../../types/errors';
import { base64ToBytes, bytesToBase64 } from '../../encoding';
import { asBase64 } from '../../types/utils';
import { SIGNAL_PROTOCOL_SECURE_STORE_OPTIONS } from '../store/expo/secure-store-options';

function assertSecretName(name: string, operation: string): void {
  if (name.length === 0) {
    throw new EncryptionError(
      'Expo SecureStore secret name must not be empty',
      EncryptionErrorCode.KEY_STORAGE_ERROR,
      { operation }
    );
  }
}

/**
 * Expo SecureStore-backed local secret vault for tiny bootstrap secrets.
 */
export class ExpoSecureStoreSignalProtocolSecretVault implements SignalProtocolLocalSecretVault {
  /** Expo SecureStore keeps the secrets in the Keychain or the Android Keystore. */
  readonly custody: SecretVaultCustody = 'os-keychain';

  async getSecret(name: string): Promise<Uint8Array | null> {
    assertSecretName(name, 'getSecret');
    const stored = await SecureStore.getItemAsync(name, SIGNAL_PROTOCOL_SECURE_STORE_OPTIONS);
    if (stored === null) {
      return null;
    }
    try {
      return base64ToBytes(asBase64(stored));
    } catch (error) {
      throw new EncryptionError(
        'Expo SecureStore secret is not valid base64',
        EncryptionErrorCode.KEY_STORAGE_ERROR,
        { operation: 'getSecret', originalError: error as Error }
      );
    }
  }

  async setSecret(name: string, value: Uint8Array): Promise<void> {
    assertSecretName(name, 'setSecret');
    if (value.length === 0) {
      throw new EncryptionError(
        'Expo SecureStore secret value must not be empty',
        EncryptionErrorCode.KEY_STORAGE_ERROR,
        { operation: 'setSecret' }
      );
    }
    await SecureStore.setItemAsync(name, bytesToBase64(value), SIGNAL_PROTOCOL_SECURE_STORE_OPTIONS);
  }

  async deleteSecret(name: string): Promise<void> {
    assertSecretName(name, 'deleteSecret');
    await SecureStore.deleteItemAsync(name, SIGNAL_PROTOCOL_SECURE_STORE_OPTIONS);
  }
}

export { ExpoSecureStoreSignalProtocolSecretVault as SecureStoreVault };
