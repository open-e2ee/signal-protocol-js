/**
 * Device ID Helper
 *
 * Provides non-hook access to device ID for use in classes and utilities.
 * Reads the local secret vault that the application passes to
 * DeviceLifecycleManager.
  *
 * @deprecated Import from `@open-e2ee/signal-protocol-sdk/device`. This subpath is removed in v16.0.0.
 */

import { resolveSignalProtocolLogger, type Logger } from '../logger';
import { DEVICE_ID_KEY, DEFAULT_DEVICE_ID, MAX_DEVICES } from './constants';
import type { SignalProtocolLocalSecretVault } from '../types/api';
import { requireSecretVault } from '../local/vault/require';
import { readVaultText } from './vault-text';
let cachedDeviceIds = new WeakMap<SignalProtocolLocalSecretVault, number>();
let lastLoadedDeviceId: number | null = null;
let lastLoadedVault: SignalProtocolLocalSecretVault | null = null;

/**
 * Get the current device ID
 *
 * Callers can run this function from anywhere, including non-React contexts
 * like ContentManager. Pass the vault that the application passes to
 * DeviceLifecycleManager.
 *
 * @param vault - Local secret vault that holds the device ID
 * @returns Device ID (1-5), or DEFAULT_DEVICE_ID if not yet initialized
 */
export async function getDeviceId(
  vault: SignalProtocolLocalSecretVault,
  providedLogger?: Logger
): Promise<number> {
  const secretVault = requireSecretVault(vault, 'getDeviceId');
  const logger = resolveSignalProtocolLogger(providedLogger);
  // Return per-vault cached value if available
  const cached = cachedDeviceIds.get(secretVault);
  if (cached !== undefined) {
    lastLoadedDeviceId = cached;
    lastLoadedVault = secretVault;
    return cached;
  }

  try {
    const storedId = await readVaultText(secretVault, DEVICE_ID_KEY);

    if (storedId && /^\d+$/.test(storedId)) {
      const id = Number(storedId);
      if (Number.isInteger(id) && id >= 1 && id <= MAX_DEVICES) {
        cachedDeviceIds.set(secretVault, id);
        lastLoadedDeviceId = id;
        lastLoadedVault = secretVault;
        logger.debug('Retrieved device ID from the local secret vault', {
          category: 'Device',
          data: { deviceId: id },
        });
        return id;
      }
    }

    // Not yet initialized - return default
    logger.warn('Device ID not initialized, using default', {
      category: 'Device',
      data: { defaultId: DEFAULT_DEVICE_ID },
    });
    return DEFAULT_DEVICE_ID;
  } catch (error) {
    logger.error('Failed to get device ID', {
      category: 'Device',
      error: error as Error,
    });
    return DEFAULT_DEVICE_ID;
  }
}

/**
 * Get device ID synchronously (uses cached value)
 *
 * WARNING: This returns DEFAULT_DEVICE_ID if nothing called getDeviceId() yet.
 * Use this only if you are sure the device ID already loaded.
 *
 * @param vault - Optional vault to read from the per-vault cache
 * @returns Cached device ID, or DEFAULT_DEVICE_ID if not cached
 */
export function getDeviceIdSync(vault?: SignalProtocolLocalSecretVault): number {
  if (vault !== undefined) {
    return cachedDeviceIds.get(vault) ?? DEFAULT_DEVICE_ID;
  }
  return lastLoadedDeviceId ?? DEFAULT_DEVICE_ID;
}

/**
 * Clear the device ID cache
 *
 * Call this when:
 * - User logs out
 * - User switches accounts
 * - Device is reset/unlinked
 * - Controlled local resets
 *
 * host lifecycle.resetDevice() calls this automatically.
 *
 * @param vault - Optional vault to clear; when omitted, clears all cached vaults
 */
export function clearDeviceIdCache(vault?: SignalProtocolLocalSecretVault): void {
  if (vault !== undefined) {
    cachedDeviceIds.delete(vault);
    if (lastLoadedVault === vault) {
      lastLoadedDeviceId = null;
      lastLoadedVault = null;
    }
    return;
  }
  cachedDeviceIds = new WeakMap<SignalProtocolLocalSecretVault, number>();
  lastLoadedDeviceId = null;
  lastLoadedVault = null;
}

/**
 * Preload device ID into cache
 *
 * Call this early in app initialization, so getDeviceIdSync() works correctly.
 *
 * @param vault - Local secret vault that holds the device ID
 */
export async function preloadDeviceId(
  vault: SignalProtocolLocalSecretVault,
  providedLogger?: Logger
): Promise<void> {
  await getDeviceId(requireSecretVault(vault, 'preloadDeviceId'), providedLogger);
}
