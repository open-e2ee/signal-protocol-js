/**
 * SESAME device record mutations, device-list synchronization, and state stats.
 */

import type { Logger } from '../../logger';
import type { SessionRecord } from '../../types/session';
import { ProtocolAddress } from '../../types/address';
import {
  canonicalizeDeviceIdentityKey,
  compareDeviceIdentityKeys,
  UNPINNED_DEVICE_IDENTITY_KEY,
} from '../../keys/identity';
import {
  type SesameStorage,
  type UserID,
  type DeviceID,
  type DeviceRecord,
  type SesameConfig,
  type SesameStats,
  SesameError,
  type DeviceListResponse,
  MIN_DEVICE_ID,
  MAX_DEVICE_ID,
  isRemovedDevice,
  isExpiredRemovedDevice,
  type SesameEvents,
} from './types';

export interface SesameDeviceSyncContext {
  readonly storage: SesameStorage;
  readonly config: SesameConfig;
  readonly events: SesameEvents;
  readonly logger: Required<Logger>;
  withUserLock<T>(userId: UserID, operation: () => Promise<T>): Promise<T>;
  withDeviceLocks<T>(userId: UserID, deviceId: DeviceID, operation: () => Promise<T>): Promise<T>;
  getDeviceRecord(userId: UserID, deviceId: DeviceID): Promise<DeviceRecord | null>;
  archiveCurrentIndexed(
    userId: UserID,
    deviceId: DeviceID,
    session: SessionRecord | null
  ): SessionRecord | null;
}

/** Report a removed device that returned to fan-out. */
export function reportRelisted(
  logger: Required<Logger>,
  events: SesameEvents,
  userId: UserID,
  deviceId: DeviceID
): void {
  logger.debug('SESAME: Relisted device', {
    category: 'E2EE',
    data: { operation: 'sesame-relist-device', userId, deviceId },
  });
  events.onDeviceAdded?.(userId, deviceId);
}

export async function addDeviceLocked(
  ctx: SesameDeviceSyncContext,
  userId: UserID,
  deviceId: DeviceID,
  identityKey: Uint8Array
): Promise<void> {
  // Validate the device ID range (this SDK's limit of 1-5 devices per user)
  if (deviceId < MIN_DEVICE_ID || deviceId > MAX_DEVICE_ID) {
    throw new SesameError(
      `Device ID must be between ${MIN_DEVICE_ID} and ${MAX_DEVICE_ID}, got ${deviceId}`,
      'INVALID_DEVICE_ID'
    );
  }

  ctx.logger.debug('SESAME: Adding device', {
    category: 'E2EE',
    data: {
      operation: 'sesame-add-device',
      userId,
      deviceId,
    },
  });

  // Get or create user record
  let userRecord = await ctx.storage.getUserRecord(userId);

  if (!userRecord) {
    userRecord = {
      userId,
      devices: new Map(),
      createdAt: Date.now(),
      updatedAt: Date.now(),
    };
  }

  // Create device record. Identity bytes are canonicalized here so that a
  // single encoding reaches storage regardless of which caller supplied them.
  const deviceRecord: DeviceRecord = {
    userId,
    deviceId,
    identityKey: canonicalizeDeviceIdentityKey(
      identityKey,
      `Identity key for ${userId}:${deviceId}`
    ),
    session: null, // SessionRecord, not SesameSessionRecord
    createdAt: Date.now(),
    updatedAt: Date.now(),
  };

  // Add device to user record
  userRecord.devices.set(deviceId, deviceRecord);
  userRecord.updatedAt = Date.now();

  // Save device record
  await ctx.storage.setDeviceRecord(userId, deviceId, deviceRecord);

  // Save user record
  await ctx.storage.setUserRecord(userId, userRecord);

  // Emit device added event
  ctx.events.onDeviceAdded?.(userId, deviceId);
}

export async function removeDeviceLocked(
  ctx: SesameDeviceSyncContext,
  userId: UserID,
  deviceId: DeviceID
): Promise<void> {
  const deviceRecord = await ctx.storage.getDeviceRecord(userId, deviceId);
  if (!deviceRecord || isRemovedDevice(deviceRecord)) return;

  ctx.logger.debug('SESAME: Removing device', {
    category: 'E2EE',
    data: {
      operation: 'sesame-remove-device',
      userId,
      deviceId,
    },
  });

  const now = Date.now();
  // One Signal client archives the session of a device that the
  // server no longer lists, and keeps the session for receive. The marker
  // write carries the handoff invalidation with or without a session.
  await ctx.storage.setDeviceRecord(
    userId,
    deviceId,
    {
      ...deviceRecord,
      session: ctx.archiveCurrentIndexed(userId, deviceId, deviceRecord.session),
      removedAt: now,
      updatedAt: now,
    },
    { senderKeyHandoffInvalidation: { userId, deviceId } }
  );

  ctx.events.onDeviceRemoved?.(userId, deviceId);
}

/**
 * Clear the removed marker of a record under the user lock. The write
 * carries no session, so the stored session stays.
 *
 * @returns false when the record is not removed
 */
export async function relistDeviceLocked(
  ctx: SesameDeviceSyncContext,
  deviceRecord: DeviceRecord
): Promise<boolean> {
  if (!isRemovedDevice(deviceRecord)) return false;
  const { userId, deviceId } = deviceRecord;
  const { removedAt: _removedAt, ...listed } = deviceRecord;
  await ctx.storage.setDeviceRecord(userId, deviceId, {
    ...listed,
    session: null,
    updatedAt: Date.now(),
  });
  reportRelisted(ctx.logger, ctx.events, userId, deviceId);
  return true;
}

/**
 * Remove a device that the device list no longer lists, or replace the
 * identity of a device whose listed identity key changed. Another write can
 * have changed the device since the list was compared under the user lock,
 * so the decision is made again here.
 */
async function replaceListedDeviceLocked(
  ctx: SesameDeviceSyncContext,
  userId: UserID,
  deviceId: DeviceID,
  identityKey: Uint8Array | undefined
): Promise<boolean> {
  const existingDevice = await ctx.getDeviceRecord(userId, deviceId);
  if (!existingDevice) return false;

  if (identityKey === undefined) {
    await removeDeviceLocked(ctx, userId, deviceId);
    return false;
  }

  if (compareDeviceIdentityKeys(existingDevice.identityKey, identityKey) !== 'changed') {
    return false;
  }

  // Identity key changed - security event. Pending verification blocks
  // messaging until the user verifies. The handoff invalidation goes with
  // the archive, as for every other archive.
  const { removedAt: _removedAt, ...listed } = existingDevice;
  await ctx.storage.setDeviceRecord(
    userId,
    deviceId,
    {
      ...listed,
      identityKey,
      session: ctx.archiveCurrentIndexed(userId, deviceId, existingDevice.session),
      pendingVerification: true,
      updatedAt: Date.now(),
    },
    { senderKeyHandoffInvalidation: { userId, deviceId } }
  );
  // The replacement relists a removed device, as the other relist paths do.
  if (isRemovedDevice(existingDevice)) ctx.events.onDeviceAdded?.(userId, deviceId);
  return true;
}

export async function syncDeviceListLocked(
  ctx: SesameDeviceSyncContext,
  deviceListResponse: DeviceListResponse
): Promise<void> {
  const { userId, deviceIds, version } = deviceListResponse;

  ctx.logger.debug('SESAME: Syncing device list', {
    category: 'E2EE',
    data: {
      operation: 'sesame-sync-devices',
      userId,
      deviceCount: deviceIds.length,
      version,
    },
  });

  // Convert deviceIds to devices array, using identity keys from response when
  // available. A device the server listed without an identity key stays
  // unpinned rather than being pinned to placeholder bytes.
  const { identityKeys } = deviceListResponse;
  const devices = new Map(
    deviceIds.map((deviceId: DeviceID) => [
      deviceId,
      canonicalizeDeviceIdentityKey(
        identityKeys?.get(deviceId) ?? UNPINNED_DEVICE_IDENTITY_KEY,
        `Device list identity key for ${userId}:${deviceId}`
      ),
    ])
  );

  // Add and pin devices under the user lock. A device that the list removes
  // or re-keys loses its session, and a session write needs the session lock
  // first, so collect those devices and replace each one after this lock.
  const replacedDeviceIds = await ctx.withUserLock(userId, async () => {
    // Get current user record
    const userRecord = await ctx.storage.getUserRecord(userId);

    if (!userRecord) {
      // New user - create record with all devices (version persisted below)
      for (const [deviceId, identityKey] of devices) {
        await addDeviceLocked(ctx, userId, deviceId, identityKey);
      }
      return [];
    }

    // Devices that no longer exist on server. A device that is already
    // removed stays as it is.
    const replaced = Array.from(userRecord.devices.entries())
      .filter(([deviceId, device]) => !devices.has(deviceId) && !isRemovedDevice(device))
      .map(([deviceId]) => deviceId);

    // Add or update devices from server
    for (const [deviceId, identityKey] of devices) {
      const existingDevice = await ctx.getDeviceRecord(userId, deviceId);

      if (!existingDevice) {
        await addDeviceLocked(ctx, userId, deviceId, identityKey);
        continue;
      }
      // Only a device list that actually carries an identity key can tell us
      // the identity changed. A response that omits it carries no
      // information about identity, and must not be read as a change.
      // Reading it as a change would drop every live session and raise a
      // security event on each sync.
      const comparison =
        identityKey.length > 0
          ? compareDeviceIdentityKeys(existingDevice.identityKey, identityKey)
          : undefined;

      if (comparison === 'changed') {
        // The replacement also clears a removed marker.
        replaced.push(deviceId);
      } else if (comparison === 'unpinned') {
        // Device was tracked before its identity was known - TOFU-pin it.
        // The same write clears a removed marker.
        const { removedAt: _removedAt, ...listed } = existingDevice;
        await ctx.storage.setDeviceRecord(userId, deviceId, {
          ...listed,
          identityKey,
          session: null,
          ...(isRemovedDevice(existingDevice) && { updatedAt: Date.now() }),
        });
        if (isRemovedDevice(existingDevice)) ctx.events.onDeviceAdded?.(userId, deviceId);
      } else {
        await relistDeviceLocked(ctx, existingDevice);
      }
    }

    return replaced;
  });

  for (const deviceId of replacedDeviceIds) {
    const identityKey = devices.get(deviceId);
    const rekeyed = await ctx.withDeviceLocks(userId, deviceId, () =>
      replaceListedDeviceLocked(ctx, userId, deviceId, identityKey)
    );
    if (rekeyed && identityKey) {
      // Emit identity key changed event (SECURITY)
      ctx.events.onIdentityKeyChanged?.(userId, identityKey);

      // Also emit security event with description
      const address = ProtocolAddress.create(userId, deviceId);
      ctx.events.onSecurityEvent?.(address, 'identity_key_changed');
    }
  }

  // Update user record version if provided (Phase 3 version tracking)
  if (version !== undefined) {
    await ctx.withUserLock(userId, async () => {
      const updatedUserRecord = await ctx.storage.getUserRecord(userId);
      if (updatedUserRecord) {
        updatedUserRecord.deviceListVersion = version;
        updatedUserRecord.updatedAt = Date.now();
        await ctx.storage.setUserRecord(userId, updatedUserRecord);
      }
    });
  }
}

/**
 * Compute aggregate statistics about SESAME state.
 */
export async function computeSesameStats(
  storage: SesameStorage,
  config: SesameConfig
): Promise<SesameStats> {
  const allUserIds = await storage.getAllUserIds();
  const now = Date.now();

  let totalUsers = 0;
  let totalDevices = 0;
  let totalActiveSessions = 0;
  let totalInactiveSessions = 0;
  let expiredSessions = 0;
  let staleRecords = 0;

  for (const userId of allUserIds) {
    const userRecord = await storage.getUserRecord(userId);
    if (!userRecord) continue;

    totalUsers++;

    for (const [, deviceRecord] of userRecord.devices.entries()) {
      totalDevices++;

      // Check if device record is stale (no sessions and old)
      const hasCurrentSession = deviceRecord.session?.currentSession != null;
      const archivedSessionCount = deviceRecord.session
        ? Object.keys(deviceRecord.session.archivedSessions).length
        : 0;
      const hasNoSessions = !hasCurrentSession && archivedSessionCount === 0;
      const isOld = now - deviceRecord.createdAt > config.maxLatency;
      if (
        (hasNoSessions && isOld) ||
        isExpiredRemovedDevice(deviceRecord, now, config.maxLatency)
      ) {
        staleRecords++;
      }

      // Count active session and check if expired
      if (hasCurrentSession) {
        totalActiveSessions++;
        const createdAt = deviceRecord.session!.metadata?.createdAt ?? 0;
        const sessionAge = now - createdAt;
        if (sessionAge > config.maxRecv) {
          expiredSessions++;
        }
      }

      // Count archived sessions and check for expired ones
      if (deviceRecord.session) {
        for (const archivedSession of Object.values(deviceRecord.session.archivedSessions)) {
          if (!archivedSession) continue;
          totalInactiveSessions++;
          // Archived sessions do not have their own createdAt - use the session record's
          const createdAt = deviceRecord.session.metadata?.createdAt ?? 0;
          const sessionAge = now - createdAt;
          if (sessionAge > config.maxRecv) {
            expiredSessions++;
          }
        }
      }
    }
  }

  return {
    totalUsers,
    totalDevices,
    totalActiveSessions,
    totalInactiveSessions,
    expiredSessions,
    staleRecords,
  };
}
