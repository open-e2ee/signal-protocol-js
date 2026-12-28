/**
 * SESAME 3-phase sending pipeline: per-device encryption, multi-device fan-out,
 * local sync fan-out, and stale-device-list retry loop.
 */

import { utf8Decode } from '../platform';
import type { Logger } from '../../logger';
import type { MessageRecordStore } from '../../local/store';
import type { SessionRecord } from '../../types/session';
import { ProtocolAddress } from '../../types/address';
import { base64ToBytes } from '../crypto/utils';
import type { Base64 } from '../../types/utils';
import { isSessionLockContention } from '../session/session-trust';
import type { Ciphertext } from '../../keys';
import {
  type SesameStorage,
  type UserID,
  type DeviceID,
  type UserRecord,
  type DeviceRecord,
  type SesameMessage,
  SesameError,
  NoActiveSessionError,
  StaleDeviceListError,
  type DeviceListResponse,
  isRemovedDevice,
  type OutgoingMessageBatch,
  type SesameSendOptions,
  type MessageRecordPlaintext,
} from './types';

/**
 * Maximum number of retry attempts for the SESAME sending loop.
 *
 * Per SESAME spec §3.3 and §6.5:
 *
 * > "To avoid excessive looping in case of a malicious or buggy server,
 * > devices should impose some limit on the number of times they are willing
 * > to repeat the message sending loop for a recipient user."
 */
export const MAX_SEND_RETRIES = 3;

/**
 * Minimal protocol encryption view required by the send pipeline.
 */
export interface SesameSendProtocol {
  encrypt(
    remoteAddress: ProtocolAddress,
    plaintext: string,
    metadataOut?: { ratchetKey?: string }
  ): Promise<Ciphertext>;
}

export interface SesameSendContext {
  readonly storage: SesameStorage;
  readonly localUserId: UserID | null;
  readonly localDeviceId: DeviceID | null;
  readonly protocol: SesameSendProtocol | null;
  readonly messageRecordStore: MessageRecordStore | null;
  readonly messageRecordPlaintext: MessageRecordPlaintext;
  readonly logger: Required<Logger>;
  withUserLock<T>(userId: UserID, operation: () => Promise<T>): Promise<T>;
  getDeviceRecord(userId: UserID, deviceId: DeviceID): Promise<DeviceRecord | null>;
  getUserRecord(userId: UserID): Promise<UserRecord | null>;
  canSendOnRecord(session: SessionRecord | null | undefined): boolean;
  syncDeviceList(deviceListResponse: DeviceListResponse): Promise<void>;
}

/**
 * Detect if a ciphertext is a PreKeyMessage (initiating message).
 */
function isPreKeyMessage(ciphertext: string): boolean {
  // Binary protobuf format: base64 decode, check version byte + first protobuf tag
  try {
    const bytes = base64ToBytes(ciphertext as Base64);
    if (bytes.length < 2) return false;

    // Check for valid version byte (high nibble should be protocol version)
    const version = bytes[0]! >> 4;
    if (version < 2 || version > 15) return false;

    // Detect message type from first protobuf tag:
    // - PreKeySignalProtocolMessage wire field 1 (uint32, oneTimePreKeyId/ecOneTimePreKeyId) → wire type 0 → tag 0x08
    // - PreKeySignalProtocolMessage wire field 2 (bytes, baseKey) → wire type 2 → tag 0x12
    // - SignalProtocolMessage wire field 1 (bytes, ratchetKey) → wire type 2 → tag 0x0A
    const firstTag = bytes[1];
    return firstTag === 0x08 || firstTag === 0x12;
  } catch {
    return false;
  }
}

/**
 * Serialize a Ciphertext string to Uint8Array.
 */
function serializeCiphertext(ciphertext: Ciphertext): Uint8Array {
  return new TextEncoder().encode(ciphertext);
}

/**
 * Mark a UserRecord as stale, triggering a fresh device list fetch on next access.
 */
async function markUserRecordStale(ctx: SesameSendContext, userId: UserID): Promise<void> {
  await ctx.withUserLock(userId, async () => {
    const userRecord = await ctx.storage.getUserRecord(userId);
    if (userRecord) {
      userRecord.stale = true;
      userRecord.updatedAt = Date.now();
      await ctx.storage.setUserRecord(userId, userRecord);

      ctx.logger.info('SESAME: UserRecord marked stale', {
        category: 'E2EE',
        data: {
          operation: 'sesame-mark-stale',
          userId,
        },
      });
    }
  });
}

/**
 * Encrypt and record a message for one recipient device.
 */
export async function sendMessageWithRecord(
  ctx: SesameSendContext,
  recipientUserId: UserID,
  recipientDeviceId: DeviceID,
  plaintext: Uint8Array,
  options?: SesameSendOptions,
  preloadedDeviceRecord?: DeviceRecord | null,
  preloadedUserRecord?: UserRecord | null
): Promise<SesameMessage> {
  if (!ctx.localUserId || !ctx.localDeviceId) {
    throw new SesameError('DefaultSesameManager not initialized', 'NOT_INITIALIZED');
  }
  if (!ctx.protocol) {
    throw new SesameError(
      'Signal Protocol manager not set. Call setProtocolManager() first.',
      'PROTOCOL_NOT_SET'
    );
  }

  const deviceRecord =
    preloadedDeviceRecord !== undefined
      ? preloadedDeviceRecord
      : await ctx.getDeviceRecord(recipientUserId, recipientDeviceId);
  if (deviceRecord?.pendingVerification) {
    throw new SesameError(
      `Cannot send to ${recipientUserId}:${recipientDeviceId} - identity key changed, verification required`,
      'IDENTITY_KEY_PENDING_VERIFICATION'
    );
  }

  ctx.logger.debug('SESAME: Sending message', {
    category: 'E2EE',
    data: { operation: 'sesame-send', recipientUserId, recipientDeviceId },
  });

  const sessionRecord = deviceRecord?.session ?? null;
  const activeSession = sessionRecord?.currentSession ?? null;
  if (!activeSession) {
    throw new NoActiveSessionError(recipientUserId, recipientDeviceId);
  }

  const sessionId = ProtocolAddress.toString(activeSession.remoteAddress);
  if (!ctx.canSendOnRecord(sessionRecord)) {
    throw new SesameError(
      `Session ${sessionId} is too old to send (age > MAXSEND)`,
      'SESSION_TOO_OLD'
    );
  }

  const localDeviceListVersion = options?.localDeviceListVersion;
  if (localDeviceListVersion !== undefined) {
    const userRecord = preloadedUserRecord ?? (await ctx.getUserRecord(recipientUserId));
    const serverVersion = userRecord?.deviceListVersion ?? 0;
    if (localDeviceListVersion < serverVersion) {
      throw new StaleDeviceListError(recipientUserId, localDeviceListVersion, serverVersion);
    }
  }

  const recipientAddress = ProtocolAddress.create(recipientUserId, recipientDeviceId);

  try {
    const plaintextString = utf8Decode(plaintext);
    const encryptMeta: { ratchetKey?: string } = {};
    const ciphertext = await ctx.protocol.encrypt(recipientAddress, plaintextString, encryptMeta);
    const postEncryptDHs = encryptMeta.ratchetKey;

    const ciphertextBytes = serializeCiphertext(ciphertext);
    const clientTimestamp = options?.clientTimestamp ?? Date.now();

    const recordPlaintext = ctx.messageRecordStore
      ? ctx.messageRecordPlaintext(plaintextString)
      : null;
    if (ctx.messageRecordStore && recordPlaintext !== null) {
      try {
        await ctx.messageRecordStore.storeMessageRecord({
          sessionId,
          timestamp: clientTimestamp,
          recipientUserId,
          recipientDeviceId,
          plaintext: recordPlaintext,
          createdAt: Date.now(),
          sessionStateId: postEncryptDHs ?? (activeSession.DHs?.publicKey as string) ?? '',
        });
      } catch (storeError) {
        ctx.logger.error('SESAME: Failed to store MessageRecord - retry flow may fail', {
          category: 'E2EE',
          data: {
            sessionId,
            timestamp: clientTimestamp,
            recipientUserId,
            recipientDeviceId,
            error: storeError instanceof Error ? storeError.message : String(storeError),
            errorStack:
              storeError instanceof Error ? storeError.stack?.substring(0, 500) : undefined,
          },
        });
      }
    }

    ctx.logger.debug('SESAME: Message encrypted', {
      category: 'E2EE',
      data: {
        operation: 'sesame-send',
        recipientUserId,
        recipientDeviceId,
        sessionId,
        timestamp: clientTimestamp,
      },
    });

    return {
      senderUserId: ctx.localUserId,
      senderDeviceId: ctx.localDeviceId,
      recipientUserId,
      recipientDeviceId,
      sessionId,
      ciphertext: ciphertextBytes,
      isInitiating: isPreKeyMessage(ciphertext),
      initHeader: null,
      timestamp: clientTimestamp,
    };
  } catch (error) {
    if (error instanceof SesameError || isSessionLockContention(error)) {
      throw error;
    }
    throw new SesameError(
      `Failed to encrypt message: ${error instanceof Error ? error.message : String(error)}`,
      'ENCRYPTION_FAILED'
    );
  }
}

/**
 * Encrypt sync messages for the local user's other listed devices.
 */
export async function sendToLocalOtherDevices(
  ctx: SesameSendContext,
  plaintext: Uint8Array,
  options: SesameSendOptions & { listedDeviceIds: readonly DeviceID[] }
): Promise<SesameMessage[]> {
  if (!ctx.localUserId || !ctx.localDeviceId) {
    throw new SesameError('DefaultSesameManager not initialized', 'NOT_INITIALIZED');
  }

  const localUserRecord = await ctx.getUserRecord(ctx.localUserId);
  if (!localUserRecord) {
    return [];
  }

  const { listedDeviceIds, ...sendOptions } = options;
  const targets: Array<[DeviceID, DeviceRecord]> = [];
  for (const deviceId of new Set(listedDeviceIds)) {
    if (deviceId === ctx.localDeviceId) continue;
    const deviceRecord = localUserRecord.devices.get(deviceId);
    if (!deviceRecord || isRemovedDevice(deviceRecord)) continue;
    const activeSession = deviceRecord.session?.currentSession;
    if (!activeSession || !ctx.canSendOnRecord(deviceRecord.session)) continue;
    targets.push([deviceId, deviceRecord]);
  }
  const encryptSync = async (
    deviceId: DeviceID,
    deviceRecord: DeviceRecord
  ): Promise<
    | { kind: 'message'; message: SesameMessage }
    | { kind: 'fatal'; fatal: unknown }
    | { kind: 'skip' }
  > => {
    try {
      const message = await sendMessageWithRecord(
        ctx,
        ctx.localUserId!,
        deviceId,
        plaintext,
        sendOptions,
        deviceRecord,
        localUserRecord
      );
      return { kind: 'message', message };
    } catch (error) {
      if (isSessionLockContention(error)) return { kind: 'fatal', fatal: error };
      ctx.logger.debug('SESAME: Sync message failed for device', {
        category: 'E2EE',
        data: { operation: 'sesame-send-sync', deviceId },
      });
      return { kind: 'skip' };
    }
  };
  const outcomes =
    targets.length <= 1
      ? targets.length === 1
        ? [await encryptSync(targets[0]![0], targets[0]![1])]
        : []
      : await Promise.all(targets.map((entry) => encryptSync(entry[0], entry[1])));
  const syncMessages: SesameMessage[] = [];
  for (const outcome of outcomes) {
    if (outcome.kind === 'fatal') throw outcome.fatal;
    if (outcome.kind === 'message') syncMessages.push(outcome.message);
  }
  return syncMessages;
}

/**
 * Single attempt to send an encrypted message to all devices of a user.
 */
async function sendAttempt(
  ctx: SesameSendContext,
  recipientUserId: UserID,
  plaintext: Uint8Array,
  options?: SesameSendOptions
): Promise<OutgoingMessageBatch> {
  const includeSyncMessages = options?.includeSyncMessages ?? true;
  // M15: Check if UserRecord is marked stale and clear it for this attempt.
  // Per SESAME spec §3.3: stale records trigger a fresh device list fetch.
  const userRecord = await ctx.withUserLock(recipientUserId, async () => {
    const record = await ctx.getUserRecord(recipientUserId);
    if (record?.stale) {
      // Clear stale flag since we are about to use this record
      // (caller should have refreshed the device list before retrying)
      record.stale = false;
      record.updatedAt = Date.now();
      await ctx.storage.setUserRecord(recipientUserId, record);
    }
    return record;
  });
  if (!userRecord) {
    throw new SesameError(`No user record found for ${recipientUserId}`, 'USER_NOT_FOUND');
  }

  // A removed device gets no fan-out. A listed device with no current
  // session is still attempted, and fails with NoActiveSessionError.
  const devices = Array.from(userRecord.devices.entries()).filter(
    ([, deviceRecord]) => !isRemovedDevice(deviceRecord)
  );
  if (devices.length === 0) {
    throw new SesameError(`User ${recipientUserId} has no devices`, 'NO_DEVICES');
  }

  const timestamp = Date.now();
  const deviceMessages: SesameMessage[] = [];
  const syncMessages: SesameMessage[] = [];
  const failures: Array<{ deviceId: DeviceID; error: Error }> = [];
  let attemptedDevices = 0;

  ctx.logger.debug('SESAME: Sending to all devices', {
    category: 'E2EE',
    data: {
      operation: 'sesame-send-user',
      recipientUserId,
      deviceCount: devices.length,
      includeSyncMessages,
    },
  });

  // Validate device list freshness once before parallel per-device encryption.
  if (options?.localDeviceListVersion !== undefined) {
    const serverVersion = userRecord.deviceListVersion ?? 0;
    if (options.localDeviceListVersion < serverVersion) {
      throw new StaleDeviceListError(recipientUserId, options.localDeviceListVersion, serverVersion);
    }
  }

  // Phase 1 & 2: Encrypt message for each recipient device (parallel for multi-device users)
  attemptedDevices = devices.length;
  const encryptOne = async (
    deviceId: DeviceID,
    deviceRecord: DeviceRecord
  ): Promise<
    | { kind: 'message'; message: SesameMessage }
    | { kind: 'failure'; failure: { deviceId: DeviceID; error: Error } }
    | { kind: 'fatal'; fatal: unknown }
  > => {
    if (!deviceRecord.session?.currentSession) {
      return {
        kind: 'failure',
        failure: { deviceId, error: new NoActiveSessionError(recipientUserId, deviceId) },
      };
    }
    if (!ctx.canSendOnRecord(deviceRecord.session)) {
      return {
        kind: 'failure',
        failure: {
          deviceId,
          error: new SesameError(
            `Session for device ${deviceId} is too old (age > MAXSEND)`,
            'SESSION_TOO_OLD'
          ),
        },
      };
    }
    try {
      const message = await sendMessageWithRecord(
        ctx,
        recipientUserId,
        deviceId,
        plaintext,
        options,
        deviceRecord,
        userRecord
      );
      return { kind: 'message', message };
    } catch (error) {
      if (error instanceof StaleDeviceListError || isSessionLockContention(error)) {
        return { kind: 'fatal', fatal: error };
      }
      return {
        kind: 'failure',
        failure: { deviceId, error: error instanceof Error ? error : new Error('Unknown error') },
      };
    }
  };
  const deviceOutcomes =
    devices.length === 1
      ? [await encryptOne(devices[0]![0], devices[0]![1])]
      : await Promise.all(devices.map((entry) => encryptOne(entry[0], entry[1])));
  for (const outcome of deviceOutcomes) {
    if (outcome.kind === 'fatal') throw outcome.fatal;
    if (outcome.kind === 'message') deviceMessages.push(outcome.message);
    else failures.push(outcome.failure);
  }

  // If all recipient devices failed, throw error
  if (deviceMessages.length === 0 && failures.length > 0) {
    throw new SesameError(
      `Failed to send message to all ${failures.length} devices: ${failures.map((f) => `${f.deviceId}: ${f.error.message}`).join(', ')}`,
      'ALL_DEVICES_FAILED'
    );
  }

  // Encrypt sync messages for our own other devices (multi-device sync).
  // This batch reads no device list, so the copies go to the known devices.
  if (includeSyncMessages) {
    const knownDeviceIds: DeviceID[] = [];
    if (ctx.localUserId) {
      const localUserRecord = await ctx.getUserRecord(ctx.localUserId);
      if (localUserRecord) {
        for (const [deviceId, deviceRecord] of localUserRecord.devices) {
          if (deviceId !== ctx.localDeviceId && !isRemovedDevice(deviceRecord)) {
            knownDeviceIds.push(deviceId);
          }
        }
        attemptedDevices += knownDeviceIds.length;
      }
    }
    if (knownDeviceIds.length > 0) {
      const syncPayload = options?.syncPlaintext ?? plaintext;
      const localSyncMessages = await sendToLocalOtherDevices(ctx, syncPayload, {
        ...options,
        listedDeviceIds: knownDeviceIds,
      });
      syncMessages.push(...localSyncMessages);
    }
  }

  // Log partial failures
  if (failures.length > 0) {
    ctx.logger.warn('SESAME: Partial send failure', {
      category: 'E2EE',
      data: {
        operation: 'sesame-send-user',
        recipientUserId,
        successCount: deviceMessages.length,
        failureCount: failures.length,
        failedDevices: failures.map((f) => f.deviceId),
      },
    });
  }

  return {
    deviceMessages,
    syncMessages,
    recipientUserId,
    timestamp,
    attemptedDevices,
    failedDevices: failures.length,
  };
}

/**
 * Send an encrypted message to all devices of a user with stale-device-list retry.
 */
export async function sendSesameBatch(
  ctx: SesameSendContext,
  recipientUserId: UserID,
  plaintext: Uint8Array,
  options?: SesameSendOptions
): Promise<OutgoingMessageBatch> {
  if (!ctx.localUserId || !ctx.localDeviceId) {
    throw new SesameError('DefaultSesameManager not initialized', 'NOT_INITIALIZED');
  }

  if (!ctx.protocol) {
    throw new SesameError(
      'Signal Protocol manager not set. Call setProtocolManager() first.',
      'PROTOCOL_NOT_SET'
    );
  }

  // M14: Retry loop for stale device list (SESAME spec §3.3 step 8 + §6.5)
  let currentDeviceListVersion = options?.localDeviceListVersion;
  const fetchDeviceList = options?.fetchDeviceList;

  for (let attempt = 0; attempt < MAX_SEND_RETRIES; attempt++) {
    try {
      return await sendAttempt(ctx, recipientUserId, plaintext, {
        ...options,
        localDeviceListVersion: currentDeviceListVersion,
      });
    } catch (error) {
      // M18: Re-throw StaleDeviceListError specifically for retry logic
      // M15: Mark the UserRecord as stale when StaleDeviceListError occurs
      if (error instanceof StaleDeviceListError) {
        // Mark the UserRecord as stale per SESAME spec §3.3
        await markUserRecordStale(ctx, recipientUserId);

        // If this is the last attempt, throw the error
        if (attempt >= MAX_SEND_RETRIES - 1) {
          ctx.logger.error('SESAME: Max send retries exceeded for stale device list', {
            category: 'E2EE',
            data: {
              operation: 'sesame-send-retry',
              recipientUserId,
              attempts: attempt + 1,
              maxRetries: MAX_SEND_RETRIES,
            },
          });
          throw error;
        }

        // M14: Refetch device list and retry
        if (fetchDeviceList) {
          try {
            const freshDeviceList = await fetchDeviceList(recipientUserId);
            await ctx.syncDeviceList(freshDeviceList);
            currentDeviceListVersion = freshDeviceList.version;

            ctx.logger.info('SESAME: Retrying send after device list refresh', {
              category: 'E2EE',
              data: {
                operation: 'sesame-send-retry',
                recipientUserId,
                attempt: attempt + 1,
                newVersion: freshDeviceList.version,
              },
            });
            continue; // Retry with fresh device list
          } catch (fetchError) {
            ctx.logger.error('SESAME: Failed to refetch device list during retry', {
              category: 'E2EE',
              data: {
                operation: 'sesame-send-retry',
                recipientUserId,
                error: fetchError instanceof Error ? fetchError.message : String(fetchError),
              },
            });
            throw error; // Re-throw the original StaleDeviceListError
          }
        } else {
          // No fetchDeviceList callback provided - throw immediately
          // Caller is responsible for handling the stale device list
          throw error;
        }
      }

      // Non-StaleDeviceListError: throw immediately without retry
      throw error;
    }
  }

  // This should be unreachable due to the loop structure, but TypeScript requires it
  throw new SesameError('Send retry loop exhausted', 'SEND_RETRY_EXHAUSTED');
}
