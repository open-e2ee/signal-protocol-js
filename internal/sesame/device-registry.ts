/**
 * Multi-Device Session Manager (SESAME-inspired)
 *
 * @module sesame/session-manager
 *
 * Manages Signal Protocol sessions across multiple devices for a user.
 * Implements the Signal Protocol SESAME session-management model, which handles
 * the complexity of multi-device end-to-end encryption.
 *
 * ## Overview
 *
 * In multi-device scenarios, each user can have up to 5 devices (deviceId 1-5),
 * and we need to maintain separate Signal Protocol sessions with each device.
 * When sending a message, it must be encrypted separately for each recipient device.
 *
 * ## Session ID Format
 *
 * Session IDs follow the format: `{userId}_{deviceId}`
 * - Example: `user_abc123_1` (primary device)
 * - Example: `user_abc123_2` (linked device)
 *
 * ## Key Responsibilities
 *
 * - **Session ID Management**: Generate and parse device-specific session IDs
 * - **Device Discovery**: Query backend for active devices
 * - **Session Establishment**: Establish sessions with all active devices
 * - **Multi-Device Encryption**: Encrypt messages for all recipient devices
 * - **Graceful Degradation**: Handle partial failures (some devices work, others fail)
 *
 * ## Usage Pattern
 *
 * ```typescript
 * // 1. Establish sessions with all devices when first messaging a user
 * const result = await establishMultiDeviceSessions(signal, relay, userId, establishment);
 *
 * // 2. Encrypt message for all devices
 * const encrypted = await encryptForAllDevices(signal, relay, userId, 'Hello!');
 *
 * // 3. Send each device-specific ciphertext
 * for (const { deviceId, ciphertext } of encrypted.messages) {
 *   await sendToDevice(userId, deviceId, ciphertext);
 * }
 * ```
 *
 * ## Design Decisions
 *
 * - **Per-device sessions**: Each device maintains its own Double Ratchet state
 * - **Lazy establishment**: Sessions are established on-demand when encrypting
 * - **Partial success**: Encryption can succeed for some devices even if others fail
 * - **Device limit**: Maximum 5 devices per user (configurable via backend)
 *
 * @see https://signal.org/docs/specifications/sesame/ - Signal Protocol SESAME specification
 * @see https://signal.org/blog/private-groups/ - Multi-device messaging architecture
 */

import type { DefaultSignalProtocolClient } from '../../client/client';
import type { Ciphertext } from '../../keys';
import type {
  SignalProtocolRelayServer,
  GroupMemberDevice,
  PreKeyBundle,
} from '../../remote/signal-relay/types';
import { ProtocolAddress } from '../../types/address';
import { firstItemError, type BoundedFanOut } from '../concurrency/bounded-fan-out';

/**
 * Device-specific prekey bundle
 */
export interface DevicePreKeyBundle extends PreKeyBundle {
  deviceId: number;
}

/**
 * Encrypted message for a specific device
 */
export interface DeviceMessage {
  deviceId: number;
  ciphertext: Ciphertext;
}

/**
 * Multi-device session result
 */
export interface MultiDeviceSessionResult {
  userId: string;
  activeDevices: number[]; // Device IDs the relay lists as receiving
  establishedDevices: number[]; // Device IDs that were successfully established
  failedDevices: number[]; // Device IDs that failed
  /** Underlying per-device failures, omitted when a relay simply has no bundle. */
  failedDeviceErrors: Array<{ deviceId: number; error: Error }>;
  totalDevices: number;
}

/**
 * Multi-device encryption result
 */
export interface MultiDeviceEncryptionResult {
  userId: string;
  messages: DeviceMessage[]; // Encrypted messages per device
  successfulDevices: number[]; // Device IDs that were successfully encrypted
  failedDevices: number[]; // Device IDs that failed
  totalDevices: number;
}

// ============================================================================
// Session ID Utilities
// ============================================================================

/**
 * Create a ProtocolAddress for a user's device
 *
 * @param userId - Target user ID
 * @param deviceId - Target device ID (1-5)
 * @returns ProtocolAddress for the device
 *
 * @example
 * ```typescript
 * const address = createDeviceAddress('user_abc123', 2);
 * // Returns: ProtocolAddress { userId: 'user_abc123', deviceId: 2 }
 * ```
 */
export function createDeviceAddress(userId: string, deviceId: number): ProtocolAddress {
  return ProtocolAddress.create(userId, deviceId);
}

// ============================================================================
// Device Discovery
// ============================================================================

// ============================================================================
// Session Establishment
// ============================================================================

/**
 * How establishMultiDeviceSessions establishes the session of one device.
 */
export interface DeviceSessionEstablishment {
  /** Establish the session of one device from its prekey bundle. */
  establishSession(remoteAddress: ProtocolAddress, bundle: PreKeyBundle): Promise<void>;
  /** Rethrow an error that ends the whole call, not the attempt for one device. */
  rethrowFatal(error: unknown): void;
  /** The relay request bound of the client. Each relay request takes one slot. */
  fanOut: BoundedFanOut;
  /** After it aborts, no relay request starts and the call rejects. */
  stopSignal?: AbortSignal;
  /**
   * The user's receiving devices, read by the caller in this send. When it is
   * given, the call does not read the list again.
   */
  listedDevices?: readonly GroupMemberDevice[];
}

/** The outcome of session setup for one device. */
type DeviceSessionOutcome =
  | { deviceId: number; established: true }
  | { deviceId: number; established: false; error?: Error };

/**
 * Establish sessions with all active devices for a user
 *
 * Reads the relay's list of receiving devices, or takes the list that the
 * caller read in the same send, then fetches a prekey bundle and establishes
 * a session for each listed device that has no session. A
 * device that already has a session counts as established. The cipher calls
 * this again when its copy of the device list is no longer fresh, so a newly
 * linked device is found by a later send.
 *
 * The prekey bundles of the devices are fetched at the same time, each under
 * one slot of the relay request bound. The sessions are established one at a
 * time, and never while a slot is held: the first session commit with a user
 * pins the user's contact identity, and a concurrent commit that read the
 * store before it fails. A failure for one device does not stop the other
 * devices. The result lists the devices in the relay's order.
 *
 * @param signal - DefaultSignalProtocolClient instance
 * @param signalProtocolRelay - Signal Protocol relay server interface
 * @param userId - Target user ID
 * @param establishment - Establishes each session, bounds the relay requests,
 *   and names the errors that end the call
 * @returns Result containing successful and failed device IDs
 *
 * @example
 * ```typescript
 * const result = await establishMultiDeviceSessions(signal, relay, 'user_abc123', {
 *   establishSession: (address, bundle) => signal.establishSession(address, bundle),
 *   rethrowFatal: () => {},
 *   fanOut: new BoundedFanOut({ stopped: () => new Error('Stopped') }),
 * });
 * console.log(`Established ${result.establishedDevices.length}/${result.totalDevices} sessions`);
 * ```
 */
export async function establishMultiDeviceSessions(
  signal: DefaultSignalProtocolClient,
  signalProtocolRelay: SignalProtocolRelayServer,
  userId: string,
  establishment: DeviceSessionEstablishment
): Promise<MultiDeviceSessionResult> {
  const logger = signal.logger;
  const { fanOut, stopSignal } = establishment;
  try {
    // The relay's receiving devices: registered and enabled, never soft-deleted
    const devices =
      establishment.listedDevices ??
      (await fanOut.request(() => signalProtocolRelay.getActiveDevices(userId), stopSignal));

    // Use the current user (signal.userId) as the fetcher for rate limiting
    const fetcherUserId = signal.userId;

    // One session commit at a time. A commit that fails does not stop the next.
    let establishing: Promise<void> = Promise.resolve();
    const establishInTurn = (remoteAddress: ProtocolAddress, bundle: PreKeyBundle) => {
      const turn = establishing.then(() => establishment.establishSession(remoteAddress, bundle));
      establishing = turn.catch(() => undefined);
      return turn;
    };

    const establishDevice = async ({
      deviceId,
    }: {
      deviceId: number;
    }): Promise<DeviceSessionOutcome> => {
      try {
        const remoteAddress = createDeviceAddress(userId, deviceId);

        // Check if session already exists BEFORE fetching bundle
        const hasExistingSession = await signal.hasSession(remoteAddress);
        if (hasExistingSession) {
          logger.info('[MultiDevice] Session already exists', {
            address: ProtocolAddress.toString(remoteAddress),
            deviceId,
          });
          return { deviceId, established: true };
        }

        // Only fetch bundle for devices WITHOUT existing sessions
        const bundle = await fanOut.request(
          () => signalProtocolRelay.fetchPreKeyBundle(userId, deviceId, fetcherUserId),
          stopSignal
        );
        if (!bundle) {
          logger.warn('[MultiDevice] No bundle available', { userId, deviceId });
          return { deviceId, established: false };
        }

        await establishInTurn(remoteAddress, bundle);
        logger.info('[MultiDevice] Session established', {
          address: ProtocolAddress.toString(remoteAddress),
          deviceId,
        });
        return { deviceId, established: true };
      } catch (error) {
        establishment.rethrowFatal(error);
        const normalizedError = error instanceof Error ? error : new Error(String(error));
        logger.error('[MultiDevice] Failed to establish session', {
          category: 'MultiDevice',
          error: normalizedError,
          data: { userId, deviceId },
        });
        return { deviceId, established: false, error: normalizedError };
      }
    };

    // A device rejects only with an error that ends the whole call.
    const outcomes = await fanOut
      .all(devices, establishDevice, stopSignal)
      .catch((error: unknown) => {
        throw firstItemError(error);
      });

    const establishedDevices: number[] = [];
    const failedDevices: number[] = [];
    const failedDeviceErrors: Array<{ deviceId: number; error: Error }> = [];
    for (const outcome of outcomes) {
      if (outcome.established) {
        establishedDevices.push(outcome.deviceId);
        continue;
      }
      failedDevices.push(outcome.deviceId);
      if (outcome.error) {
        failedDeviceErrors.push({ deviceId: outcome.deviceId, error: outcome.error });
      }
    }

    return {
      userId,
      activeDevices: devices.map((device) => device.deviceId),
      establishedDevices,
      failedDevices,
      failedDeviceErrors,
      totalDevices: devices.length,
    };
  } catch (error) {
    establishment.rethrowFatal(error);
    logger.error('[MultiDevice] Failed to establish multi-device sessions', {
      category: 'MultiDevice',
      error: error as Error,
      data: { userId },
    });
    throw error;
  }
}
