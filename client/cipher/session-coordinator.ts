/**
 * SignalProtocolServiceCipher collaborator: session-coordinator.
 *
 * Extracted from client/signal-service-cipher.ts.
 */

import type { ServiceCipherHost } from './cipher-host';
import * as CipherReceiveOps from './cipher-receive';
import type {
  GroupMemberDevice,
} from '../../remote/signal-relay/types';
import type {
  ReceiveWorkSeed,
} from '../../types';
import {
  EncryptionError,
  EncryptionErrorCode,
} from '../../types';
import type {
  PreKeyBundle,
} from '../../keys';
import {
  ProtocolAddress,
} from '../../types/address';
import {
  isRemovedDevice,
  type SesameMessage,
} from '../../internal/sesame/types';
import {
  isSessionLockContention,
} from '../../internal/session/session-trust';
import {
  withRetry,
} from '../../internal/retry';
import {
  acquireUntilStopped,
  SignalProtocolRelayWorkStopped,
  rethrowSignalProtocolRelayWorkStopped,
} from '../signal-relay-wire/signal-relay-work';
import {
  refusesRemovedDevices,
} from '../signal-relay-wire/signal-relay-device-refusal';
import {
  comparesDeviceSets,
} from '../../remote/signal-relay/device-set';
import {
  RECIPIENT_DEVICE_LIST_FRESH_MILLISECONDS,
  RECIPIENT_DEVICE_LIST_MAXIMUM_AGE_MILLISECONDS,
  unremovedDeviceIds,
  type RecipientDeviceList,
  type SessionEstablisher,
  type SendSessionCallbacks,
  type ExpiredSessionReplacement,
} from './cipher-contracts';

// ============================================================================
// PRIVATE - Decryption
// ============================================================================

/**
 * Archive the session with one device, for the session reset of a retry
 * request that ended as `posting-deadline`.
 *
 * The archive takes the decrypt lock of the device first, so each decrypt
 * from the device in progress ends before it, and a decrypt that starts
 * later reads the archived state. Under the device locks of the session
 * manager, it then archives the session in the protocol store and in the
 * device record. The next send to the user reads its device list again
 * and starts a new session with the device.
 *
 * @param stopSignal - When it aborts while the archive waits for the
 *   decrypt lock, nothing is archived and the call throws SignalProtocolRelayWorkStopped
 */
export async function archiveDeviceSession(
host: ServiceCipherHost,
userId: string,
  deviceId: number,
  stopSignal?: AbortSignal
): Promise<void> {
  await acquireUntilStopped(
    host.lock,
    `decrypt:${userId}:${deviceId}`,
    () =>
      host.sesameManager.archiveSession(userId, deviceId, () =>
        host.storage.archiveCurrentSession(ProtocolAddress.create(userId, deviceId), null)
      ),
    stopSignal
  );
  host.recipientDeviceListCheckedAt.delete(userId);
}

/**
 * Decrypt a pairwise message via SESAME
 *
 * Public for use by DefaultSignalProtocolClient.receive() which takes raw SesameMessage.
 *
 * @throws {EncryptionError} DECRYPTION_FAILED if decryption fails
 */
export async function decryptPairwise(
host: ServiceCipherHost,
sesameMessage: SesameMessage, seed?: ReceiveWorkSeed
): Promise<string> {
  return CipherReceiveOps.decryptPairwiseMessage(host.cipherReceiveHost(), sesameMessage, seed);
}

// ============================================================================
// PRIVATE - Encryption
// ============================================================================

/**
 * Reconcile a recipient's sessions with the relay's device list
 *
 * A send must reach every device the relay lists for the recipient, and no
 * device the relay no longer lists. The session establisher reads that list
 * again when the last read is older than
 * RECIPIENT_DEVICE_LIST_FRESH_MILLISECONDS, creates a session for each listed
 * device that has none, and this method removes each local device that is not
 * listed. Inside the window, a recipient with an active session is sent to
 * without a relay read. The relay gives no device-set version, so the window
 * is the only bound on how long a linked or removed device goes unseen.
 *
 * A relay that compares device sets refuses a declared post that misses a
 * device or names a removed one, so on such a relay a recipient with an
 * active session is sent to without a relay read at any age. Only a
 * recipient with no session has its list read.
 *
 * A direct send may post before the read when the relay refuses every post
 * to a removed device's mailbox, this client read the list in this process,
 * and that read is younger than
 * RECIPIENT_DEVICE_LIST_MAXIMUM_AGE_MILLISECONDS. This method then returns
 * true without a read, and the send reads the list while it posts and
 * reconciles after the read. Other relays, and a list that this process did
 * not read or that is too old, await the read. A list time later than the
 * clock is too old.
 *
 * @param sendFirst - The caller can post before the read and reconcile after it
 * @param readDevices - The recipient's devices that this send read. When
 *   they are given, a reconcile uses them and does not read the list again
 * @returns True when the caller must read the list after it posts
 * @throws {EncryptionError} SESSION_NOT_FOUND if sessions cannot be established
 */
export async function ensureSessionsForUser(
host: ServiceCipherHost,
recipientUserId: string,
  sessions: SendSessionCallbacks | undefined,
  sendFirst = false,
  readDevices?: readonly GroupMemberDevice[]
): Promise<boolean> {
  const activeSession = await hasActiveSession(host, recipientUserId);
  // A relay that compares device sets refuses a declared post that misses
  // a device, so a recipient with a session needs no list read.
  if (activeSession && declaresDeviceSets(host)) return false;
  const listAge = recipientDeviceListAge(host, recipientUserId);
  if (activeSession && listAge < RECIPIENT_DEVICE_LIST_FRESH_MILLISECONDS) {
    return false;
  }

  host.logger.debug('Reconciling recipient devices with the relay', {
    category: 'E2EE',
    data: { recipientUserId, hasActiveSession: activeSession },
  });

  if (!sessions) {
    if (activeSession) return false;
    throw new EncryptionError(
      `No session with ${recipientUserId} and auto-establishment not configured`,
      EncryptionErrorCode.SESSION_NOT_FOUND,
      { recipientUserId }
    );
  }

  if (!host.signalProtocolRelay) {
    if (activeSession) return false;
    throw new EncryptionError(
      'Cannot auto-establish session: relay server not configured',
      EncryptionErrorCode.INITIALIZATION_FAILED,
      { recipientUserId }
    );
  }

  if (
    sendFirst &&
    activeSession &&
    listAge < RECIPIENT_DEVICE_LIST_MAXIMUM_AGE_MILLISECONDS &&
    refusesRemovedDevices(host.signalProtocolRelay)
  ) {
    return true;
  }

  await readRecipientDeviceList(host, 
    recipientUserId,
    sessions,
    activeSession,
    undefined,
    readDevices
  );
  return false;
}

/**
 * Replace each current session with a recipient device that Sesame refuses
 * for a send: an unacknowledged session older than the send limit
 * (SESAME §4.2, MAXSEND). Sesame owns the age rule. A session that the peer
 * acknowledged has no send age limit and is kept. Without session
 * callbacks, nothing is replaced.
 *
 * Each refused device gets one bundle fetch, and all fetches end before the
 * first session start. So a failed fetch changes no session. A device with
 * no bundle keeps its record, current and archived sessions included, and
 * Sesame refuses it in the send. The replacement of all devices is one
 * step: each new session is built before the first write, and under the
 * session locks each device is replaced only while its current session is
 * the refused one (same base key, no message received). Otherwise the peer
 * acknowledged it or another caller replaced it, and the bundle is dropped.
 *
 * @throws {EncryptionError} SESSION_ESTABLISHMENT_FAILED with the cause
 *   when a fetch or the replacement fails. The send does not fetch again;
 *   the replacement tries again only a session lock wait that timed out.
 */
export async function replaceExpiredSessions(
host: ServiceCipherHost,
recipientUserId: string,
  sessions: SendSessionCallbacks | undefined
): Promise<void> {
  if (!sessions) return;
  const refused: { deviceId: number; baseKey: string }[] = [];
  const userRecord = await host.sesameManager.getUserRecord(recipientUserId);
  for (const [deviceId, device] of userRecord?.devices ?? []) {
    const current = device.session?.currentSession;
    if (isRemovedDevice(device) || !current) continue;
    if (await host.sesameManager.canSendOnSession(ProtocolAddress.toString(current.remoteAddress))) {
      continue;
    }
    refused.push({ deviceId, baseKey: current.baseKey });
  }
  if (refused.length === 0) return;
  const failed = (deviceIds: readonly number[], error: unknown): EncryptionError => {
    rethrowSignalProtocolRelayWorkStopped(error);
    return new EncryptionError(
      `Failed to replace the expired sessions with devices ${deviceIds.join(', ')} of ${recipientUserId}`,
      EncryptionErrorCode.SESSION_ESTABLISHMENT_FAILED,
      { originalError: error as Error, recipientUserId }
    );
  };
  const fetched = await Promise.allSettled(
    refused.map(({ deviceId }) => sessions.replaceExpiredSession.fetchBundle(recipientUserId, deviceId))
  );
  fetched.forEach((result, index) => {
    if (result.status === 'rejected') throw failed([refused[index]!.deviceId], result.reason);
  });
  const replacements: ExpiredSessionReplacement[] = [];
  for (const [index, { deviceId, baseKey }] of refused.entries()) {
    const bundle = (fetched[index] as PromiseFulfilledResult<PreKeyBundle | null>).value;
    if (bundle) replacements.push({ deviceId, baseKey, bundle });
  }
  if (replacements.length === 0) return;
  try {
    await sessions.replaceExpiredSession.replaceSessions(recipientUserId, replacements);
  } catch (error) {
    throw failed(
      replacements.map(({ deviceId }) => deviceId),
      error
    );
  }
}

export async function hasActiveSession(
host: ServiceCipherHost,
recipientUserId: string
): Promise<boolean> {
  const userRecord = await host.sesameManager.getUserRecord(recipientUserId);
  return (
    !!userRecord &&
    Array.from(userRecord.devices.values()).some(
      (device) => !isRemovedDevice(device) && device.session?.currentSession != null
    )
  );
}

/** The age of this process's last successful read. A read in the future has no age. */
function recipientDeviceListAge(
host: ServiceCipherHost,
recipientUserId: string
): number {
  const checkedAt = host.recipientDeviceListCheckedAt.get(recipientUserId);
  const age = checkedAt === undefined ? Number.POSITIVE_INFINITY : Date.now() - checkedAt;
  return age >= 0 ? age : Number.POSITIVE_INFINITY;
}

/**
 * Read the recipient's device list, create the missing sessions, and remove
 * each local device that the list does not show.
 *
 * @param onList - Called with the listed devices as soon as the list arrives,
 *   before the unlisted records are removed
 * @param readDevices - The devices that this send read. When they are
 *   given, the list is not read again
 * @returns The listed and established devices, or undefined when the read
 *   failed and the known devices still receive
 */
export async function readRecipientDeviceList(
host: ServiceCipherHost,
recipientUserId: string,
  sessions: SendSessionCallbacks,
  hasActiveSession: boolean,
  onList?: (listed: ReadonlySet<number>) => void,
  readDevices?: readonly GroupMemberDevice[]
): Promise<RecipientDeviceList | undefined> {
  let result: Awaited<ReturnType<SessionEstablisher>>;
  try {
    // Use retry logic for transient network failures
    result = await withRetry(
      async () => {
        const attempt = await sessions.establishSessions(recipientUserId, readDevices);
        if (attempt.establishedDevices.length === 0 && attempt.failedDeviceErrors.length > 0) {
          throw attempt.failedDeviceErrors[0]!.error;
        }
        return attempt;
      },
      {
        operationName: 'establishSession',
        maxRetries: 2,
        baseDelay: 500,
        shouldRetry: (error) =>
          !(error instanceof SignalProtocolRelayWorkStopped) && !isSessionLockContention(error),
      }
    );
  } catch (error) {
    rethrowSignalProtocolRelayWorkStopped(error);
    if (isSessionLockContention(error)) throw error;
    if (hasActiveSession) {
      // The known devices still receive; the next send reads the list again.
      host.logger.warn('Recipient device list refresh failed, sending to known devices', {
        category: 'E2EE',
        error: error as Error,
        data: { recipientUserId },
      });
      return undefined;
    }

    // Re-throw EncryptionErrors, wrap others
    if (error instanceof EncryptionError) {
      throw error;
    }

    // Check for rate limiting
    const errorMessage = (error as Error).message?.toLowerCase() || '';
    if (errorMessage.includes('rate limit')) {
      throw new EncryptionError(
        `Rate limited while establishing session with ${recipientUserId}`,
        EncryptionErrorCode.PREKEY_FETCH_RATE_LIMITED,
        { originalError: error as Error, recipientUserId }
      );
    }

    throw new EncryptionError(
      `Failed to establish session with ${recipientUserId} after retries`,
      EncryptionErrorCode.SESSION_ESTABLISHMENT_FAILED,
      { originalError: error as Error, recipientUserId }
    );
  }

  const listedDevices = new Set(result.activeDevices);
  onList?.(listedDevices);
  const removedDevices = await reconcileDeviceRecords(host, recipientUserId, listedDevices);

  if (result.establishedDevices.length === 0) {
    throw new EncryptionError(
      `Recipient ${recipientUserId} has no available prekey bundles - they may not have registered encryption keys`,
      EncryptionErrorCode.RECIPIENT_NOT_REGISTERED,
      { recipientUserId, failedDevices: result.failedDevices }
    );
  }

  // A device that failed stays unreached until the window ends, which keeps
  // a recipient with a broken device from costing a relay read on every send.
  host.recipientDeviceListCheckedAt.set(recipientUserId, Date.now());

  host.logger.info('Reconciled recipient devices', {
    category: 'E2EE',
    data: {
      recipientUserId,
      establishedDevices: result.establishedDevices,
      failedDevices: result.failedDevices,
      removedDevices,
    },
  });
  return { listed: listedDevices, established: result.establishedDevices };
}

/**
 * Read the sender's own device list.
 *
 * A listed own device with no session gets one first, and each own device
 * record that the list does not show is removed. With no relay there is no
 * list and no sync copy.
 *
 * On a relay that compares device sets, a send declares the own devices
 * that it holds records for, and reads no own list before its recipient
 * post. A 409 or a declared 410 answer to a sync post repairs the own
 * records, as Signal learns of a new or removed own device. A declared
 * direct send reads the own list only when a recipient receipt sets
 * `needsSync` and the send holds no own device record, and a failed read
 * leaves the sync phase pending without failing the send. On a relay that
 * does not compare, each send reads the own list before its recipient
 * post, and a failed read fails the send.
 *
 * @returns The listed own devices other than this device, in list order
 */
export async function readOwnDeviceList(
host: ServiceCipherHost,
sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined
): Promise<GroupMemberDevice[]> {
  const signalProtocolRelay = host.signalProtocolRelay;
  if (!signalProtocolRelay) return [];
  const listed = await host.fanOut.request(
    () => signalProtocolRelay.getActiveDevices(host.userId),
    stopSignal
  );
  const others = listed.filter(
    (device) => device.userId === host.userId && device.deviceId !== host.deviceId
  );
  const recorded =
    host.ownDevicesFirstSeen || host.ownDeviceListChanged
      ? new Set(unremovedDeviceIds(await host.sesameManager.getUserRecord(host.userId)))
      : undefined;
  if (others.length > 0 && sessions) {
    try {
      // A device that fails gets no copy from this send. A start that
      // cannot lock the own sessions fails the read.
      await sessions.establishSessions(host.userId, others);
    } catch (error) {
      rethrowSignalProtocolRelayWorkStopped(error);
      if (isSessionLockContention(error)) throw error;
      host.logger.warn('Could not start sessions with listed own devices', {
        category: 'E2EE',
        error: error as Error,
      });
    }
  }

  const listedIds = new Set(others.map((device) => device.deviceId));
  listedIds.add(host.deviceId);
  const removed = await reconcileDeviceRecords(host, host.userId, listedIds);
  if (recorded) {
    // A listed device that got its first record from this read. A device
    // with no session gets no record, so a later read sees it again.
    const now = new Set(unremovedDeviceIds(await host.sesameManager.getUserRecord(host.userId)));
    const seen = others
      .map((device) => device.deviceId)
      .filter((deviceId) => !recorded.has(deviceId) && now.has(deviceId));
    if (seen.length > 0) host.ownDevicesFirstSeen?.(seen);
    reportOwnDeviceListChange(host, seen, removed);
  }
  return others;
}

/**
 * Remove each device record that the device list does not name, and
 * relist each removed record that it names again. A record that is already
 * removed and still unlisted stays as it is, so a second sweep writes no
 * archive and emits no event.
 *
 * @returns The devices that this sweep removed
 */
async function reconcileDeviceRecords(
host: ServiceCipherHost,
userId: string,
  listed: ReadonlySet<number>
): Promise<number[]> {
  const removed: number[] = [];
  const record = await host.sesameManager.getUserRecord(userId);
  for (const [deviceId, device] of Array.from(record?.devices ?? [])) {
    if (listed.has(deviceId)) {
      if (isRemovedDevice(device)) await host.sesameManager.relistDevice(userId, deviceId);
    } else if (!isRemovedDevice(device)) {
      await host.sesameManager.removeDevice(userId, deviceId);
      removed.push(deviceId);
    }
  }
  return removed;
}

/**
 * Run the session repair of one recipient in turn. The device posts of a
 * send run at the same time, so the repairs for one recipient take turns:
 * the first session commit with a user pins the user's contact identity,
 * and a concurrent commit that read the store before it fails.
 */
export function inRepairTurn<T>(
host: ServiceCipherHost,
recipientUserId: string, repair: () => Promise<T>
): Promise<T> {
  return host.lock.acquire(`session-repair:${recipientUserId}`, repair);
}

/** True when the relay compares declared device sets, so each send declares them. */
export function declaresDeviceSets(
host: ServiceCipherHost
): boolean {
  return host.signalProtocolRelay !== undefined && host.signalProtocolRelay !== null && comparesDeviceSets(host.signalProtocolRelay);
}

/**
 * The own devices other than this device that have a local device record
 * not marked removed.
 */
export async function localOwnDevices(
host: ServiceCipherHost
): Promise<GroupMemberDevice[]> {
  const record = await host.sesameManager.getUserRecord(host.userId);
  return unremovedDeviceIds(record)
    .filter((deviceId) => deviceId !== host.deviceId)
    .sort((a, b) => a - b)
    .map((deviceId) => ({ userId: host.userId, deviceId }));
}

/** Give a non-empty own device list change to the listener. */
export function reportOwnDeviceListChange(
host: ServiceCipherHost,
added: readonly number[], removed: readonly number[]
): void {
  if (added.length === 0 && removed.length === 0) return;
  try {
    host.ownDeviceListChanged?.({ added: [...added], removed: [...removed] });
  } catch (error) {
    host.logger.warn('Own device list listener failed', {
      category: 'E2EE',
      error: error as Error,
    });
  }
}

/** Read the own device list once, as a send does, and reconcile the records. */
export async function refreshOwnDeviceList(
host: ServiceCipherHost,
stopSignal: AbortSignal | undefined
): Promise<void> {
  await readOwnDeviceList(host, host.sessionCallbacks, stopSignal);
}
